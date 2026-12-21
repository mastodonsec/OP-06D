# SPDX-License-Identifier: AGPL-3.0-or-later
"""The target health watchdog (op06d.watchdog): its cadence and stop rule, the
rounds the toolbox sends through the gate while a local tool runs, the stop of
a remote scan from its poll loop, and the HTTP HEAD it sends. Fake tools, a
fake remote service and scripted probes: no test sends a packet, except the
HEAD tests, which talk to a server on 127.0.0.1."""

from __future__ import annotations

import dataclasses
import io
import socket
import threading
import time
from datetime import timedelta

import pytest
import yaml

import fake_remote_tool as fake
import op06d.registry
import op06d.tools
from op06d import interrupt
from op06d.activity import ActivityStream
from op06d.audit import AuditLog, read_log
from op06d.cli import run_engagement
from op06d.engagement import parse_engagement
from op06d.evidence import EvidenceStore
from op06d.gate import Gate
from op06d.health_probe import ANSWERED, NO_ANSWER, REFUSED, SILENT
from op06d.health_probe import http_head as real_http_head
from op06d.registry import SHIPPED_PLUGINS, build_tools
from op06d.report import build_report, render_markdown
from op06d.toolchain import TOOLCHAIN_ENV
from op06d.toolplugin import Registry
from op06d.tools import GatedToolbox, Outcome, ToolAction, ToolOutput
from op06d.target_health import checked_signals
from op06d.watchdog import Watchdog, WatchdogRules, round_verdict
from test_cli import FakeFfufTool, FakeHttpxTool, FakeNmapTool, FakeNucleiTool
from test_long_running_tools import ENV, IP as REMOTE_IP, Approver, _data as _remote_data
from test_target_health import NAMES, Yes, _engagement, _engagement_data

A, B = NAMES["dvwa.test"], NAMES["shop.test"]
RULES = WatchdogRules(start_s=60, interval_s=30, silent_rounds=2)


@pytest.fixture(autouse=True)
def _host_mode(monkeypatch):
    monkeypatch.delenv(TOOLCHAIN_ENV, raising=False)
    monkeypatch.setenv(ENV, fake.SECRET)
    fake.SERVICES.clear()
    yield
    fake.SERVICES.clear()


# --- the fakes --------------------------------------------------------------------------------

class Script:
    """A probe or a HEAD that answers from a script, one result per call; the last repeats."""

    def __init__(self, *results: str) -> None:
        self.results, self.calls = list(results) or [ANSWERED], []

    def __call__(self, address, port, *rest):
        self.calls.append((address, port, *rest))
        return self.results[min(len(self.calls), len(self.results)) - 1]


class Wait:
    """The local watchdog's wait. While the slow tool runs, its time passes at
    once, for ``limit`` waits; after that the tool finishes on its own. Any
    other action ends before the watchdog's first round."""

    def __init__(self, limit: int = 10) -> None:
        self.limit, self.waits = limit, []
        self.running, self.out_of_time = threading.Event(), threading.Event()

    def __call__(self, ended: threading.Event, seconds: float) -> bool:
        give_up = time.monotonic() + 10
        while time.monotonic() < give_up:
            if ended.is_set():
                return True
            if self.running.is_set():
                if len(self.waits) >= self.limit:
                    self.out_of_time.set()
                    return ended.wait(10)
                self.waits.append(seconds)
                return False
            time.sleep(0.002)
        return True


class Proc:
    """A tool process as the deadline guard sees it."""

    def __init__(self) -> None:
        self.stopped = threading.Event()

    def poll(self):
        return 0 if self.stopped.is_set() else None

    def terminate(self) -> None:
        self.stopped.set()

    def kill(self) -> None:
        self.stopped.set()


class SlowFfuf(FakeFfufTool):
    """ffuf that runs until it is stopped or its time is up on the addresses in ``slow``."""

    def __init__(self, wait: Wait, slow=(A,)) -> None:
        super().__init__()
        self.wait, self.slow, self.stopped = wait, slow, []

    def run(self, target, parameters, *, hostname=None, deadline=None, http_services=()):
        if target not in self.slow:
            return super().run(target, parameters, hostname=hostname, deadline=deadline, http_services=http_services)
        proc = Proc()
        with interrupt.tracking(proc):
            self.wait.running.set()
            try:
                give_up = time.monotonic() + 10
                while not (proc.stopped.is_set() or self.wait.out_of_time.is_set()) and time.monotonic() < give_up:
                    time.sleep(0.002)
            finally:
                self.wait.running.clear()
        if proc.stopped.is_set():
            self.stopped.append(target)
            self.calls.append((target, tuple(http_services), hostname))
            return ToolOutput({"status": "error", "error": {"code": "deadline_reached", "message": "stopped"}},
                              raw="partial ffuf output", status="deadline_reached")
        return super().run(target, parameters, hostname=hostname, deadline=deadline, http_services=http_services)


class DenyChecks(Gate):
    """Denies the gate checks numbered in ``deny`` (as out of scope)."""

    deny: frozenset[int] = frozenset()
    checks = 0

    def check(self, target, *, audit):
        self.checks += 1
        if self.checks in self.deny:
            return super().check("192.0.2.200", audit=audit)
        return super().check(target, audit=audit)


def _box(tmp_path, *, probe=None, head=None, wait=None, gate_cls=Gate, **extra):
    wait = wait or Wait()
    eng = parse_engagement(yaml.safe_dump(_engagement_data((A, B, "dvwa.test", "shop.test"), **extra)))
    log = AuditLog.for_engagement(eng, tmp_path / "audit")
    gate = gate_cls(eng, resolver=lambda h: [NAMES[h]], audit_pin=log.record_dns_pin)
    ffuf = SlowFfuf(wait)
    box = GatedToolbox(eng, gate, log, [FakeNmapTool(), FakeHttpxTool(), ffuf], approver=Yes(),
                       probe=probe or Script(), head=head or Script(), watchdog_wait=wait)
    return box, log, ffuf, wait


def _slow_ffuf(box, target=A):
    """nmap, httpx, then the slow ffuf on ``target``: the ffuf result."""
    for n, tool in enumerate(("nmap", "httpx"), 1):
        assert box.execute(ToolAction(tool, target, {}), iteration=n).executed
    return box.execute(ToolAction("ffuf", target, {}), iteration=3)


def _events(log, *names):
    return [e for e in read_log(log.path) if e.event in names]


# --- the stop rule and the cadence --------------------------------------------------------------

def _round(*connects, head=None, sent=True):
    rnd = {"sent": sent, "results": [{"port": 80 + i, "result": r} for i, r in enumerate(connects)]}
    if head is not None:
        rnd["head"] = {"url": "http://203.0.113.11:80/", "result": head}
    return rnd


@pytest.mark.parametrize("rnd, verdict", [
    (_round(ANSWERED, SILENT), "answered"),
    (_round(SILENT, SILENT), "silent"),
    (_round(ANSWERED, REFUSED), "refused"),
    (_round(ANSWERED, "reset"), "refused"),
    (_round(ANSWERED, head=NO_ANSWER), "silent"),
    (_round(ANSWERED, head=ANSWERED), "answered"),
    (_round(SILENT, sent=False), "not sent"),
])
def test_a_round_is_refused_silent_answered_or_not_sent(rnd, verdict):
    assert round_verdict(rnd) == verdict


def _scripted(*rounds):
    it = iter(rounds)
    return Watchdog(RULES, lambda n, ran_s: next(it))


def test_no_round_before_the_start_then_one_every_interval():
    sent = []
    dog = Watchdog(RULES, lambda n, ran_s: sent.append((n, ran_s)) or _round(ANSWERED))
    for second in range(0, 151, 5):
        assert dog.tick(second) is False
    assert sent == [(1, 60), (2, 90), (3, 120), (4, 150)]


def test_the_local_loop_keeps_the_cadence_whatever_a_round_takes():
    now = {"s": 0.0}
    waits = []

    def ended(seconds):
        waits.append(seconds)
        now["s"] += seconds
        return len(waits) > 3

    def slow_round(n, ran_s):
        now["s"] += 12  # a silent port and a HEAD that waited
        return _round(ANSWERED)

    dog = Watchdog(RULES, slow_round)
    dog.run_local(ended, lambda: now["s"], lambda: None)
    assert waits == [60, 18, 18, 18]
    assert [r["ran_s"] for r in dog.rounds] == [60, 90, 120]


def test_a_refused_port_stops_after_one_round():
    dog = _scripted(_round(ANSWERED, REFUSED))
    assert dog.tick(60) is True and dog.stopped
    assert dog.stop_reason == "round 1: 80/tcp answered, 81/tcp refused"


def test_silent_ports_stop_after_two_rounds_in_a_row():
    dog = _scripted(_round(SILENT), _round(SILENT))
    assert dog.tick(60) is False and dog.streak == 1
    assert dog.tick(90) is True
    assert dog.stop_reason == ("2 round(s) in a row without an answer: round 1: 80/tcp silent; "
                               "round 2: 80/tcp silent")


def test_one_blip_does_not_stop_the_tool():
    dog = _scripted(_round(SILENT), _round(ANSWERED), _round(SILENT), _round(ANSWERED))
    assert [dog.tick(s) for s in (60, 90, 120, 150)] == [False] * 4
    assert not dog.stopped and dog.streak == 0


def test_a_head_with_no_answer_counts_as_silent():
    dog = _scripted(_round(ANSWERED, head=NO_ANSWER), _round(ANSWERED, head=NO_ANSWER))
    assert dog.tick(60) is False and dog.tick(90) is True


def test_a_round_not_sent_is_neither_an_answer_nor_a_failure():
    dog = _scripted(_round(SILENT), _round(sent=False), _round(SILENT))
    assert dog.tick(60) is False and dog.streak == 1
    assert dog.tick(90) is False and dog.streak == 1  # not reset, not counted
    assert dog.tick(120) is True


def test_a_probe_error_is_not_a_failure():
    def broken(n, ran_s):
        raise OSError("bug")

    dog = Watchdog(RULES, broken)
    assert [dog.tick(s) for s in (60, 90, 120)] == [False] * 3
    assert [r["verdict"] for r in dog.rounds] == ["not sent"] * 3


# --- a local tool -----------------------------------------------------------------------------

def test_no_probe_before_the_start_when_the_tool_ends_first(tmp_path):
    probe, head = Script(), Script()
    box, log, ffuf, wait = _box(tmp_path, probe=probe, head=head, wait=Wait(limit=0))
    result = _slow_ffuf(box)
    assert result.executed and result.status == "ok" and wait.waits == [] and ffuf.stopped == []
    assert probe.calls == [] and head.calls == []
    assert _events(log, "watchdog_round", "watchdog_stop") == []


def test_the_rounds_wait_the_start_then_the_interval(tmp_path):
    box, log, ffuf, wait = _box(tmp_path, wait=Wait(limit=4))
    result = _slow_ffuf(box)
    assert result.status == "ok" and wait.waits == pytest.approx([60, 30, 30, 30], abs=1)  # a round after each
    assert [e.parameters["round"] for e in _events(log, "watchdog_round")] == [1, 2, 3, 4]


def test_a_refused_port_stops_the_tool_after_one_round_and_quarantines_the_address(tmp_path):
    probe = Script(REFUSED)
    box, log, ffuf, wait = _box(tmp_path, probe=probe)
    result = _slow_ffuf(box)
    assert ffuf.stopped == [A] and len(probe.calls) == 1
    assert result.executed and result.outcome is Outcome.TOOL_ERROR and result.status == "target_unresponsive"
    assert result.findings["error"]["code"] == "target_unresponsive"
    assert "stopped by the watchdog" in result.findings["error"]["message"]
    [event] = result.health
    assert event["state"] == "degraded" and event["address"] == A and event["probe"] is None
    [signal] = event["signals"]
    assert signal["code"] == "watchdog_stop" and "round 1: 80/tcp refused" in signal["text"]
    assert box.quarantined() == (A,)
    # the other target carries on
    assert box.execute(ToolAction("nmap", B, {}), iteration=4).executed


def test_silent_ports_stop_the_tool_after_two_rounds(tmp_path):
    probe = Script(SILENT)
    box, log, ffuf, wait = _box(tmp_path, probe=probe)
    result = _slow_ffuf(box)
    assert ffuf.stopped == [A] and len(probe.calls) == 2 and result.status == "target_unresponsive"
    assert box.quarantined() == (A,)


def test_one_blip_does_not_stop_the_tool(tmp_path):
    box, log, ffuf, wait = _box(tmp_path, probe=Script(SILENT, ANSWERED, SILENT, ANSWERED), wait=Wait(limit=5))
    result = _slow_ffuf(box)
    assert ffuf.stopped == [] and result.status == "ok" and result.health == ()
    assert [e.parameters["verdict"] for e in _events(log, "watchdog_round")] == [
        "silent", "answered", "silent", "answered", "answered"]


def test_a_head_with_no_answer_stops_the_tool_after_two_rounds(tmp_path):
    head = Script(NO_ANSWER)
    box, log, ffuf, wait = _box(tmp_path, head=head)
    result = _slow_ffuf(box, "dvwa.test")
    assert ffuf.stopped == [A] and result.status == "target_unresponsive"
    address, port, scheme, hostname, timeout = head.calls[0]
    assert (address, port, scheme, hostname) == (A, 80, "http", "dvwa.test") and timeout == 10.0


def test_a_round_the_gate_denies_is_not_a_failure(tmp_path):
    DenyChecks.deny = frozenset({5})  # nmap, httpx, ffuf, round 1; round 2 is denied
    probe = Script(SILENT, SILENT)
    box, log, ffuf, wait = _box(tmp_path, probe=probe, gate_cls=DenyChecks)
    result = _slow_ffuf(box)
    assert ffuf.stopped == [A] and len(probe.calls) == 2 and result.status == "target_unresponsive"
    denied = [e for e in _events(log, "gate_decision") if e.parameters.get("watchdog") and not e.allowed]
    assert [e.parameters["round"] for e in denied] == [2]
    rounds = [e.parameters["round"] for e in _events(log, "watchdog_round")]
    assert rounds == [1, 3]  # round 2 was not sent: no probe, no round entry
    [stop] = _events(log, "watchdog_stop")
    assert [r["verdict"] for r in stop.parameters["rounds"]] == ["silent", "not sent", "silent"]


def test_the_rounds_and_the_stop_are_audited(tmp_path):
    box, log, ffuf, wait = _box(tmp_path, probe=Script(REFUSED))
    _slow_ffuf(box)
    entries = read_log(log.path)
    [check] = [e for e in entries if e.event == "gate_decision" and e.parameters.get("watchdog")]
    assert check.tool == "watchdog" and check.allowed and check.parameters["round"] == 1
    assert check.parameters["address"] == A and check.parameters["ports"] == [80]
    assert check.parameters["head"] == f"http://{A}:80/"
    [rnd] = [e for e in entries if e.event == "watchdog_round"]
    assert rnd.tool == "ffuf" and rnd.parameters["verdict"] == "refused"
    assert rnd.parameters["results"] == [{"port": 80, "result": "refused"}]
    assert rnd.reason == f"80/tcp refused, HEAD http://{A}:80/ answered"
    [stop] = [e for e in entries if e.event == "watchdog_stop"]
    assert stop.tool == "ffuf" and stop.parameters["stop_reason"].startswith("round 1:")
    assert "its partial output is not used" in stop.reason
    names = [e.event for e in entries]
    assert names.index("gate_decision", names.index("watchdog_round") - 1) < names.index("watchdog_round") \
        < names.index("watchdog_stop") < names.index("action_executed", names.index("watchdog_stop")) \
        < names.index("target_degraded")


def test_a_healthy_action_is_unchanged(tmp_path):
    box, log, ffuf, wait = _box(tmp_path, wait=Wait(limit=3))
    result = _slow_ffuf(box)
    assert result.status == "ok" and result.health == () and ffuf.stopped == []
    assert box.quarantined() == ()
    assert [e.parameters["verdict"] for e in _events(log, "watchdog_round")] == ["answered"] * 3
    assert _events(log, "watchdog_stop", "target_degraded", "target_suspect") == []


def test_a_plugin_cannot_report_a_watchdog_stop():
    assert checked_signals([{"kind": "watchdog", "address": A, "detail": "round 1: 80/tcp refused"}]) == []


# --- a whole run: the stream and the report ---------------------------------------------------

def test_a_run_shows_the_probe_and_health_lines_and_the_other_target_carries_on(tmp_path, monkeypatch):
    wait = Wait()
    monkeypatch.setattr(op06d.tools, "watchdog_wait_for_end", wait)
    monkeypatch.setattr(op06d.tools.health_probe, "tcp_connect",
                        lambda address, port, timeout: SILENT if address == A else ANSWERED)
    out = io.StringIO()
    activity = ActivityStream(out, colour=False)
    tools = [FakeNmapTool(), FakeHttpxTool(), SlowFfuf(wait), FakeNucleiTool()]
    summary = run_engagement(_engagement(tmp_path / "e.yaml", ["dvwa.test", "shop.test"]), tmp_path / "out",
                             tools=tools, resolver=lambda h: [NAMES[h]], non_interactive=True, run_now=True,
                             activity=activity)
    assert summary.status == "completed"
    assert tools[2].stopped == [A] and [c[0] for c in tools[3].calls] == [B]
    probes = [e for e in activity.events if e.kind == "probe"]
    assert [p.colour for p in probes] == ["red", "red"]
    assert probes[0].text.endswith(f"watchdog round 1 of {A} (ffuf running 0s): 80/tcp silent, "
                                   f"HEAD http://{A}:80/ answered")
    [alert] = [e for e in activity.events if e.kind == "health"]
    assert alert.colour == "red" and alert.fields["address"] == A
    assert "the watchdog stopped ffuf (2 round(s) in a row without an answer: round 1: 80/tcp silent" in alert.text
    with EvidenceStore.read_snapshot(summary.evidence_db_path) as store:
        run = store.reconstruct_run(summary.run_id)
    md = render_markdown(build_report(run))
    assert "stopped by the watchdog when the target stopped answering" in md


def test_a_healthy_run_has_no_probe_line(tmp_path, monkeypatch):
    wait = Wait(limit=3)
    monkeypatch.setattr(op06d.tools, "watchdog_wait_for_end", wait)
    activity = ActivityStream(io.StringIO(), colour=False)
    tools = [FakeNmapTool(), FakeHttpxTool(), SlowFfuf(wait), FakeNucleiTool()]
    summary = run_engagement(_engagement(tmp_path / "e.yaml", ["dvwa.test", "shop.test"]), tmp_path / "out",
                             tools=tools, resolver=lambda h: [NAMES[h]], non_interactive=True, run_now=True,
                             activity=activity)
    assert summary.status == "completed" and summary.executed == 8
    assert not [e for e in activity.events if e.kind in ("probe", "health")]
    assert len(_events_at(summary.audit_log_path, "watchdog_round")) == 3


def _events_at(path, name):
    return [e for e in read_log(path) if e.event == name]


# --- a remote scan ----------------------------------------------------------------------------

@pytest.fixture
def with_fake(monkeypatch):
    monkeypatch.setattr(op06d.registry, "REGISTRY", Registry((*SHIPPED_PLUGINS, fake.PLUGIN)))


def _remote_box(tmp_path, probe):
    clock = fake.FakeClock()
    eng = parse_engagement(yaml.safe_dump(_remote_data(clock() - timedelta(hours=1), clock() + timedelta(hours=1))))
    service = fake.FakeService(clock=clock, duration_s=600)
    [tool] = [t for t in build_tools(eng, options={fake.NAME: {"service": service, "submit": None}})
              if t.name == fake.NAME]
    log = AuditLog.for_engagement(eng, tmp_path / "audit", clock=clock)
    gate = Gate(eng, resolver=lambda h: [REMOTE_IP], audit_pin=log.record_dns_pin, now=clock)
    box = GatedToolbox(eng, gate, log, [FakeNmapTool(), tool], approver=Approver(), sleep=clock.advance,
                       probe=probe, head=Script())
    assert box.execute(ToolAction("nmap", REMOTE_IP, {}), iteration=1).executed
    return box, log, service


def test_a_remote_scan_is_stopped_from_its_poll_loop_and_keeps_its_partial_results(with_fake, tmp_path):
    probe = Script(ANSWERED, ANSWERED, REFUSED)  # rounds at 60 s, 90 s and 120 s
    box, log, service = _remote_box(tmp_path, probe)
    result = box.execute(ToolAction(fake.NAME, REMOTE_IP, {}), iteration=2)
    assert len(probe.calls) == 3
    assert result.executed and result.status == "target_unresponsive"
    assert result.findings["partial"] is True and result.findings["coverage"]["stopped_by"] == "watchdog"
    assert [r["port"] for r in result.findings["results"]] == [22]  # 10% reached, 60% not
    [task] = service.tasks.values()
    assert task.state == "Stopped"
    [stopped] = _events(log, "scan_stopped")
    assert stopped.parameters["by"] == "watchdog" and stopped.parameters["partial"] is True
    [stop] = _events(log, "watchdog_stop")
    assert "its partial results are kept" in stop.reason
    [event] = result.health
    assert event["state"] == "degraded" and [s["code"] for s in event["signals"]] == ["watchdog_stop"]
    assert box.quarantined() == (REMOTE_IP,)


def test_a_healthy_remote_scan_is_unchanged(with_fake, tmp_path):
    probe = Script(ANSWERED)
    box, log, service = _remote_box(tmp_path, probe)
    result = box.execute(ToolAction(fake.NAME, REMOTE_IP, {}), iteration=2)
    assert result.status == "ok" and result.findings["partial"] is False and result.health == ()
    assert len(probe.calls) == len(_events(log, "watchdog_round")) > 10
    assert _events(log, "watchdog_stop", "target_degraded") == []


# --- the HTTP HEAD ----------------------------------------------------------------------------

@dataclasses.dataclass
class Server:
    port: int
    requests: list[bytes]


@pytest.fixture
def server():
    """A server on 127.0.0.1 that answers each request, or never when ``mute``."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    listener.settimeout(5)
    state = Server(listener.getsockname()[1], [])
    mute = threading.Event()
    done = threading.Event()

    def serve():
        while not done.is_set():
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(2)
                try:
                    state.requests.append(conn.recv(4096))
                    if mute.is_set():
                        done.wait(2)
                    else:
                        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                except OSError:
                    pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    state.mute = mute  # type: ignore[attr-defined]
    yield state
    done.set()
    listener.close()
    thread.join(5)


def test_the_head_answers_with_the_host_header(server):
    assert real_http_head("127.0.0.1", server.port, "http", "dvwa.test", 3.0) == ANSWERED
    request = server.requests[0].decode()
    assert request.startswith("HEAD / HTTP/1.1\r\n") and f"\r\nHost: dvwa.test:{server.port}\r\n" in request


def test_a_head_that_gets_no_answer_says_so(server):
    server.mute.set()
    assert real_http_head("127.0.0.1", server.port, "http", None, 0.5) == NO_ANSWER


def test_a_head_to_a_closed_port_is_refused():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]  # closed once the block ends
    # 6 s: Windows retries a refused connect for about 2 s before it says so
    assert real_http_head("127.0.0.1", port, "http", None, 6.0) == REFUSED


def test_the_head_goes_to_an_address_only():
    assert real_http_head("dvwa.test", 80, "http", None, 1.0).startswith("not sent: ")


def test_an_https_head_counts_a_tls_handshake_failure_as_an_answer(server):
    # the plain-HTTP server answers the TLS ClientHello with HTTP: the handshake fails, so something answered
    assert real_http_head("127.0.0.1", server.port, "https", "dvwa.test", 3.0) == ANSWERED
