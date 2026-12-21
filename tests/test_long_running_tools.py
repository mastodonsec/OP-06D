# SPDX-License-Identifier: AGPL-3.0-or-later
"""Long-running remote tools (op06d.remote), proven with the fake remote tool
in ``tests/fake_remote_tool.py``: the plugin declaration, the remote handle's
stop path (worker threads, never the signal handler), the deadline stop and
the deadline guard, partial results, the target list and rate checks, the audit
events, recovery by ``op06d runs --close`` and the credential rules."""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import signal
import sqlite3
import threading
import time
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

import fake_remote_tool as fake
import op06d.cli as cli
import op06d.registry
from op06d import interrupt, remote
from op06d.activity import ActivityStream
from op06d.audit import AuditLog, read_log
from op06d.cli import run_engagement
from op06d.engagement import EngagementError, load_engagement, parse_engagement, read_credential
from op06d.evidence import EvidenceStore
from op06d.gate import Gate
from op06d.redaction import REDACTED, scrub_text
from op06d.registry import SHIPPED_PLUGINS, build_tools
from op06d.toolchain import TOOLCHAIN_ENV
from op06d.toolplugin import PER_ADDRESS, BuildContext, LongRunning, PlanStep, Registry, ToolPlugin, active_registry
from op06d.tools import (
    PREVIEW_ALLOWED,
    PREVIEW_APPROVAL,
    PREVIEW_REFUSED,
    Risk,
    GatedToolbox,
    Outcome,
    ToolAction,
    tool_environment,
)

IP = "203.0.113.5"
OTHER_IP = "198.51.100.7"
ENV = "FAKESCAN_PASSWORD"


@pytest.fixture(autouse=True)
def _host_mode(monkeypatch):
    monkeypatch.delenv(TOOLCHAIN_ENV, raising=False)
    monkeypatch.setenv(ENV, fake.SECRET)
    fake.SERVICES.clear()
    yield
    fake.SERVICES.clear()


@pytest.fixture
def with_fake(monkeypatch):
    """The shipped plugins plus the fake remote tool, for this test only."""
    registry = Registry((*SHIPPED_PLUGINS, fake.PLUGIN))
    monkeypatch.setattr(op06d.registry, "REGISTRY", registry)
    return registry


def _fast(monkeypatch, *, poll: float = 0.01, stop_lead: int = remote.MIN_STOP_LEAD_S) -> None:
    """The fake plugin with a short real-time poll, for whole runs on the real clock."""
    plugin = dataclasses.replace(
        fake.PLUGIN, long_running=dataclasses.replace(fake.LONG_RUNNING, poll_interval_s=poll,
                                                      stop_lead_seconds=stop_lead))
    monkeypatch.setattr(op06d.registry, "REGISTRY", Registry((*SHIPPED_PLUGINS, plugin)))


def _data(start: datetime, end: datetime, *, max_rps: int = 50, credentials: bool = True,
          in_scope: list[str] | None = None, allow_uncapped: bool = True) -> dict:
    data = {
        "engagement": "remote-test",
        "authorization": {
            "client": "Test Client", "signed_scope_ref": "SOW-1", "authorized_by": "ops@example.com",
            "window": [start.isoformat(), end.isoformat()],
        },
        "scope": {"in_scope": in_scope or [IP, "app.example.test"], "out_of_scope": []},
        "intensity": {"max_rps": max_rps, "destructive": False},
        "objective": "recon",
    }
    if allow_uncapped:  # the fake tool has no packets-per-second cap
        data["intensity"]["allow_uncapped"] = [fake.NAME]
    if credentials:
        data["tool_credentials"] = {fake.NAME: {"ref": "gmp-admin", "source": f"env:{ENV}"}}
    return data


class Approver:
    def __init__(self, answer: bool = True) -> None:
        self.answer = answer
        self.requests = []

    def approve(self, request) -> bool:
        self.requests.append(request)
        return self.answer


@dataclasses.dataclass
class Box:
    box: GatedToolbox
    log: AuditLog
    clock: fake.FakeClock
    service: fake.FakeService
    approver: Approver
    tool: fake.FakeRemoteTool

    def run(self, target: str = IP, **parameters):
        return self.box.execute(ToolAction(fake.NAME, target, dict(parameters)), iteration=1)

    def events(self) -> list:
        return read_log(self.log.path)  # verifies the hash chain


def _box(tmp_path, *, seconds_left: float = 3600, max_rps: int = 50, duration_s: float = 600,
         approver: Approver | None = None, sleep_hook=None, submit=None, service=None,
         allow_uncapped: bool = True, threshold: Risk = Risk.INTRUSIVE) -> Box:
    clock = fake.FakeClock()
    eng = parse_engagement(yaml.safe_dump(_data(clock() - timedelta(hours=1),
                                                clock() + timedelta(seconds=seconds_left), max_rps=max_rps,
                                                allow_uncapped=allow_uncapped)))
    service = service or fake.FakeService(clock=clock, duration_s=duration_s)
    service.clock = clock
    [tool] = [t for t in build_tools(eng, options={fake.NAME: {"service": service, "submit": submit}})
              if t.name == fake.NAME]
    log = AuditLog.for_engagement(eng, tmp_path / "audit", clock=clock)
    gate = Gate(eng, resolver=lambda h: [IP], audit_pin=log.record_dns_pin, now=clock)

    def sleep(seconds: float) -> None:
        clock.advance(seconds)
        if sleep_hook is not None:
            sleep_hook()

    approver = approver or Approver()
    box = GatedToolbox(eng, gate, log, [tool], approver=approver, sleep=sleep, approval_threshold=threshold)
    return Box(box, log, clock, service, approver, tool)


def _kinds(events, start: str = "gate_decision") -> list[str]:
    names = [e.event for e in events]
    return names[names.index(start):]


# --- the declaration ----------------------------------------------------------------------

def test_a_long_running_plugin_must_be_fixed_plan_only():
    with pytest.raises(ValueError, match="must be fixed_plan_only"):
        dataclasses.replace(fake.PLUGIN, fixed_plan_only=False)


def test_a_long_running_plugin_lists_its_rate_floor_refusal_under_a_limitation():
    assert fake.PLUGIN.refusal_limitations["rate_below_floor"] == "fakescan_not_run"
    assert fake.PLUGIN.refusal_limitations["uncapped_not_authorized"] == "fakescan_not_run"  # no rate cap
    custom = dataclasses.replace(fake.PLUGIN, refusal_limitations={"rate_below_floor": "fakescan_skipped"})
    assert custom.refusal_limitations["rate_below_floor"] == "fakescan_skipped"


@pytest.mark.parametrize("field, value", [
    ("min_run_seconds", 0), ("stop_lead_seconds", -1), ("rate_floor", 0), ("poll_interval_s", 0),
    ("credential_names", ("not a name",)), ("recovery_stop", None), ("min_run_seconds", True),
    ("max_result_rows", 0), ("max_result_rows", remote.MAX_RESULT_ROWS + 1), ("max_result_rows", True),
    ("max_result_bytes", 0), ("max_result_bytes", remote.MAX_RESULT_BYTES + 1),
])
def test_long_running_values_are_checked(field, value):
    with pytest.raises(ValueError):
        dataclasses.replace(fake.LONG_RUNNING, **{field: value})


def test_the_stop_lead_has_a_floor_so_stop_and_kill_come_before_the_deadline_guard():
    floor = remote.MIN_STOP_LEAD_S
    assert floor == 6 and floor >= interrupt.DEADLINE_STOP_LEAD_S + interrupt.TERMINATE_GRACE_S
    with pytest.raises(ValueError, match="stop_lead_seconds must be a positive integer, got 0"):
        dataclasses.replace(fake.LONG_RUNNING, stop_lead_seconds=0)
    for lead in (1, floor - 1):
        with pytest.raises(ValueError, match=f"stop_lead_seconds must be at least {floor}"):
            dataclasses.replace(fake.LONG_RUNNING, stop_lead_seconds=lead)
    assert dataclasses.replace(fake.LONG_RUNNING, stop_lead_seconds=floor).stop_lead_seconds == floor


def test_the_result_caps_default_to_remote_py_and_may_only_go_lower():
    assert (fake.LONG_RUNNING.max_result_rows, fake.LONG_RUNNING.max_result_bytes) == (1_000, 5_000_000)
    lower = dataclasses.replace(fake.LONG_RUNNING, max_result_rows=2, max_result_bytes=4096)
    assert (lower.max_result_rows, lower.max_result_bytes) == (2, 4096)


def test_the_remote_handle_owns_poll_terminate_and_kill():
    for name in ("poll", "terminate", "kill"):
        with pytest.raises(TypeError, match=f"may not override RemoteHandle.{name}"):
            type("Bad", (remote.RemoteHandle,), {name: lambda self: None})


def test_openvas_is_the_only_shipped_long_running_plugin_and_the_fake_is_not_shipped():
    assert [p.name for p in SHIPPED_PLUGINS if p.long_running is not None] == ["openvas"]
    assert fake.PLUGIN not in SHIPPED_PLUGINS and fake.NAME not in op06d.registry.REGISTRY.names


def test_the_llm_planner_never_gets_a_long_running_tool(with_fake, tmp_path):
    now = datetime.now(timezone.utc)
    eng = parse_engagement(yaml.safe_dump(_data(now - timedelta(hours=1), now + timedelta(hours=1))))
    assert fake.NAME in [t.name for t in build_tools(eng)]
    assert fake.NAME not in [t.name for t in build_tools(eng, planner="llm")]


# --- a whole scan ---------------------------------------------------------------------------

def test_a_finished_scan_is_audited_in_order_and_keeps_every_result(with_fake, tmp_path):
    b = _box(tmp_path)
    result = b.run()
    assert result.outcome is Outcome.EXECUTED and result.status == "ok", result
    assert [r["port"] for r in result.findings["results"]] == [22, 80, 443]
    assert result.findings["partial"] is False and result.findings["coverage"]["partial"] is False
    events = b.events()
    kinds = _kinds(events)
    assert kinds[:3] == ["gate_decision", "pre_approved", "scan_started"]
    assert kinds[-2:] == ["scan_finished", "action_executed"]
    assert set(kinds[3:-2]) == {"scan_progress"}
    started = next(e for e in events if e.event == "scan_started")
    assert started.parameters["task_id"] == "task-0001"
    assert started.parameters["config"] == "fake-full"
    assert started.parameters["limits"] == {"max_checks": 10, "max_hosts": 1}
    assert started.parameters["deadline_of"] == "authorization window end"
    assert started.parameters["credentials"] == ["gmp-admin"]
    executed = events[-1]
    assert "limits=max_checks=10,max_hosts=1 remote_task=task-0001" in executed.reason
    assert "partial" not in executed.reason
    percents = [e.parameters["percent"] for e in events if e.event == "scan_progress"]
    assert percents == sorted(percents) and percents[-1] == 100
    # the service saw exactly the pinned address and the mapped limits
    [task] = b.service.tasks.values()
    assert task.targets == (IP,) and task.limits == {"max_checks": 10, "max_hosts": 1}
    # the results are read before the connection is closed, and it is closed once
    names = [c for c, _ in b.service.calls]
    assert names[-2:] == ["results", "close"] and names.count("close") == 1


def test_progress_is_audited_every_60_seconds_when_nothing_changes(with_fake, tmp_path):
    calls = {"n": 0}

    def finish_after_a_while():
        calls["n"] += 1
        if calls["n"] == 9:  # the service jumps to Done
            b.service.tasks["task-0001"].started_at = b.clock() - timedelta(seconds=20_000_000)

    b = _box(tmp_path, duration_s=10_000_000, sleep_hook=finish_after_a_while)  # 0% "Requested" until then
    b.run()
    progress = [e for e in b.events() if e.event == "scan_progress"]
    # 30 s polls: one entry at the start, then one every 60 s (every second poll), then the change to Done.
    times = [datetime.fromisoformat(e.ts.replace("Z", "+00:00")) for e in progress]
    gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
    assert gaps[:-1] and all(g == 60 for g in gaps[:-1]), gaps
    assert progress[-1].parameters["state"] == "Done"


def test_a_hostname_target_scans_the_pinned_address(with_fake, tmp_path):
    b = _box(tmp_path)
    result = b.run("app.example.test")
    assert result.status == "ok"
    [task] = b.service.tasks.values()
    assert task.targets == (IP,)
    assert {r["host"] for r in result.findings["results"]} == {IP}


# --- the deadline -----------------------------------------------------------------------------

def test_the_deadline_stop_ends_the_scan_before_the_deadline_and_keeps_partial_results(with_fake, tmp_path):
    b = _box(tmp_path, seconds_left=400, duration_s=600)
    result = b.run()
    assert result.executed and result.status == "deadline_reached"
    assert result.findings["partial"] is True
    assert [r["port"] for r in result.findings["results"]] == [22, 80]  # 10% and 60% reached, not 95%
    coverage = result.findings["coverage"]
    assert coverage["stopped_by"] == "deadline" and coverage["deadline_of"] == "authorization window end"
    # stopped before the deadline: at the deadline less the plugin's stop lead
    [task] = b.service.tasks.values()
    assert task.state == "Stopped"
    assert ("stop", "op06d-remote-stop") in b.service.calls
    events = b.events()
    stopped = next(e for e in events if e.event == "scan_stopped")
    assert stopped.parameters["by"] == "deadline" and stopped.parameters["partial"] is True
    assert stopped.parameters["remote_stop"] == "confirmed"
    assert datetime.fromisoformat(stopped.ts.replace("Z", "+00:00")) < b.clock.t + timedelta(seconds=10)
    kinds = _kinds(events)
    assert kinds[-2:] == ["scan_stopped", "action_executed"] and "scan_finished" not in kinds
    assert "remote_task=task-0001 partial" in events[-1].reason


def test_the_deadline_guard_stays_the_backstop(with_fake, tmp_path):
    fired = {"n": 0}

    def fire_the_guard():
        fired["n"] += 1
        if fired["n"] == 2:
            interrupt._deadline.fire()  # noqa: SLF001 - the backstop, as its timer would

    b = _box(tmp_path, sleep_hook=fire_the_guard)
    result = b.run()
    assert result.status == "deadline_reached" and result.findings["partial"] is True
    assert ("stop", "op06d-remote-stop") in b.service.calls


def test_a_window_shorter_than_the_minimum_run_is_refused_before_the_gate(with_fake, tmp_path):
    b = _box(tmp_path, seconds_left=200)
    result = b.run()
    assert result.outcome is Outcome.DENIED and not result.executed
    assert result.decision.reason.startswith(
        "deny: window_too_short: fakescan needs 300s to run plus its 10s stop lead (310s) and 200s are left")
    assert b.service.calls == [] and b.approver.requests == []
    preview = b.box.preview(ToolAction(fake.NAME, IP, {}))
    assert preview.decision == PREVIEW_REFUSED and "window_too_short" in preview.reason


@pytest.mark.parametrize("seconds_left, refused", [(309, True), (310, False)])
def test_the_window_check_includes_the_stop_lead(with_fake, tmp_path, seconds_left, refused):
    # min_run_seconds 300 + stop_lead_seconds 10: the deadline stop ends the scan at the deadline less 10 s
    b = _box(tmp_path, seconds_left=seconds_left)
    preview = b.box.preview(ToolAction(fake.NAME, IP, {}))
    if refused:
        assert preview.decision == PREVIEW_REFUSED
        assert "needs 300s to run plus its 10s stop lead (310s) and 309s are left" in preview.reason
    else:
        assert preview.decision == PREVIEW_ALLOWED  # not refused: pre-approved, it goes on to the gate


# --- rate ---------------------------------------------------------------------------------------

def test_a_rate_below_the_floor_is_refused_before_the_gate_with_a_limitation(with_fake, tmp_path):
    b = _box(tmp_path, max_rps=4)
    result = b.run()
    assert result.outcome is Outcome.DENIED
    assert result.decision.reason == ("deny: rate_below_floor: fakescan runs at max_rps 5 or more, and the "
                                      "engagement sets max_rps 4")
    assert b.service.calls == [] and b.approver.requests == []
    assert [e.event for e in b.events()][-1] == "gate_decision"  # refused, nothing else written
    kind, text = active_registry().refusal_limitation(fake.NAME, result.decision.reason)
    assert kind == "fakescan_not_run" and text.startswith("fakescan runs at max_rps 5")


PRE_APPROVED = ("pre-approved by the engagement (authorized_by ops@example.com, SOW-1): fakescan has no "
                "packets-per-second cap; max_rps=5 sets its limits to max_checks=1,max_hosts=1")


def test_a_tool_without_a_rate_cap_listed_in_allow_uncapped_runs_pre_approved(with_fake, tmp_path):
    b = _box(tmp_path, max_rps=5, approver=Approver(answer=False))
    preview = b.box.preview(ToolAction(fake.NAME, IP, {}))
    assert preview.decision == PREVIEW_ALLOWED and preview.approval_reasons == ()
    assert preview.pre_approved == PRE_APPROVED
    result = b.run()
    assert result.outcome is Outcome.EXECUTED and b.approver.requests == []  # nobody was asked
    assert result.decision.reason.endswith("; " + PRE_APPROVED)
    events = b.events()
    [gate] = [e for e in events if e.event == "gate_decision"]
    assert gate.allowed is True and gate.parameters["pre_approved"] == PRE_APPROVED
    [pre] = [e for e in events if e.event == "pre_approved"]
    assert pre.allowed is True and pre.tool == fake.NAME and pre.target == repr(IP) and pre.reason == PRE_APPROVED
    assert {k: pre.parameters[k] for k in ("engagement", "authorized_by", "signed_scope_ref", "limits")} == {
        "engagement": "remote-test", "authorized_by": "ops@example.com", "signed_scope_ref": "SOW-1",
        "limits": {"max_checks": 1, "max_hosts": 1}}
    assert not [e for e in events if e.event == "approval"]
    names = [e.event for e in events]
    assert names.index("gate_decision") < names.index("pre_approved") < names.index("scan_started")
    assert result.findings["coverage"]["pre_approved"]["text"] == PRE_APPROVED


def test_a_tool_without_a_rate_cap_not_listed_is_refused_before_anything_reaches_its_service(with_fake, tmp_path):
    b = _box(tmp_path, max_rps=5, allow_uncapped=False)
    preview = b.box.preview(ToolAction(fake.NAME, IP, {}))
    reason = ("deny: uncapped_not_authorized: fakescan has no packets-per-second cap and the engagement does "
              "not list it in intensity.allow_uncapped")
    assert preview.decision == PREVIEW_REFUSED and preview.reason == reason
    result = b.run()
    assert result.outcome is Outcome.DENIED and result.decision.reason == reason
    assert b.service.calls == [] and b.approver.requests == []
    assert [e.event for e in b.events()][-1] == "gate_decision"  # refused, nothing else written
    assert active_registry().refusal_limitation(fake.NAME, reason) == (
        "fakescan_not_run", "fakescan has no packets-per-second cap and the engagement does not list it in "
        "intensity.allow_uncapped")


@pytest.mark.parametrize("answer", [True, False])
def test_another_approval_reason_is_still_asked_when_the_tool_is_pre_approved(with_fake, tmp_path, answer):
    b = _box(tmp_path, max_rps=5, approver=Approver(answer=answer), threshold=Risk.ACTIVE_RECON)
    preview = b.box.preview(ToolAction(fake.NAME, IP, {}))
    assert preview.decision == PREVIEW_APPROVAL and preview.approval_reasons == ("risk ACTIVE_RECON",)
    assert preview.pre_approved == PRE_APPROVED
    result = b.run()
    [request] = b.approver.requests
    assert request.approval_reasons == ("risk ACTIVE_RECON",)  # the missing rate cap is not asked
    assert result.outcome is (Outcome.EXECUTED if answer else Outcome.DECLINED)
    events = b.events()
    [approval] = [e for e in events if e.event == "approval"]
    assert approval.parameters["approval"] == ["risk ACTIVE_RECON"]
    assert [e.event for e in events].count("pre_approved") == 1
    if not answer:
        assert b.service.calls == []


# --- the target list -------------------------------------------------------------------------------

def test_a_target_list_other_than_the_pinned_address_is_refused(with_fake, tmp_path):
    b = _box(tmp_path, submit=[IP, OTHER_IP])
    result = b.run()
    assert result.outcome is Outcome.DENIED and not result.executed
    assert result.decision.reason == ("deny: remote_targets_mismatch: fakescan would submit 203.0.113.5, "
                                      "198.51.100.7, and the gate pinned 203.0.113.5")
    assert [c for c, _ in b.service.calls] == ["close"]  # nothing was created on the service
    assert "scan_started" not in [e.event for e in b.events()]


def test_results_for_another_address_are_dropped(with_fake, tmp_path):
    service = fake.FakeService()
    service.planned.append((20, OTHER_IP, 25, "SMTP open relay", "high"))
    b = _box(tmp_path, service=service)
    result = b.run()
    assert result.status == "off_target_activity"
    assert {r["host"] for r in result.findings["results"]} == {IP}
    assert result.findings["off_target_results"] == 1


# --- the stop path --------------------------------------------------------------------------------

def test_ctrl_c_stops_the_remote_task_on_a_worker_thread_not_in_the_signal_handler(with_fake, tmp_path):
    handled: list[tuple[str, float]] = []
    release = threading.Event()
    controller = interrupt.StopController(grace=5.0, force_exit=lambda code: None)
    real_request = controller.request

    def request(signum):
        handled.append((threading.current_thread().name, time.monotonic()))
        real_request(signum)

    controller.request = request  # the installed handler calls it
    sleeps = {"n": 0}

    def ctrl_c():
        sleeps["n"] += 1
        if sleeps["n"] == 3:
            threading.Timer(0.3, release.set).start()
            signal.raise_signal(signal.SIGINT)

    service = fake.FakeService(stop_gate=release)
    b = _box(tmp_path, sleep_hook=ctrl_c, service=service)
    with controller.active():
        result = b.run()
    stop_calls = [(name, thread) for name, thread in b.service.calls if name == "stop"]
    assert handled and handled[0][0] == threading.main_thread().name
    assert stop_calls == [("stop", "op06d-remote-stop")]
    assert threading.main_thread().name != "op06d-remote-stop"
    assert result.executed and result.status == "interrupted" and result.findings["partial"] is True
    assert result.findings["coverage"]["stopped_by"] == "operator"
    events = b.events()
    stopped = next(e for e in events if e.event == "scan_stopped")
    assert stopped.parameters["by"] == "operator" and stopped.parameters["remote_stop"] == "confirmed"
    assert _kinds(events)[-2:] == ["scan_stopped", "action_executed"]
    with pytest.raises(interrupt.RunInterrupted):
        controller.check()  # the run loop's next check ends the run


def test_terminate_and_kill_only_queue_a_request(with_fake):
    service = fake.FakeService(stop_gate=threading.Event())
    handle = fake.FakeHandle(fake.FakeRemoteTool(service), remote.RemoteRequest(IP, None, {}, {}, datetime.now(timezone.utc)))
    handle.task_id = service.create((IP,), "c", {})
    state = remote._attach(handle)  # noqa: SLF001
    began = time.monotonic()
    handle.terminate()  # the remote stop blocks on the service; terminate does not
    handle.kill()
    assert time.monotonic() - began < 0.1
    assert handle.poll() is None
    service.stop_gate.set()
    assert state.confirmed.wait(2)
    assert handle.poll() == 1
    state.close()


def test_kill_escalates_only_after_the_terminate_grace(with_fake, tmp_path):
    release = threading.Event()
    controller = interrupt.StopController(grace=0.2, force_exit=lambda code: None)
    sleeps = {"n": 0}

    def ctrl_c():
        sleeps["n"] += 1
        if sleeps["n"] == 2:
            threading.Timer(1.0, release.set).start()
            controller.request(signal.SIGINT)

    service = fake.FakeService(stop_gate=release)
    b = _box(tmp_path, sleep_hook=ctrl_c, service=service)
    began = time.monotonic()
    with controller.active():
        result = b.run()
    calls = [c for c in b.service.calls if c[0] in ("stop", "kill")]
    assert calls[:2] == [("stop", "op06d-remote-stop"), ("kill", "op06d-remote-kill")]
    assert result.status == "interrupted"
    assert time.monotonic() - began >= 0.2


def test_a_stop_that_completes_within_the_grace_is_never_killed(with_fake, tmp_path):
    controller = interrupt.StopController(grace=0.5, force_exit=lambda code: None)
    sleeps = {"n": 0}

    def ctrl_c():
        sleeps["n"] += 1
        if sleeps["n"] == 2:
            controller.request(signal.SIGINT)

    b = _box(tmp_path, sleep_hook=ctrl_c)
    with controller.active():
        b.run()
    time.sleep(0.7)
    assert [c[0] for c in b.service.calls if c[0] in ("stop", "kill")] == ["stop"]


def test_a_second_signal_exits_at_once(with_fake, tmp_path):
    exits: list[int] = []
    release = threading.Event()
    controller = interrupt.StopController(grace=5.0, force_exit=exits.append)
    sleeps = {"n": 0}

    def second():
        controller.request(signal.SIGINT)
        release.set()

    def ctrl_c():
        sleeps["n"] += 1
        if sleeps["n"] == 2:
            threading.Timer(0.2, second).start()  # while the remote stop is still waiting
            controller.request(signal.SIGINT)

    b = _box(tmp_path, sleep_hook=ctrl_c, service=fake.FakeService(stop_gate=release))
    with controller.active():
        b.run()
    assert exits == [130]


def test_a_failing_service_stops_the_scan_as_an_error_and_never_leaks_the_credential(with_fake, tmp_path):
    service = fake.FakeService(leak_secret_in_errors=True)

    def outage(n):
        if n == 3:
            service.reachable = False

    service.on_status = outage
    b = _box(tmp_path, service=service)
    result = b.run()
    assert result.status == "remote_error" and result.findings["partial"] is True
    stopped = next(e for e in b.events() if e.event == "scan_stopped")
    assert stopped.parameters["by"] == "error"
    assert fake.SECRET not in b.log.path.read_text(encoding="utf-8")
    assert REDACTED in b.log.path.read_text(encoding="utf-8")
    assert fake.SECRET not in json.dumps(result.raw_output) and fake.SECRET not in json.dumps(result.findings)


# --- whole runs: the report, the activity stream, an operator stop ---------------------------------

def _eng_file(tmp_path: Path, **kw) -> Path:
    now = datetime.now(timezone.utc)
    path = tmp_path / "engagement.yaml"
    tmp_path.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(_data(now - timedelta(hours=1), now + timedelta(hours=2), **kw)),
                    encoding="utf-8")
    return path


def _whole_run(tmp_path, service, **kw):
    eng = _eng_file(tmp_path)
    tool = fake.FakeRemoteTool(service, read_credential(fake.NAME, "gmp-admin", f"env:{ENV}"))
    return run_engagement(eng, tmp_path / "out", tools=[tool], resolver=lambda h: [IP], non_interactive=True,
                          run_now=True, approver=Approver(), notice=lambda line: None,
                          planner=lambda e: [ToolAction(fake.NAME, IP, {})], **kw)


def _report(tmp_path) -> str:
    [html] = list((tmp_path / "out").glob("*.html"))
    return html.read_text(encoding="utf-8")


def test_a_whole_run_reports_the_scan_and_verifies(monkeypatch, tmp_path):
    _fast(monkeypatch)
    lines: list[str] = []
    stream = ActivityStream(_Lines(lines), heartbeat_s=3600)
    summary = _whole_run(tmp_path, fake.FakeService(duration_s=0.3), activity=stream)
    assert summary.status == "completed" and summary.executed == 1
    assert summary.severity_counts == {"medium": 1, "low": 1, "info": 1}
    events = read_log(summary.audit_log_path)
    assert {"scan_started", "scan_finished"} <= {e.event for e in events}
    text = _report(tmp_path)
    assert "fake-full scan of 203.0.113.5 (3 result(s))" in text
    assert any("remote task task-0001 started (config fake-full; limits max_checks=10,max_hosts=1)" in line
               for line in lines), lines
    assert any("remote task task-0001 finished; 3 result(s)" in line for line in lines), lines
    assert _remote_rows(tmp_path) == []  # finished: the record is cleared
    # The gate line says it is pre-approved, and nothing waits for the operator.
    pre = ("pre-approved by the engagement (authorized_by ops@example.com, SOW-1): fakescan has no "
           "packets-per-second cap; max_rps=50 sets its limits to max_checks=10,max_hosts=1")
    assert any(f"allowed fakescan {IP} ({pre})" in line for line in lines), lines
    assert not any("waiting for the operator" in line or "needs approval" in line for line in lines), lines
    for leak in (summary.audit_log_path.read_bytes(), (tmp_path / "out" / "evidence.db").read_bytes(),
                 text.encode(), "\n".join(lines).encode()):
        assert fake.SECRET.encode() not in leak


def test_an_operator_stop_ends_the_run_interrupted_with_partial_results(monkeypatch, tmp_path):
    _fast(monkeypatch)
    controller = interrupt.StopController(grace=0.5, force_exit=lambda code: None)
    service = fake.FakeService(duration_s=2.0)

    def ctrl_c(n):
        task = service.tasks["task-0001"]
        if controller.requested is None and 20 <= service.percent(task) < 60:  # past 10%, before 60%
            controller.request(signal.SIGINT)

    service.on_status = ctrl_c
    summary = _whole_run(tmp_path, service, stop_controller=controller)
    assert summary.status == "interrupted" and summary.executed == 0 and summary.tool_errors == 1
    events = read_log(summary.audit_log_path)
    kinds = [e.event for e in events]
    tail = kinds[kinds.index("scan_started"):]
    assert tail[-4:] == ["scan_stopped", "action_executed", "run_interrupted", "findings_merged"], tail
    assert set(tail[1:-4]) == {"scan_progress"}
    interrupted = events[-2]
    assert interrupted.parameters["in_flight"] is None and interrupted.parameters["not_run"] == []
    with closing(sqlite3.connect(tmp_path / "out" / "evidence.db")) as conn:
        tags = [json.loads(t) for (t,) in conn.execute("SELECT tags_json FROM findings")]
        remaining = conn.execute("SELECT count(*) FROM run_remote_tasks").fetchone()[0]
    assert tags and all("partial" in t for t in tags)
    assert remaining == 0  # the record is cleared when the scan ends
    text = _report(tmp_path)
    assert "Partial: Stopped by the operator" in text
    assert "The results it had read are kept and marked partial" in text


class _Lines:
    def __init__(self, lines: list[str]) -> None:
        self.lines = lines

    def write(self, text: str) -> None:
        self.lines.extend(t for t in text.splitlines() if t)

    def flush(self) -> None:
        pass

    def isatty(self) -> bool:
        return False


def test_the_still_running_line_shows_the_scan_progress():
    stream = ActivityStream(_Lines([]), heartbeat_s=3600)
    entry = type("E", (), {"event": "scan_progress", "parameters": {"percent": 42, "state": "Running"},
                           "tool": fake.NAME, "target": repr(IP), "reason": "Running 42%", "seq": 9,
                           "ts": "2026-12-13T12:00:00.000Z", "allowed": None})()
    stream.on_audit(entry)
    started = datetime.now(timezone.utc) - timedelta(minutes=3)
    assert stream.running_event(started, fake.NAME, "[1/1]").text.endswith("still running (3m; 42% Running)")


# --- recovery ---------------------------------------------------------------------------------------

def _crashed(monkeypatch, tmp_path, service) -> str:
    """A run whose process died while its remote scan ran: the remote task stays recorded."""
    _fast(monkeypatch)

    def die(n):
        if n == 3:
            raise SystemExit(137)

    service.on_status = die
    monkeypatch.setattr(EvidenceStore, "clear_remote_task", lambda self, pk: None)  # never reached on a SIGKILL
    with pytest.raises(SystemExit):
        _whole_run(tmp_path, service)
    monkeypatch.undo()
    monkeypatch.delenv(TOOLCHAIN_ENV, raising=False)
    monkeypatch.setenv(ENV, fake.SECRET)
    _fast(monkeypatch)
    with closing(sqlite3.connect(tmp_path / "out" / "evidence.db")) as conn:
        [(run_id, status)] = conn.execute("SELECT run_id, status FROM runs").fetchall()
        [(plugin, task_id, endpoint, creds)] = conn.execute(
            "SELECT plugin, task_id, endpoint_ref, credentials_json FROM run_remote_tasks").fetchall()
    assert status == "running" and (plugin, task_id, endpoint) == (fake.NAME, "task-0001", fake.ENDPOINT)
    assert json.loads(creds) == [{"name": fake.NAME, "ref": "gmp-admin", "source": f"env:{ENV}"}]
    return run_id


def _close(tmp_path, run_id):
    return cli._cmd_close(argparse.Namespace(db=str(tmp_path / "out" / "evidence.db"), close=run_id, yes=True,
                                             out=None))


def test_runs_close_stops_a_remote_task_a_crashed_run_left(monkeypatch, tmp_path, capsys):
    service = fake.FakeService(duration_s=100)
    run_id = _crashed(monkeypatch, tmp_path, service)
    fake.SERVICES[fake.ENDPOINT] = service
    capsys.readouterr()
    assert _close(tmp_path, run_id) == 0
    out = capsys.readouterr().out
    assert "remote tasks recorded as running: 1" in out
    assert f"remote task {fake.NAME} task-0001: stopped" in out
    assert service.tasks["task-0001"].state == "Stopped"
    events = read_log(next((tmp_path / "out" / "audit").glob("*.jsonl")))
    recovered, merged = events[-2:]
    assert recovered.event == "run_recovered" and merged.event == "findings_merged"
    assert recovered.parameters["remote_tasks"][0]["stopped"] == "stopped"
    assert recovered.parameters["remote_tasks"][0]["task_id"] == "task-0001"
    text = _report(tmp_path)
    assert "op06d runs --close asked it to stop: stopped" in text
    with closing(sqlite3.connect(tmp_path / "out" / "evidence.db")) as conn:
        assert conn.execute("SELECT count(*) FROM run_remote_tasks").fetchone()[0] == 0
    assert fake.SECRET not in out and fake.SECRET not in text


def test_runs_close_says_plainly_when_the_remote_task_cannot_be_reached(monkeypatch, tmp_path, capsys):
    run_id = _crashed(monkeypatch, tmp_path, fake.FakeService(duration_s=100))
    # no service at the endpoint any more
    capsys.readouterr()
    assert _close(tmp_path, run_id) == 0
    out = capsys.readouterr().out
    assert "not stopped: the remote task could not be reached (ConnectionError: no route to" in out
    assert "closed: run" in out and "is crashed" in out
    text = _report(tmp_path)
    assert "could not stop it" in text and "Stop it on the service itself" in text
    assert [task for _, task in _remote_rows(tmp_path)] == ["task-0001"]  # kept: runs --close can ask again


def test_runs_close_without_the_plugin_says_so(monkeypatch, tmp_path, capsys):
    run_id = _crashed(monkeypatch, tmp_path, fake.FakeService(duration_s=100))
    monkeypatch.setattr(op06d.registry, "REGISTRY", Registry(SHIPPED_PLUGINS))
    assert _close(tmp_path, run_id) == 0
    assert "fakescan is not a long-running tool in this build" in capsys.readouterr().out


def test_audit_verifies_after_a_full_a_stopped_and_a_recovered_run(monkeypatch, tmp_path):
    _fast(monkeypatch)
    full = _whole_run(tmp_path / "full", fake.FakeService(duration_s=0.2))
    assert len(read_log(full.audit_log_path)) > 0
    service = fake.FakeService(duration_s=100)
    run_id = _crashed(monkeypatch, tmp_path / "rec", service)
    fake.SERVICES[fake.ENDPOINT] = service
    assert _close(tmp_path / "rec", run_id) == 0
    events = read_log(next((tmp_path / "rec" / "out" / "audit").glob("*.jsonl")))
    assert [e.event for e in events[-2:]] == ["run_recovered", "findings_merged"]


# --- a stop the service does not confirm ----------------------------------------------------------

def _remote_rows(tmp_path) -> list[tuple[str, str]]:
    with closing(sqlite3.connect(tmp_path / "out" / "evidence.db")) as conn:
        return conn.execute("SELECT plugin, task_id FROM run_remote_tasks ORDER BY remote_pk").fetchall()


def _outage_from(service, n_from: int):
    def outage(n):
        if n >= n_from:
            service.reachable = False
    return outage


def test_an_unconfirmed_stop_says_the_scan_may_still_be_running(with_fake, tmp_path):
    service = fake.FakeService()
    service.on_status = _outage_from(service, 3)  # the service goes away: polls, stop and kill all fail
    b = _box(tmp_path, service=service)
    result = b.run()
    assert result.status == "remote_error" and result.findings["partial"] is True
    [note] = result.findings["limitations"]
    assert note["kind"] == "fakescan_stop_not_confirmed"
    assert note["detail"].startswith(f"fakescan asked remote task task-0001 at {fake.ENDPOINT} to stop after the "
                                     "service failed and the service did not confirm it (not confirmed: "
                                     "ConnectionError: cannot reach")
    assert "The remote scan may still be running; stop it on the service." in note["detail"]
    assert [c for c, _ in service.calls if c in ("stop", "kill")] == ["stop", "kill"]
    stopped = next(e for e in b.events() if e.event == "scan_stopped")
    assert stopped.parameters["remote_stop"].startswith("not confirmed")
    assert stopped.parameters["endpoint"] == fake.ENDPOINT
    assert stopped.reason.endswith("the remote scan may still be running; stop it on the service")


def test_a_confirmed_stop_has_no_such_note(with_fake, tmp_path):
    result = _box(tmp_path, seconds_left=400, duration_s=600).run()
    assert result.status == "deadline_reached" and "limitations" not in result.findings


def _unconfirmed_run(monkeypatch, tmp_path, lines: list[str]):
    _fast(monkeypatch)
    service = fake.FakeService(duration_s=100)
    service.on_status = _outage_from(service, 3)
    summary = _whole_run(tmp_path, service, activity=ActivityStream(_Lines(lines), heartbeat_s=3600))
    return summary, service


def test_an_unconfirmed_stop_keeps_the_record_warns_and_lists_a_limitation(monkeypatch, tmp_path):
    lines: list[str] = []
    summary, _ = _unconfirmed_run(monkeypatch, tmp_path, lines)
    assert summary.status == "completed" and summary.tool_errors == 1
    assert _remote_rows(tmp_path) == [(fake.NAME, "task-0001")]  # kept for op06d runs --close
    [warning] = [line for line in lines if "warning" in line]
    assert (f"remote task task-0001 at {fake.ENDPOINT}: the remote scan may still be running; stop it on the "
            "service") in warning
    text = _report(tmp_path)
    assert "fakescan_stop_not_confirmed" in text
    assert f"fakescan asked remote task task-0001 at {fake.ENDPOINT} to stop" in text
    assert "op06d runs --close with this run&#x27;s id asks it to stop again" in text
    for leak in ("\n".join(lines), text):
        assert fake.SECRET not in leak


def test_a_scan_that_never_started_clears_its_record(monkeypatch, tmp_path):
    _fast(monkeypatch)
    service = fake.FakeService(duration_s=100)

    def refuse(task_id):
        service.calls.append(("start", threading.current_thread().name))
        raise RuntimeError("the scanner refused the task")

    service.start = refuse
    summary = _whole_run(tmp_path, service)
    assert summary.tool_errors == 1
    assert _remote_rows(tmp_path) == []


def test_runs_close_on_a_closed_run_asks_its_leftover_remote_tasks_to_stop_again(monkeypatch, tmp_path, capsys):
    summary, service = _unconfirmed_run(monkeypatch, tmp_path, [])
    service.reachable = True
    fake.SERVICES[fake.ENDPOINT] = service
    capsys.readouterr()
    assert _close(tmp_path, summary.run_id) == 0
    out = capsys.readouterr().out
    assert "status:     completed" in out
    assert "remote tasks still recorded (their stop was not confirmed): 1" in out
    assert f"remote task {fake.NAME} task-0001: stopped" in out
    assert "The run stays completed." in out and "remote tasks stopped: 1; still recorded: 0" in out
    assert service.tasks["task-0001"].state == "Stopped"
    events = read_log(summary.audit_log_path)  # the chain still verifies
    last = events[-1]
    assert last.event == "remote_tasks_recovered"
    assert last.parameters["run_status"] == "completed" and last.parameters["source"] == "--yes"
    assert last.parameters["remote_tasks"][0]["stopped"] == "stopped"
    assert "run_recovered" not in [e.event for e in events]
    with closing(sqlite3.connect(tmp_path / "out" / "evidence.db")) as conn:
        assert conn.execute("SELECT status FROM runs").fetchone()[0] == "completed"
    assert _remote_rows(tmp_path) == []
    assert fake.SECRET not in out
    # nothing is left: a second --close is refused as before
    assert _close(tmp_path, summary.run_id) == 2
    assert f"error: run {summary.run_id} is completed, not running" in capsys.readouterr().err


def test_runs_close_on_a_closed_run_keeps_a_task_it_still_cannot_stop(monkeypatch, tmp_path, capsys):
    summary, _ = _unconfirmed_run(monkeypatch, tmp_path, [])
    capsys.readouterr()  # no service at the endpoint any more
    assert _close(tmp_path, summary.run_id) == 1
    out = capsys.readouterr().out
    assert "not stopped: the remote task could not be reached" in out
    assert "remote tasks stopped: 0; still recorded: 1; stop those on the service itself" in out
    assert read_log(summary.audit_log_path)[-1].parameters["remote_tasks"][0]["stopped"] == "no"
    assert _remote_rows(tmp_path) == [(fake.NAME, "task-0001")]


def test_runs_close_on_a_closed_run_asks_for_the_typed_confirmation(monkeypatch, tmp_path, capsys):
    summary, service = _unconfirmed_run(monkeypatch, tmp_path, [])
    service.reachable = True
    fake.SERVICES[fake.ENDPOINT] = service
    entries = len(read_log(summary.audit_log_path))
    args = argparse.Namespace(db=str(tmp_path / "out" / "evidence.db"), close=summary.run_id, yes=False, out=None)
    capsys.readouterr()
    answers = iter(["no", ""])
    assert cli._cmd_close(args, input_fn=lambda *a: next(answers), stdin_isatty=True, stdout_isatty=True) == 3
    assert "decision: not closed; nothing was changed" in capsys.readouterr().out
    assert len(read_log(summary.audit_log_path)) == entries and _remote_rows(tmp_path)
    assert cli._cmd_close(args, stdin_isatty=False, stdout_isatty=False) == 2
    assert cli._cmd_close(args, input_fn=lambda *a: "close", stdin_isatty=True, stdout_isatty=True) == 0
    last = read_log(summary.audit_log_path)[-1]
    assert last.event == "remote_tasks_recovered" and last.parameters["source"] == "prompt"
    assert last.parameters["reasks"] == 0 and last.parameters["typed_ahead_discarded"] is None
    assert service.tasks["task-0001"].state == "Stopped" and _remote_rows(tmp_path) == []


# --- result caps ------------------------------------------------------------------------------------

def _capped(monkeypatch, **caps):
    plugin = dataclasses.replace(fake.PLUGIN, long_running=dataclasses.replace(fake.LONG_RUNNING, **caps))
    monkeypatch.setattr(op06d.registry, "REGISTRY", Registry((*SHIPPED_PLUGINS, plugin)))


def test_results_past_the_row_cap_are_not_kept(monkeypatch, tmp_path):
    _capped(monkeypatch, max_result_rows=2)
    b = _box(tmp_path)
    result = b.run()
    assert result.status == "results_truncated" and result.findings["partial"] is True
    assert [r["port"] for r in result.findings["results"]] == [22, 80]
    assert [r["port"] for r in result.raw_output["results"]] == [22, 80]
    assert result.raw_output["results_read"] == 3
    assert result.findings["coverage"]["truncated"] == {"read": 3, "kept": 2, "cap": "rows", "max_rows": 2,
                                                        "max_bytes": remote.MAX_RESULT_BYTES}
    [note] = result.findings["limitations"]
    assert note == {"kind": "fakescan_results_truncated", "detail": (
        f"fakescan read 3 result(s) for {IP} from remote task task-0001 and kept the first 2 (at most 2 results "
        f"and {remote.MAX_RESULT_BYTES} bytes of them per action); the rest are not in this report.")}
    finished = next(e for e in b.events() if e.event == "scan_finished")
    assert finished.parameters["results_read"] == 3 and "2 result(s) kept of 3 read" in finished.reason


def test_results_past_the_byte_cap_are_not_kept(monkeypatch, tmp_path):
    _capped(monkeypatch)
    one = remote._size({"host": IP, "port": 22, "name": "SSH server allows weak MAC algorithms",  # noqa: SLF001
                        "severity": "low"})
    _capped(monkeypatch, max_result_bytes=one + 10)
    result = _box(tmp_path).run()
    assert result.status == "output_too_large" and result.findings["partial"] is True
    assert [r["port"] for r in result.findings["results"]] == [22]
    assert [r["port"] for r in result.raw_output["results"]] == [22] and result.raw_output["results_read"] == 3
    assert result.findings["coverage"]["truncated"]["cap"] == "bytes"
    assert "kept the first 1 (at most 1000 results and" in result.findings["limitations"][0]["detail"]


def test_the_default_row_cap_is_1000(with_fake, tmp_path):
    service = fake.FakeService()
    service.planned = [(10, None, 1000 + i, f"finding {i}", "info") for i in range(1005)]
    result = _box(tmp_path, service=service).run()
    assert result.status == "results_truncated"
    assert len(result.findings["results"]) == 1000 and len(result.raw_output["results"]) == 1000


def test_a_stop_status_wins_over_truncation_and_both_are_said(monkeypatch, tmp_path):
    _capped(monkeypatch, max_result_rows=1)
    result = _box(tmp_path, seconds_left=400, duration_s=600).run()
    assert result.status == "deadline_reached"
    assert [n["kind"] for n in result.findings["limitations"]] == ["fakescan_results_truncated"]
    assert len(result.findings["results"]) == 1


def test_a_whole_run_reports_the_truncation(monkeypatch, tmp_path):
    plugin = dataclasses.replace(fake.PLUGIN, long_running=dataclasses.replace(
        fake.LONG_RUNNING, poll_interval_s=0.01, stop_lead_seconds=remote.MIN_STOP_LEAD_S, max_result_rows=2))
    monkeypatch.setattr(op06d.registry, "REGISTRY", Registry((*SHIPPED_PLUGINS, plugin)))
    summary = _whole_run(tmp_path, fake.FakeService(duration_s=0.2))
    assert summary.tool_errors == 1
    text = _report(tmp_path)
    assert "fakescan_results_truncated" in text and "kept the first 2" in text
    assert "Partial: The scan finished, but it had more results than OP-06D keeps." in text
    assert "Only the first 2 of the 3 results it read are kept" in text
    with closing(sqlite3.connect(tmp_path / "out" / "evidence.db")) as conn:
        tags = [json.loads(t) for (t,) in conn.execute("SELECT tags_json FROM findings")]
    assert len(tags) == 2 and all("partial" in t for t in tags)


# --- credentials ------------------------------------------------------------------------------------

def _creds_yaml(entry: object, name: str = fake.NAME) -> str:
    now = datetime.now(timezone.utc)
    data = _data(now - timedelta(hours=1), now + timedelta(hours=1), credentials=False, allow_uncapped=False)
    data["tool_credentials"] = {name: entry}
    return yaml.safe_dump(data)


def test_with_todays_plugins_only_the_openvas_credential_is_accepted():
    with pytest.raises(EngagementError, match=r"no plugin accepts a credential named 'nessus' \(accepted: openvas\)"):
        parse_engagement(_creds_yaml({"ref": "gmp", "source": f"env:{ENV}"}, name="nessus"))
    parse_engagement(_creds_yaml({"ref": "gmp", "source": f"env:{ENV}"}, name="openvas"))


def test_a_credential_name_no_plugin_declares_is_refused(with_fake):
    with pytest.raises(EngagementError, match="accepted: fakescan, openvas"):
        parse_engagement(_creds_yaml({"ref": "gmp", "source": f"env:{ENV}"}, name="nessus"))


@pytest.mark.parametrize("entry", [
    {"ref": "gmp", "value": "hunter2-literal"},
    {"ref": "gmp", "source": "hunter2-literal"},
    {"ref": "gmp", "password": "hunter2-literal", "source": f"env:{ENV}"},
    "hunter2-literal",
])
def test_a_literal_credential_is_refused_and_not_echoed(with_fake, entry):
    with pytest.raises(EngagementError) as raised:
        parse_engagement(_creds_yaml(entry))
    assert "hunter2-literal" not in str(raised.value)


def test_a_relative_file_or_a_bad_env_name_is_refused(with_fake):
    for source in ("file:secrets/gmp.txt", "env:", "env:1BAD"):
        with pytest.raises(EngagementError):
            parse_engagement(_creds_yaml({"ref": "gmp", "source": source}))


def test_a_missing_or_short_credential_is_refused(with_fake, monkeypatch):
    monkeypatch.delenv(ENV)
    with pytest.raises(EngagementError, match=f"environment variable {ENV} is not set"):
        parse_engagement(_creds_yaml({"ref": "gmp", "source": f"env:{ENV}"}))
    monkeypatch.setenv(ENV, "pw1234")
    with pytest.raises(EngagementError, match="shorter than 8 characters") as raised:
        parse_engagement(_creds_yaml({"ref": "gmp", "source": f"env:{ENV}"}))
    assert "pw1234" not in str(raised.value)


@pytest.mark.skipif(os.name != "posix", reason="file modes are POSIX only")
def test_a_credential_file_must_be_0600_on_posix(with_fake, tmp_path):
    path = tmp_path / "gmp.txt"
    path.write_text(fake.SECRET + "\n", encoding="utf-8")
    path.chmod(0o644)
    with pytest.raises(EngagementError, match="must be 0600") as raised:
        parse_engagement(_creds_yaml({"ref": "gmp", "source": f"file:{path}"}))
    assert fake.SECRET not in str(raised.value)
    path.chmod(0o600)
    eng = parse_engagement(_creds_yaml({"ref": "gmp", "source": f"file:{path}"}))
    assert eng.credentials_for((fake.NAME,))[fake.NAME].reveal() == fake.SECRET


def test_a_credential_file_is_read_without_its_newline(with_fake, tmp_path):
    path = tmp_path / "gmp.txt"
    path.write_text(fake.SECRET + "\n", encoding="utf-8")
    if os.name == "posix":
        path.chmod(0o600)
    eng = parse_engagement(_creds_yaml({"ref": "gmp", "source": f"file:{path}"}))
    assert eng.credentials_for((fake.NAME,))[fake.NAME].reveal() == fake.SECRET


def test_a_credential_is_read_at_load_redacted_and_never_dumped(with_fake, tmp_path):
    secret = "another-secret-value-123"
    os.environ[ENV] = secret
    eng = parse_engagement(_creds_yaml({"ref": "gmp-admin", "source": f"env:{ENV}"}))
    assert scrub_text(f"x {secret} y") == f"x {REDACTED} y"
    for text in (repr(eng), str(eng), eng.model_dump_json(), json.dumps(eng.model_dump(mode="json")),
                 repr(eng.credentials_for((fake.NAME,)))):
        assert secret not in text
    log = AuditLog.for_engagement(eng, tmp_path)
    [opened] = read_log(log.path)
    assert opened.parameters["tool_credentials"] == {fake.NAME: {"ref": "gmp-admin"}}
    assert secret not in log.path.read_text(encoding="utf-8")


def test_a_credential_reaches_only_its_plugin_through_the_build_context(monkeypatch):
    seen: dict[str, BuildContext] = {}

    def spy(name):
        def build(context):
            seen[name] = context
            return None
        return build

    other = ToolPlugin(name="other", plan_order=31, build=spy("other"), normalize=fake.normalize,
                       label=lambda p: "other", coverage_text=lambda c: "")
    mine = dataclasses.replace(fake.PLUGIN, build=spy(fake.NAME))
    monkeypatch.setattr(op06d.registry, "REGISTRY", Registry((*SHIPPED_PLUGINS, mine, other)))
    eng = parse_engagement(_creds_yaml({"ref": "gmp-admin", "source": f"env:{ENV}"}))
    build_tools(eng)
    assert seen[fake.NAME].credential(fake.NAME).reveal() == fake.SECRET
    assert dict(seen["other"].credentials) == {}


def test_a_credential_never_reaches_a_tool_environment(with_fake):
    parse_engagement(_creds_yaml({"ref": "gmp-admin", "source": f"env:{ENV}"}))
    env = tool_environment(home="/tmp/x")
    assert ENV not in env and fake.SECRET not in json.dumps(env)


def test_a_credential_in_an_error_from_the_remote_api_is_scrubbed():
    read_credential(fake.NAME, "gmp", f"env:{ENV}")
    assert fake.SECRET not in remote.error_text(PermissionError(f"bad login {fake.SECRET}"))


# --- chokepoint: the fake obeys the network rules ---------------------------------------------------

def test_the_fake_plugins_network_scopes_are_its_handle_and_recovery_stop():
    import ast

    from test_gate_chokepoint import _annotate, remote_scopes

    tree = ast.parse(Path(fake.__file__).read_text(encoding="utf-8"))
    _annotate(tree, None, "", None)
    assert remote_scopes(tree) == {"FakeHandle", "recovery_stop"}


# --- op06d plan and the run brief ------------------------------------------------------------------

@pytest.mark.parametrize("listed", [True, False])
def test_the_plan_says_pre_approved_or_refused(monkeypatch, tmp_path, listed):
    from op06d.cli import preflight_engagement
    from op06d.preflight import render_preflight

    _fast(monkeypatch)
    now = datetime.now(timezone.utc)
    path = tmp_path / "engagement.yaml"
    path.write_text(yaml.safe_dump(_data(now - timedelta(hours=1), now + timedelta(hours=2), allow_uncapped=listed)),
                    encoding="utf-8")
    eng = load_engagement(path)
    [tool] = [t for t in build_tools(eng, options={fake.NAME: {"service": fake.FakeService()}}) if t.name == fake.NAME]
    for run in (False, True):  # op06d plan, and the run brief
        lines = render_preflight(preflight_engagement(path, tools=[tool], resolver=lambda h: [IP]), run=run)
        [line] = [ln for ln in lines if f"] {fake.NAME} {IP}" in ln]
        if listed:
            assert line.endswith(": allowed; pre-approved by the engagement (authorized_by ops@example.com, SOW-1): "
                                 "fakescan has no packets-per-second cap; max_rps=50 sets its limits to "
                                 "max_checks=10,max_hosts=1"), line
        else:
            assert line.endswith(": refused: uncapped_not_authorized: fakescan has no packets-per-second cap and "
                                 "the engagement does not list it in intensity.allow_uncapped"), line
        assert "need approval" in " ".join(lines) and "needs approval (" not in line
