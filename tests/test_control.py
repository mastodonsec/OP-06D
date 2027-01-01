# SPDX-License-Identifier: AGPL-3.0-or-later
"""``op06d run --control``: a stop asked for by another thread or process, the
requests the run refuses, one-time codes, and the digest of an approval request.
Fake tools, a scripted model and a scripted terminal; the requests go through
real files."""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import signal
import sys
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import op06d.approval as approval
import op06d.cli as cli
import op06d.control as control
import op06d.tools as tools_module
from op06d import console, interrupt, reader
from op06d.activity import ActivityStream
from op06d.approval import CODE_ALPHABET, ConsoleApprover, ask_code
from op06d.audit import AuditError, AuditLog, read_log
from op06d.cli import main, run_engagement
from op06d.control import MAX_REQUESTS, ControlError, ControlFolder, prepare_control_dir, send_request
from op06d.evidence import EvidenceStore
from op06d.gate import DENIED_RATE, Gate, GateDecision
from op06d.interrupt import RunInterrupted, Stop, StopController
from op06d.llm import LLMError, LLMSettings, RetryPolicy, _Transient, _with_retries
from op06d.run_report import report_files
from op06d.toolchain import TOOLCHAIN_ENV
from op06d.tools import ApprovalRequest, Risk, ToolAction, request_digest, run_subprocess
from test_console import ENG, _audit, make_run, said
from test_interrupted_runs import IP, FakeTool, _act, _engagement

WAKE_LIMIT_S = 1.0
CODE = re.compile(r"^code +: ([A-Z0-9]{6})$|^code  : ([A-Z0-9]{6})$", re.M)
RISKY = ToolAction("nmap", IP, {"profile": "aggressive"}, "look closer")


@pytest.fixture(autouse=True)
def _host_mode(monkeypatch):
    monkeypatch.delenv(TOOLCHAIN_ENV, raising=False)


class Screen:
    """The run's terminal: keeps what is written, and answers each read with
    ``answer(last text shown, number of the read)`` (None: nobody types)."""

    terminal = True

    def __init__(self, answer=None):
        self.answer = answer or (lambda text, n: code_in(text))
        self.shown: list[str] = []
        self.codes: list[str] = []
        self.reads = 0
        self.waiting = threading.Event()

    def write(self, text):
        self.shown.append(text)
        code = code_in(text)
        if code:
            self.codes.append(code)

    def discard(self):
        return False

    def read(self, prompt, asked_at, deadline):
        if prompt is not None:
            self.write(prompt)
        self.reads += 1
        line = self.answer(self.shown[-1], self.reads)
        if line is not None:
            return line, "line"
        self.waiting.set()
        while time.monotonic() < deadline:
            interrupt.checkpoint()
            time.sleep(0.05)
        return None, "timeout"


def code_in(text):
    found = CODE.search(text)
    return (found[1] or found[2]) if found else None


class Run:
    """One run with a control folder, on the calling (main) thread."""

    def __init__(self, tmp_path, monkeypatch, *, screen=None, tools=None, actions=(RISKY,), llm=None, **kw):
        self.tmp, self.dir, self.out = tmp_path, tmp_path / "control", tmp_path / "out"
        self.screen = screen or Screen()
        self.tools = tools or [FakeTool()]
        self.stop = kw.pop("stop_controller", None) or StopController(
            grace=0.5, force_exit=lambda code: pytest.fail(f"forced exit {code}"))
        self.notices: list[str] = []
        monkeypatch.setattr(approval, "_source", lambda input_fn, write: self.screen)
        monkeypatch.setattr(cli, "_code_printer", lambda activity: self.screen.write)
        self.kw = {"tools": self.tools, "resolver": lambda h: [IP], "notice": self.notices.append,
                   "stdin_isatty": True, "stdout_isatty": True, "brief_prompt": self.screen.write,
                   "stop_controller": self.stop, "control": self.dir, **kw}
        if llm is not None:
            self.kw.update(planner_mode="llm", llm_settings=LLMSettings("local"), llm=llm)
        else:
            self.kw["planner"] = lambda eng: list(actions)

    def go(self):
        self.summary = run_engagement(_engagement(self.tmp), self.out, **self.kw)
        return self.summary

    @property
    def folder(self):
        [folder] = [p for p in self.dir.iterdir() if p.is_dir()]
        return folder

    def state(self):
        return json.loads((self.folder / "state.json").read_text(encoding="utf-8"))

    def send(self, command="stop", **kw):
        return send_request(self.dir, self.folder.name, command, claimed_channel="web-ui", claimed_principal="alice",
                            **kw)

    def meanwhile(self, ready, work):
        """``work()`` on another thread once ``ready`` is set; what it raised fails the test."""
        self.worked, self.failed = None, None

        def body():
            try:
                assert ready.wait(20), "the run never got there"
                self.worked = work()
            except BaseException as exc:
                self.failed = exc
                self.stop.request_outside()  # do not leave the run waiting

        self.thread = threading.Thread(target=body, daemon=True)
        self.thread.start()

    def finish(self):
        summary = self.go()
        self.thread.join(20)
        if self.failed is not None:
            raise self.failed
        return summary

    def events(self, event=None):
        entries = read_log(self.summary.audit_log_path)  # verifies the chain
        return [e for e in entries if event is None or e.event == event]


def _timed(monkeypatch):
    """When the stop was asked for, and when the main thread raised for it."""
    at = {}
    asked, raised = StopController.request_outside, RunInterrupted.__init__

    def request(self, **kw):
        at.setdefault("asked", time.monotonic())
        return asked(self, **kw)

    def init(self, stop):
        assert threading.current_thread() is threading.main_thread()
        at.setdefault("raised", time.monotonic())
        raised(self, stop)

    monkeypatch.setattr(StopController, "request_outside", request)
    monkeypatch.setattr(RunInterrupted, "__init__", init)
    return at


def _assert_stopped(run, at=None):
    summary = run.summary
    assert summary.status == "interrupted" and summary.exit_code == 130
    [stopped] = run.events("run_interrupted")
    p = stopped.parameters
    assert (p["channel"], p["principal"], p["signal"]) == ("control", None, None)
    assert (p["claimed_channel"], p["claimed_principal"]) == ("web-ui", "alice")
    assert stopped.reason == "run stopped by an outside request; closed as interrupted"
    [command] = [e for e in run.events("operator_command") if e.parameters["command"] == "stop"]
    assert command.allowed is True and command.parameters["outcome"] == "accepted"
    assert run.state()["state"] == "closed"
    if at is not None:
        assert at["raised"] - at["asked"] < WAKE_LIMIT_S
    html = summary.report_html_path.read_text(encoding="utf-8")
    assert "an outside request stopped it at" in html and "SIGINT" not in html and "alice" not in html


# --- a stop from another thread, in each region ------------------------------------------------

class SleepingTool(FakeTool):
    """Runs a real process that would take a minute."""

    def __init__(self):
        super().__init__()
        self.started = threading.Event()

    def run(self, target, parameters, *, hostname=None, deadline=None):
        self.started.set()
        run_subprocess([sys.executable, "-c", "import time; time.sleep(60)"], 90, env=dict(os.environ))
        pytest.fail("the process was not stopped")


def test_an_outside_stop_ends_a_tool_process(tmp_path, monkeypatch):
    tool = SleepingTool()
    run = Run(tmp_path, monkeypatch, tools=[tool], actions=[ToolAction("nmap", IP, {}), ToolAction("nmap", IP, {})])
    run.meanwhile(tool.started, run.send)
    run.finish()
    assert run.worked["outcome"] == "accepted"
    _assert_stopped(run)
    [flight] = run.events("action_interrupted")
    assert flight.reason == "stopped by an outside request while running; partial output discarded"
    assert flight.parameters["channel"] == "control" and flight.parameters["claimed_principal"] == "alice"


class BlockingLLM:
    last_usage = None

    def __init__(self):
        self.called, self.release = threading.Event(), threading.Event()

    def complete(self, system, messages):
        self.called.set()
        self.release.wait(30)
        return json.dumps({"type": "done"})


def test_an_outside_stop_ends_a_model_call(tmp_path, monkeypatch):
    llm, at = BlockingLLM(), _timed(monkeypatch)
    run = Run(tmp_path, monkeypatch, llm=llm)
    run.meanwhile(llm.called, run.send)
    try:
        run.finish()
    finally:
        llm.release.set()
    _assert_stopped(run, at)
    assert run.summary.termination == "interrupted"


def test_an_outside_stop_ends_an_approval_wait(tmp_path, monkeypatch):
    screen, at = Screen(lambda text, n: code_in(text) if n == 1 else None), _timed(monkeypatch)
    run = Run(tmp_path, monkeypatch, screen=screen)
    run.meanwhile(screen.waiting, run.send)
    run.finish()
    _assert_stopped(run, at)
    assert run.tools[0].calls == [] and run.events("approval") == []
    assert run.events("action_interrupted")[0].parameters["phase"] == "approval"


def test_an_outside_stop_ends_the_run_brief(tmp_path, monkeypatch):
    screen, at = Screen(lambda text, n: None), _timed(monkeypatch)
    run = Run(tmp_path, monkeypatch, screen=screen)
    run.meanwhile(screen.waiting, run.send)
    run.finish()
    _assert_stopped(run, at)
    assert run.events("run_brief") == [] and len(run.events("run_interrupted")[0].parameters["not_run"]) == 1


def test_an_outside_stop_ends_a_rate_limit_sleep(tmp_path, monkeypatch):
    limited, at = threading.Event(), _timed(monkeypatch)

    def check(self, target, audit=None):
        audit(target, False, "deny: rate cap")
        limited.set()
        return GateDecision(target, False, "deny: rate cap", DENIED_RATE, retry_after=30)

    class Script:
        last_usage = None

        def complete(self, system, messages):
            return _act("22")

    monkeypatch.setattr(Gate, "check", check)
    run = Run(tmp_path, monkeypatch, llm=Script())
    run.meanwhile(limited, run.send)
    run.finish()
    _assert_stopped(run, at)


def test_an_outside_stop_ends_remote_polling(tmp_path, monkeypatch):
    import fake_remote_tool as fake
    import test_long_running_tools as long_running

    monkeypatch.setenv(long_running.ENV, fake.SECRET)
    long_running._fast(monkeypatch, poll=30)
    polled = threading.Event()
    service = fake.FakeService(duration_s=600)
    service.on_status = lambda n: polled.set()
    controller = StopController(grace=0.5, force_exit=lambda code: pytest.fail("forced exit"))
    asked = []

    def ask():
        polled.wait(20)
        asked.append(controller.request_outside(claimed_channel="web-ui", claimed_principal="alice"))

    threading.Thread(target=ask, daemon=True).start()
    began = time.monotonic()
    summary = long_running._whole_run(tmp_path, service, stop_controller=controller)
    assert asked == [True] and time.monotonic() - began < 20
    assert summary.status == "interrupted" and summary.exit_code == 130
    kinds = [e.event for e in read_log(summary.audit_log_path)]
    assert kinds[-4:] == ["scan_stopped", "action_executed", "run_interrupted", "findings_merged"]


def test_a_process_that_starts_while_a_stop_arrives_is_stopped():
    class Proc:
        ended = None

        def poll(self):
            return self.ended

        def terminate(self):
            self.ended = 0

        kill = terminate

    for _ in range(200):
        controller, procs, gate = StopController(grace=5), [Proc() for _ in range(5)], threading.Barrier(2)

        def ask():
            gate.wait()
            controller.request_outside()

        thread = threading.Thread(target=ask)
        thread.start()
        gate.wait()
        contexts = [controller.tracking(p) for p in procs]
        for c in contexts:
            c.__enter__()
        thread.join()
        assert all(p.ended == 0 for p in procs)
        for c in contexts:
            c.__exit__(None, None, None)


def test_the_first_signal_after_an_outside_stop_does_not_force_an_exit():
    forced = []
    controller = StopController(force_exit=forced.append)
    assert controller.request_outside(claimed_channel="web-ui") is True
    assert controller.request_outside() is False and controller.requested.claimed_channel == "web-ui"
    controller.request(signal.SIGINT)
    assert forced == [] and controller.requested.outside
    assert controller.request_outside() is False and forced == []
    controller.request(signal.SIGINT)
    assert forced == [130]


def test_an_outside_stop_after_a_signal_changes_nothing():
    forced = []
    controller = StopController(force_exit=forced.append)
    controller.request(signal.SIGTERM)
    assert controller.request_outside() is False and controller.requested.exit_code == 143
    controller.request(signal.SIGINT)
    assert forced == [130]


def test_an_outside_stop_then_one_ctrl_c_closes_cleanly(tmp_path, monkeypatch):
    real = EvidenceStore.record_interruption

    def record(self, run_id, interruption):
        signal.raise_signal(signal.SIGINT)  # while the run is shutting down
        return real(self, run_id, interruption)

    monkeypatch.setattr(EvidenceStore, "record_interruption", record)
    screen = Screen(lambda text, n: None)
    run = Run(tmp_path, monkeypatch, screen=screen)  # its controller fails the test on a forced exit
    run.meanwhile(screen.waiting, run.send)
    run.finish()
    _assert_stopped(run)


def test_an_outside_stop_then_two_ctrl_c_force_the_exit(tmp_path, monkeypatch):
    class Forced(BaseException):
        pass

    def force(code):
        raise Forced(code)

    def record(self, run_id, interruption):
        signal.raise_signal(signal.SIGINT)
        signal.raise_signal(signal.SIGINT)

    monkeypatch.setattr(EvidenceStore, "record_interruption", record)
    screen = Screen(lambda text, n: None)
    run = Run(tmp_path, monkeypatch, screen=screen, stop_controller=StopController(force_exit=force))
    run.meanwhile(screen.waiting, run.send)
    with pytest.raises(Forced) as forced:
        run.go()
    assert forced.value.args == (130,)
    assert run.state()["state"] != "closed"  # left behind: information only


def test_an_abandoned_model_call_sends_no_retry():
    calls = []
    controller = StopController()

    def call():
        calls.append(1)
        raise _Transient("busy")

    with controller.active(), pytest.raises(LLMError):
        _with_retries(call, RetryPolicy(attempts=4, sleep=lambda s: controller.request_outside()), "model")
    assert calls == [1]


def test_a_stop_says_where_it_came_from():
    at = datetime(2026, 12, 1, tzinfo=timezone.utc)
    assert Stop(signal.SIGINT, at).as_dict() == {
        "signal": "SIGINT", "at": at.isoformat(), "channel": "signal", "principal": interrupt.os_user()}
    assert interrupt.os_user()


# --- what a request may not do -------------------------------------------------------------------

def test_an_outside_grant_is_refused_and_the_approval_stays_pending(tmp_path, monkeypatch):
    screen = Screen(lambda text, n: code_in(text) if n == 1 else None)
    run = Run(tmp_path, monkeypatch, screen=screen)

    def work():
        deadline = time.monotonic() + 5
        while run.state()["state"] != "waiting for approval" and time.monotonic() < deadline:
            time.sleep(0.05)
        before, answer, unknown = run.state(), run.send("grant"), run.send("approve-all")
        time.sleep(0.7)
        after = run.state()
        run.send()
        return before, answer, unknown, after

    run.meanwhile(screen.waiting, work)
    run.finish()
    before, answer, unknown, after = run.worked
    assert answer["outcome"] == "refused" and "only in the run's own terminal" in answer["reason"]
    assert unknown["outcome"] == "refused" and "unknown command" in unknown["reason"]
    assert before == after and after["state"] == "waiting for approval"
    pending = after["pending"]
    assert pending["tool"] == "nmap" and pending["target"] == IP and pending["risk"] == "INTRUSIVE"
    assert pending["reasons"] == ["risk INTRUSIVE"] and pending["asked_at"] < pending["expires_at"]
    assert len(pending["digest"]) == 64 and pending["request_id"]
    refused = [e for e in run.events("operator_command") if e.allowed is False]
    assert [e.parameters["command"] for e in refused] == ["grant", "approve-all"]
    assert all(e.parameters["channel"] == "control" and e.parameters["principal"] is None for e in refused)
    assert run.tools[0].calls == []


class Folder:
    """A control folder without a run around it."""

    def __init__(self, tmp_path, *, record=None, **kw):
        self.run_id, self.root = str(uuid.uuid4()), prepare_control_dir(tmp_path / "control", tmp_path / "out")
        self.entries, self.said = [], []
        self.stop = StopController(force_exit=lambda code: None)
        self.control = ControlFolder(self.root, self.run_id, engagement="e", stop=self.stop,
                                     record=record or (lambda event, **f: self.entries.append((event, f))),
                                     say=self.said.append, poll_s=0.02, **kw)
        self.requests = self.control.folder / "requests"
        self.results = self.control.folder / "results"

    def __enter__(self):
        self.control.start()
        return self

    def __exit__(self, *exc):
        self.control.end()

    def body(self, name, **changes):
        return {"v": 1, "request_uuid": name, "run_id": self.run_id, "command": "stop", "claimed_channel": "x",
                "claimed_principal": "y", **changes}

    def drop(self, raw=None, *, name=None, **changes):
        name = name or str(uuid.uuid4())
        if raw is None:
            raw = json.dumps(self.body(name, **changes)).encode()
        temporary = self.requests / f".{uuid.uuid4().hex}.tmp"
        temporary.write_bytes(raw)
        os.replace(temporary, self.requests / f"{name}.json")
        return name

    def answer(self, name, timeout=5.0):
        path, deadline = self.results / f"{name}.json", time.monotonic() + timeout
        while time.monotonic() < deadline:
            found = control._result(path)
            if found is not None:
                return found
            time.sleep(0.01)
        raise AssertionError("no answer")


HOSTILE = {
    "oversized": (lambda f: b'{"v":1,' + b" " * 5000 + b"}", "larger than 4096 bytes"),
    "bad json": (lambda f: b'{"v":1', "not valid JSON"),
    "not utf-8": (lambda f: b"\xff\xfe{}", "not valid JSON"),
    "nested": (lambda f: b"[" * 4000, "not valid JSON"),
    "NaN": (lambda f: b'{"v":NaN}', "not valid JSON"),
    "a list": (lambda f: b"[]", "not a JSON object"),
    "repeated name": (lambda f: b'{"v":1,"v":1}', "not valid JSON"),
}


@pytest.mark.parametrize("case", HOSTILE)
def test_a_hostile_file_is_refused_and_a_stop_still_works(tmp_path, case):
    make, why = HOSTILE[case]
    with Folder(tmp_path) as f:
        answer = f.answer(f.drop(make(f)))
        assert answer["outcome"] == "refused" and answer["reason"] == f"request refused: {why}"
        assert f.stop.requested is None
        assert f.answer(f.drop())["outcome"] == "accepted" and f.stop.requested.outside
    assert [fields["allowed"] for _, fields in f.entries] == [False, True] and f.said == []


@pytest.mark.parametrize("changes,why", [
    ({"code": "ABC234"}, "unknown fields"), ({"run_id": str(uuid.uuid4())}, "run_id is not this run's"),
    ({"v": 2}, "unsupported schema version"), ({"v": True}, "unsupported schema version"),
    ({"request_uuid": str(uuid.uuid4())}, "request_uuid is not the file's name"),
    ({"claimed_principal": ["a"]}, "a field is not a string"),
])
def test_a_request_with_a_wrong_field_is_refused(tmp_path, changes, why):
    with Folder(tmp_path) as f:
        assert f.answer(f.drop(**changes))["reason"] == f"request refused: {why}"
        assert f.stop.requested is None
    assert len(f.entries) == 1 and "ABC234" not in json.dumps(f.entries)


def test_a_missing_field_is_refused(tmp_path):
    with Folder(tmp_path) as f:
        name = str(uuid.uuid4())
        body = f.body(name)
        del body["claimed_channel"]
        assert f.answer(f.drop(json.dumps(body).encode(), name=name))["reason"] == "request refused: missing fields"


def test_claims_are_cleaned_and_clipped(tmp_path):
    with Folder(tmp_path) as f:
        f.answer(f.drop(claimed_channel="\x1b[31mred\ud800\u202e", claimed_principal="p" * 500))
    [(_, fields)] = f.entries
    assert fields["parameters"]["claimed_channel"] == "red"
    assert len(fields["parameters"]["claimed_principal"]) == control.CLAIM_CHARS
    assert f.stop.requested.claimed_channel == "red"


def test_a_symbolic_link_or_a_folder_is_not_read(tmp_path):
    with Folder(tmp_path) as f:
        name = str(uuid.uuid4())
        outside = tmp_path / "elsewhere.json"
        outside.write_text(json.dumps(f.body(name)), encoding="utf-8")
        try:
            os.symlink(outside, f.requests / f"{name}.json")
        except OSError:  # Windows without the privilege to make links: a folder is no regular file either
            (f.requests / f"{name}.json").mkdir()
        assert f.answer(name)["reason"] == "request refused: not a regular file"
        assert f.stop.requested is None and outside.exists()
        assert f.answer(f.drop())["outcome"] == "accepted"


def test_a_windows_reparse_point_is_not_read(tmp_path, monkeypatch):
    path = tmp_path / "x.json"
    path.write_text("{}", encoding="utf-8")
    real = os.lstat(path)

    class Linked:
        st_mode, st_size, st_file_attributes = real.st_mode, real.st_size, 0x400

    monkeypatch.setattr(control.os, "lstat", lambda p: Linked)
    with pytest.raises(control._Invalid, match="not a regular file"):
        control._read_regular(path, 4096)


def test_a_replaced_requests_folder_is_not_read(tmp_path):
    with Folder(tmp_path) as f:
        f.requests.rename(f.requests.with_name("moved"))
        f.requests.mkdir()
        f.drop()
        deadline = time.monotonic() + 5
        while not f.said and time.monotonic() < deadline:
            time.sleep(0.02)
        time.sleep(0.1)
    assert len(f.said) == 1 and "Ctrl+C still stops it" in f.said[0]  # said once
    assert f.stop.requested is None and f.entries == []


def test_a_repeated_uuid_is_handled_once(tmp_path):
    with Folder(tmp_path) as f:
        name = f.drop(command="grant")
        first = f.answer(name)
        f.drop(name=name)  # the same uuid, now a stop
        deadline = time.monotonic() + 5
        while (f.requests / f"{name}.json").exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert f.answer(name) == first and f.stop.requested is None
        assert f.answer(f.drop())["outcome"] == "accepted"
    assert len(f.entries) == 2


def test_a_flood_is_capped_and_a_stop_still_works(tmp_path):
    with Folder(tmp_path, max_requests=5) as f:
        for _ in range(30):
            f.drop(command="grant")
        deadline = time.monotonic() + 10
        while list(f.requests.glob("*.json")) and time.monotonic() < deadline:
            time.sleep(0.02)
        assert len(f.entries) == 5 and len(f.said) == 1 and "5 requests were handled" in f.said[0]
        assert f.answer(f.drop())["outcome"] == "accepted"
        assert f.stop.requested.outside
        for _ in range(10):
            f.drop()  # the run is already stopping: no more entries
        time.sleep(0.3)
    assert len(f.entries) == 6 and len(f.said) == 1
    assert MAX_REQUESTS == 100


def test_a_stop_takes_effect_when_its_entry_cannot_be_written(tmp_path):
    def broken(event, **fields):
        raise AuditError("disk full")

    with Folder(tmp_path, record=broken) as f:
        assert f.answer(f.drop())["outcome"] == "accepted"
        assert f.stop.requested.outside


def test_nothing_is_recorded_after_the_end(tmp_path):
    with Folder(tmp_path) as f:
        pass
    assert not f.control._thread.is_alive()
    f.control._poll_s = 0
    f.control._one(f.requests / f"{f.drop()}.json", str(uuid.uuid4()))
    assert f.entries == [] and f.stop.requested is None


def test_a_folder_that_disappears_does_not_hurt_the_run(tmp_path, monkeypatch):
    def remove(text, n):
        if n == 2:
            folder, deadline = run.folder, time.monotonic() + 10
            while folder.exists() and time.monotonic() < deadline:  # Windows: a file may be open for a moment
                shutil.rmtree(folder, ignore_errors=True)
            time.sleep(1.2)
        return code_in(text)

    run = Run(tmp_path, monkeypatch, screen=Screen(remove))
    lines = io.StringIO()
    run.kw["activity"] = stream = ActivityStream(lines)
    summary = run.go()
    stream.close()
    assert summary.status == "completed" and summary.executed == 1
    assert lines.getvalue().count("cannot be used") == 1


def test_send_request_times_out_without_a_run(tmp_path):
    (tmp_path / "r" / "requests").mkdir(parents=True)
    with pytest.raises(TimeoutError):
        send_request(tmp_path, "r", "stop", claimed_channel="", claimed_principal="", timeout=0.2)
    with pytest.raises(ValueError):
        send_request(tmp_path, "../r", "stop", claimed_channel="", claimed_principal="")


# --- the folder's place, and when --control is refused ------------------------------------------------

@pytest.mark.parametrize("where", ["out", "out/control", "."])
def test_the_control_folder_must_be_outside_the_output_folder(tmp_path, where):
    (tmp_path / "out").mkdir()
    with pytest.raises(ControlError, match="outside the output folder"):
        prepare_control_dir(tmp_path / where, tmp_path / "out")


def test_a_link_into_the_output_folder_is_refused(tmp_path):
    (tmp_path / "out").mkdir()
    try:
        os.symlink(tmp_path / "out", tmp_path / "link", target_is_directory=True)
    except OSError:
        pytest.skip("links need a privilege here")
    with pytest.raises(ControlError):
        prepare_control_dir(tmp_path / "link" / "c", tmp_path / "out")


@pytest.mark.skipif(os.name == "nt", reason="POSIX modes")
def test_only_the_owner_can_use_the_folder(tmp_path):
    with Folder(tmp_path) as f:
        for folder in (f.root, f.control.folder, f.requests, f.results):
            assert folder.stat().st_mode & 0o777 == 0o700
        assert (f.control.folder / "state.json").stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("extra,tty,why", [
    (["--run-now"], True, "--run-now"), (["--non-interactive"], True, "--non-interactive"), ([], False, "terminal")])
def test_control_needs_an_operator_at_a_terminal(tmp_path, monkeypatch, capsys, extra, tty, why):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: tty, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: tty, raising=False)
    code = main(["run", "--engagement", str(_engagement(tmp_path)), "--out", str(tmp_path / "out"),
                 "--control", str(tmp_path / "control"), *extra])
    assert code == 2 and why in capsys.readouterr().err
    assert not (tmp_path / "out").exists() and not (tmp_path / "control").exists()


# --- one-time codes ------------------------------------------------------------------------------------

def _ask(screen, **kw):
    return ask_code(lambda code: f"code  : {code}", again="again", timeout=kw.pop("timeout", 5), write=screen.write,
                    source=screen, **kw)


def test_the_right_code_is_accepted_in_any_case():
    screen = Screen(lambda text, n: f" {code_in(text).lower()} ")
    asked = _ask(screen)
    assert asked.code_ok and asked.attempts == 1 and asked.outcome == "accepted"
    assert set(screen.codes[0]) <= set(CODE_ALPHABET) and len(screen.codes[0]) == 6
    assert not set("01ILO") & set(CODE_ALPHABET)


def test_a_wrong_code_can_be_corrected():
    screen = Screen(lambda text, n: "WRONG2" if n == 1 else screen.codes[0])
    asked = _ask(screen)
    assert asked.code_ok and asked.attempts == 2
    assert "WRONG2" not in "".join(screen.shown) and len(screen.codes) == 1


def test_three_wrong_codes_end_the_prompt():
    screen = Screen(lambda text, n: "WRONG2")
    asked = _ask(screen)
    assert not asked.code_ok and (asked.outcome, asked.attempts, screen.reads) == ("wrong_codes", 3, 3)


def test_y_and_run_are_wrong_codes():
    assert _ask(Screen(lambda text, n: ["y", "yes", "run"][n - 1])).outcome == "wrong_codes"


@pytest.mark.parametrize("typed,outcome", [("", "empty"), ("n", "declined"), ("no", "declined"), ("EXIT", "declined")])
def test_the_safe_answers_need_no_code(typed, outcome):
    asked = _ask(Screen(lambda text, n: typed))
    assert (asked.outcome, asked.code_ok, asked.attempts) == (outcome, False, 0)


def test_a_code_from_an_earlier_request_is_wrong():
    first = Screen()
    assert _ask(first).code_ok
    asked = _ask(Screen(lambda text, n: first.codes[0]))
    assert asked.outcome == "wrong_codes"


def test_a_code_prompt_times_out():
    assert _ask(Screen(lambda text, n: None), timeout=0.2).outcome == "timeout"


def test_an_error_while_asking_is_no_answer_and_carries_no_code():
    def fail(text):
        raise UnicodeEncodeError("ascii", text, 0, 1, text)

    asked = ask_code(lambda code: code, again="", timeout=1, write=fail, source=Screen())
    assert asked.outcome == "eof" and not asked.code_ok


def test_wrong_codes_decline_the_action_and_are_not_recorded(tmp_path, monkeypatch):
    screen = Screen(lambda text, n: code_in(text) if n == 1 else "ZZZZ99")
    run = Run(tmp_path, monkeypatch, screen=screen)
    assert run.go().declined == 1 and run.tools[0].calls == []
    [entry] = run.events("approval")
    p = entry.parameters
    assert entry.allowed is False and p["answer_read"] is None
    assert (p["code_ok"], p["attempts"], p["outcome"]) == (False, 3, "wrong_codes")
    assert "ZZZZ99" not in run.summary.audit_log_path.read_text(encoding="utf-8")


def test_wrong_codes_at_the_brief_exit(tmp_path, monkeypatch):
    run = Run(tmp_path, monkeypatch, screen=Screen(lambda text, n: "ZZZZ99"))
    assert run.go().exit_code == 3 and run.tools[0].calls == []
    [entry] = run.events("run_brief")
    assert entry.parameters["answer"] == "wrong_codes" and "three wrong codes" in entry.reason
    assert "ZZZZ99" not in run.summary.report_html_path.read_text(encoding="utf-8")


@pytest.mark.parametrize("mode", ["text", "jsonl"])
def test_the_code_is_only_in_the_prompt(tmp_path, monkeypatch, capfd, mode):
    run = Run(tmp_path, monkeypatch)
    seen: list[str] = []
    wait = ControlFolder.waiting

    def waiting(self, state, pending, timeout):
        seen.append(json.dumps(pending))
        return wait(self, state, pending, timeout)

    monkeypatch.setattr(ControlFolder, "waiting", waiting)
    lines = io.StringIO()
    run.kw["activity"] = stream = ActivityStream(lines, mode=mode)
    summary = run.go()
    stream.close()
    cli._print_summary(summary)
    assert summary.status == "completed" and summary.executed == 1
    assert len(run.screen.codes) == 2 and len(set(run.screen.codes)) == 2  # the brief and one approval
    printed = capfd.readouterr()
    places = {"stream": lines.getvalue().encode(), "stdout": printed.out.encode(), "stderr": printed.err.encode(),
              "notices": "".join(run.notices).encode(), "pending": "".join(seen).encode()}
    places.update({str(p): p.read_bytes() for root in (run.out, run.dir) for p in root.rglob("*") if p.is_file()})
    assert any(p.endswith("state.json") for p in places) and any(p.endswith("evidence.db") for p in places)
    for code in run.screen.codes:
        for place, content in places.items():
            assert code.lower().encode() not in content.lower(), place

    [brief], [granted] = run.events("run_brief"), run.events("approval")
    for entry in (brief, granted):
        p = entry.parameters
        assert p["code_ok"] is True and p["attempts"] == 1 and p["outcome"] == "accepted" and p["answer_read"] is None
        assert p["channel"] == "cli" and p["principal"] == interrupt.os_user()
        assert any(p["request_digest"][:12] in text and p["request_digest"] not in text for text in run.screen.shown)
    shown = run.screen.shown[-1]
    assert "tool      : nmap" in shown and f"target    : {IP}" in shown and "INTRUSIVE" in shown


# --- the digest ---------------------------------------------------------------------------------------

def test_the_digest_changes_with_each_field():
    base = dict(run_id="r", request_id="q", tool="nmap", target=IP, parameters={"ports": "1"}, risk=Risk.INTRUSIVE,
                approval_reasons=("a",), plan_sha256="p")
    changes = dict(run_id="r2", request_id="q2", tool="httpx", target="203.0.113.6", parameters={"ports": "2"},
                   risk=Risk.EXPLOIT, approval_reasons=("a", "b"), plan_sha256="p2")
    digests = {request_digest(**base)} | {request_digest(**{**base, k: v}) for k, v in changes.items()}
    digests.add(request_digest(**{**base, "plan_sha256": None}))
    assert len(digests) == len(changes) + 2 and request_digest(**base) == request_digest(**base)


@pytest.mark.parametrize("change", [
    lambda p: p.update(profile="aggressive", ports="1-65535"),
    lambda p: p.update(password="other"),  # redacted: the digest alone would not show it
])
def test_an_action_changed_after_the_answer_is_refused(tmp_path, change):
    parameters = {"profile": "aggressive", "password": "one-of-them"}

    class Changing:
        def approve(self, request):
            change(parameters)
            return True

    class Tool(FakeTool):
        allowed_parameters = FakeTool.allowed_parameters | {"password"}

    tool = Tool()
    summary = run_engagement(_engagement(tmp_path), tmp_path / "out", tools=[tool], approver=Changing(),
                             resolver=lambda h: [IP], notice=lambda line: None, run_now=True,
                             planner=lambda eng: [ToolAction("nmap", IP, parameters)])
    assert tool.calls == [] and summary.denied == 1
    last = [e for e in read_log(summary.audit_log_path) if e.event == "gate_decision"][-1]
    assert last.allowed is False and last.reason.startswith(f"deny: {tools_module.APPROVAL_MISMATCH}")


# --- without --control ------------------------------------------------------------------------------------

def test_without_control_nothing_changes(tmp_path, monkeypatch):
    threads, shown = [], []

    class Tool(FakeTool):
        def run(self, *a, **kw):
            threads.extend(t.name for t in threading.enumerate())
            return super().run(*a, **kw)

    def refuse(*a, **kw):
        raise AssertionError("a control folder without --control")

    monkeypatch.setattr(cli, "ControlFolder", refuse)
    monkeypatch.setattr(cli, "prepare_control_dir", refuse)
    prompts = []
    controller = StopController()
    summary = run_engagement(
        _engagement(tmp_path), tmp_path / "out", tools=[Tool()], resolver=lambda h: [IP], notice=lambda line: None,
        planner=lambda eng: [RISKY], stdin_isatty=True, stdout_isatty=True, brief_input=lambda: "run",
        brief_prompt=prompts.append, stop_controller=controller,
        approver=ConsoleApprover(timeout=5, input_fn=lambda: "y", print_fn=shown.append))
    assert summary.executed == 1 and controller.outside is False
    assert "op06d-control" not in threads and sorted(p.name for p in tmp_path.iterdir()) == ["engagement.yaml", "out"]
    assert prompts == ["EXIT / RUN NOW? Type run and press Enter to RUN NOW. exit, Enter, or no answer within 120s "
                       "EXITs, and nothing is run. [EXIT]: "]
    assert shown == ["\n--- OP-06D: operator approval required ---\niteration : 1\ntool      : nmap\n"
                     f"target    : {IP}\nparameters: {{'profile': 'aggressive'}}\nrisk      : INTRUSIVE\n"
                     "asked for : risk INTRUSIVE\nreason    : look closer\n"
                     "Approve? [y/N] (y or n; times out after 5s and denies): "]
    [entry] = [e for e in read_log(summary.audit_log_path) if e.event == "approval"]
    assert entry.parameters["answer_read"] == "y" and entry.parameters["channel"] == "cli"
    assert len(entry.parameters["request_digest"]) == 64 and "code_ok" not in entry.parameters


def test_run_now_records_the_command_line_as_its_channel(tmp_path):
    summary = run_engagement(_engagement(tmp_path), tmp_path / "out", tools=[FakeTool()], resolver=lambda h: [IP],
                             notice=lambda line: None, planner=lambda eng: [], run_now=True)
    [entry] = [e for e in read_log(summary.audit_log_path) if e.event == "run_brief"]
    assert entry.parameters["channel"] == "cli" and entry.parameters["principal"] == interrupt.os_user()


# --- how an outside stop and older runs read ------------------------------------------------------------------

def test_an_outside_stop_reads_correctly_in_the_stream_the_summary_and_the_chat(tmp_path, monkeypatch, capsys):
    tool = SleepingTool()
    run = Run(tmp_path, monkeypatch, tools=[tool], actions=[ToolAction("nmap", IP, {})])
    lines = io.StringIO()
    run.kw["activity"] = ActivityStream(lines)
    run.meanwhile(tool.started, run.send)
    summary = run.finish()
    cli._print_summary(summary)
    assert "status: interrupted (stopped by an outside request at " in capsys.readouterr().out
    assert "run stopped by an outside request; closing it as interrupted" in lines.getvalue()
    assert "control  stop accepted" in lines.getvalue()
    text = said(console.lookup(reader.get_run(run.out, summary.run_id), "debrief"))
    assert "Why it stopped: an outside request" in text and "run stopped by an outside request" in text
    assert "None (" not in text and "stopped by the operator" not in text


def test_an_old_run_that_ended_as_operator_stop_still_renders(tmp_path):
    from test_web import logged_in

    out = tmp_path / "out"
    run_id = make_run(out, status=None)
    log = AuditLog(_audit(out, ENG.engagement), ENG.engagement)
    log.set_run(run_id)
    log.record("run_brief", tool="operator", allowed=True, parameters={"source": "prompt", "answer_read": "run"})
    log.record("approval", target=IP, tool="nmap", allowed=True, parameters={"iteration": 1, "answer_read": "y"})
    log.record("loop_terminated", tool="orchestrator", reason="operator_stop", parameters={"iteration": 1})
    log.record("run_interrupted", tool="orchestrator", parameters={"signal": "SIGINT"}, reason="stopped")
    store = EvidenceStore(out / "evidence.db")
    store.record_planner(run_id, {"planner": "llm", "provider": "local", "model": "m", "termination": "operator_stop"})
    store.finish_run(run_id, status="completed")

    lines = io.StringIO()
    stream = ActivityStream(lines)
    for entry in read_log(_audit(out, ENG.engagement)):
        stream.on_audit(entry)
    assert "planner stopped: operator_stop" in lines.getvalue() and "run stopped by SIGINT" in lines.getvalue()
    detail = reader.get_run(out, run_id)
    assert detail.summary.termination == "operator_stop"
    assert "Planner ended: operator_stop" in said(console.lookup(detail, "debrief"))
    assert b"operator_stop" in report_files(out, run_id)[0].content
    page = logged_in(out).get(f"/runs/0/{run_id}")
    assert page.status == 200 and "A stop was requested between two steps" in page.text
