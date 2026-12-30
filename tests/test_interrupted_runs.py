# SPDX-License-Identifier: AGPL-3.0-or-later
"""Operator stops: SIGINT and SIGTERM in the middle of a run (both planners),
the run_id at start, ``op06d runs``, and ``op06d report`` on a run that did not
finish. Fake tools and a scripted model; the signals are real
(``signal.raise_signal``) and handled by ``op06d.interrupt``."""

from __future__ import annotations

import hashlib
import json
import os
import signal
import sqlite3
import sys
import threading
import time
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

import op06d.approval as approval
import op06d.cli as cli
from op06d.approval import ConsoleApprover
from op06d.audit import AuditLog, read_log
from op06d.cli import main, run_engagement
from op06d.evidence import EvidenceStore
from op06d.interrupt import RunInterrupted, Stop, StopController
from op06d.llm import LLMSettings
from op06d.toolchain import TOOLCHAIN_ENV
from op06d.tools import Risk, ToolAction, ToolOutput, run_subprocess

IP = "203.0.113.5"
SIGNALS = [(signal.SIGINT, "SIGINT", 130), (signal.SIGTERM, "SIGTERM", 143)]


@pytest.fixture(autouse=True)
def _host_mode(monkeypatch):
    monkeypatch.delenv(TOOLCHAIN_ENV, raising=False)


def _engagement(tmp_path: Path) -> Path:
    now = datetime.now(timezone.utc)
    data = {
        "engagement": "stop-test",
        "authorization": {
            "client": "Test Client", "signed_scope_ref": "SOW-1", "authorized_by": "ops@example.com",
            "window": [(now - timedelta(hours=1)).isoformat(), (now + timedelta(hours=2)).isoformat()],
        },
        "scope": {"in_scope": [IP], "out_of_scope": []},
        "intensity": {"max_rps": 50, "destructive": False},
        "objective": "recon",
    }
    path = tmp_path / "engagement.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


class FakeTool:
    """nmap-shaped output; raises ``signal_on`` (signum) during call ``on_call``."""

    risk = Risk.ACTIVE_RECON
    destructive = False
    allowed_parameters = frozenset({"ports", "profile", "severity", "tags", "template_ids", "port", "scheme"})

    def __init__(self, name="nmap", *, on_call=None, signal_on=None, also=None):
        self.name, self.description = name, f"fake {name}"
        self.on_call, self.signal_on, self.also = on_call, signal_on, also
        self.calls: list[tuple[str, dict]] = []
        self.finished: list[int] = []

    def risk_for(self, parameters):
        return Risk.INTRUSIVE if parameters.get("profile") == "aggressive" else Risk.ACTIVE_RECON

    def run(self, target, parameters, *, hostname=None, deadline=None):
        self.calls.append((target, dict(parameters)))
        if len(self.calls) == self.on_call:
            signal.raise_signal(self.signal_on)
            if self.also is not None:
                self.also()
        self.finished.append(len(self.calls))
        findings = {
            "scanner": "nmap", "version": "7.93",
            "hosts": [{
                "status": "up", "addresses": [{"address": target, "type": "ipv4"}], "hostnames": [],
                "ports": [{"port": 80, "protocol": "tcp", "state": "open", "reason": "syn-ack",
                           "service": {"name": "http", "product": "FakeHTTP", "version": "1.0",
                                       "extrainfo": "", "tunnel": "", "cpe": []}}],
            }],
            "summary": {"hosts_up": 1, "hosts_down": 0, "hosts_total": 1, "elapsed_seconds": 0.1},
        }
        return ToolOutput(findings, raw="<partial nmap output/>", status="ok")


def _three(eng):
    return [ToolAction("nmap", IP, {"ports": p}) for p in ("22", "80", "443")]


def _fixed(tmp_path, tool, lines=None, **kw):
    return run_engagement(_engagement(tmp_path), tmp_path / "out", tools=[tool], non_interactive=True,
                          resolver=lambda h: [IP], planner=_three,
                          notice=(lines.append if lines is not None else lambda line: None), **kw, run_now=True)


def _act(ports):
    return json.dumps({"type": "action", "tool": "nmap", "target": IP,
                       "parameters": {"ports": ports}, "reason": "recon"})


class ScriptLLM:
    def __init__(self, replies, signal_on_call=None, signum=None):
        self.replies, self.calls = list(replies), 0
        self.signal_on_call, self.signum = signal_on_call, signum
        self.after_signal = False
        self.last_usage = None

    def complete(self, system, messages):
        self.calls += 1
        if self.calls == self.signal_on_call:
            signal.raise_signal(self.signum)
            self.after_signal = True  # never reached: the stop ends the model call at once
        return self.replies.pop(0)


def _llm(tmp_path, tool, llm):
    return run_engagement(_engagement(tmp_path), tmp_path / "out", tools=[tool], non_interactive=True,
                          resolver=lambda h: [IP], planner_mode="llm", llm_settings=LLMSettings("local"),
                          llm=llm, notice=lambda line: None, run_now=True)


def _rows(db: Path, sql: str):
    with closing(sqlite3.connect(db)) as conn:
        return conn.execute(sql).fetchall()


def _events(summary):
    return [e for e in read_log(summary.audit_log_path)]  # read_log verifies the hash chain


# --- fixed planner -------------------------------------------------------------------

@pytest.mark.parametrize("signum,name,code", SIGNALS)
def test_fixed_planner_stop_closes_the_run_as_interrupted(tmp_path, signum, name, code):
    tool = FakeTool(on_call=2, signal_on=signum)
    summary = _fixed(tmp_path, tool)

    assert summary.status == "interrupted" and summary.interrupted.name == name
    assert summary.interrupted.exit_code == code
    assert len(tool.calls) == 2  # the third planned action never started
    db = summary.evidence_db_path
    # The finished action is kept; the one in flight is not stored at all.
    assert _rows(db, "SELECT iteration, outcome, executed FROM actions") == [(1, "executed", 1)]
    [(status, ended, sha)] = _rows(db, "SELECT status, ended_at, audit_log_sha256 FROM runs")
    assert status == "interrupted" and ended
    assert sha == hashlib.sha256(summary.audit_log_path.read_bytes()).hexdigest()

    events = _events(summary)
    kinds = [e.event for e in events]
    assert kinds.count("action_executed") == 1
    [flight] = [e for e in events if e.event == "action_interrupted"]
    assert flight.tool == "nmap" and flight.parameters["iteration"] == 2
    assert flight.parameters["signal"] == name and "partial output discarded" in flight.reason
    [stopped] = [e for e in events if e.event == "run_interrupted"]
    assert stopped.parameters["run_id"] == summary.run_id and stopped.parameters["signal"] == name
    assert [a["parameters"] for a in stopped.parameters["not_run"]] == [{"ports": "443"}]
    # closing the run records the rating of the port 80 finding, then the merge, before the log hash is taken
    assert kinds.index("action_interrupted") < kinds.index("run_interrupted") == len(kinds) - 3
    assert kinds[-2:] == ["finding_adjusted", "findings_merged"]

    html = summary.report_html_path.read_text(encoding="utf-8")
    assert f"stopped it ({name})" in html and "did not finish" in html
    assert "run_interrupted" in html and "action_interrupted" in html
    assert "nmap on 203.0.113.5 (step 2) was running at the stop" in html
    assert html.count("was planned and did not run") == 1  # step 3


def test_fixed_planner_stop_between_actions_lists_every_remaining_action(tmp_path, monkeypatch):
    # The signal arrives after the tool finished, while its result is stored:
    # that action completes and is kept; the remaining two did not run.
    real = EvidenceStore.record_action

    def record_then_signal(self, run_id, result, **kw):
        action_id = real(self, run_id, result, **kw)
        signal.raise_signal(signal.SIGINT)
        return action_id

    monkeypatch.setattr(EvidenceStore, "record_action", record_then_signal)
    tool = FakeTool()
    summary = _fixed(tmp_path, tool)
    assert summary.status == "interrupted" and len(tool.calls) == 1
    assert _rows(summary.evidence_db_path, "SELECT iteration, outcome FROM actions") == [(1, "executed")]
    run = EvidenceStore(summary.evidence_db_path).reconstruct_run(summary.run_id)
    assert run.interruption["in_flight"] is None
    assert [a["parameters"]["ports"] for a in run.interruption["not_run"]] == ["80", "443"]
    html = summary.report_html_path.read_text(encoding="utf-8")
    assert html.count("was planned and did not run") == 2 and "action_interrupted" not in html


def test_stop_while_waiting_for_approval_does_not_run_the_action(tmp_path):
    def approve(request):
        signal.raise_signal(signal.SIGINT)
        time.sleep(5)  # a real wait the stop cuts short
        return True

    class Approver:
        def approve(self, request):
            return approve(request)

    tool = FakeTool()
    started = time.monotonic()
    summary = run_engagement(
        _engagement(tmp_path), tmp_path / "out", tools=[tool], approver=Approver(),
        resolver=lambda h: [IP], notice=lambda line: None,
        planner=lambda eng: [ToolAction("nmap", IP, {"profile": "aggressive"})], run_now=True,
    )
    assert time.monotonic() - started < 4
    assert summary.status == "interrupted" and tool.calls == []
    [flight] = [e for e in _events(summary) if e.event == "action_interrupted"]
    assert flight.parameters["phase"] == "approval" and "not run" in flight.reason
    assert "was waiting for operator approval at the stop" in summary.report_html_path.read_text(encoding="utf-8")


def _needs_approval(tmp_path, tool, stop, **kw):
    return run_engagement(
        _engagement(tmp_path), tmp_path / "out", tools=[tool], resolver=lambda h: [IP],
        notice=lambda line: None, planner=lambda eng: [ToolAction("nmap", IP, {"profile": "aggressive"})],
        stop_controller=stop, **{"run_now": True, **kw})


def _assert_stopped_at_the_approval(summary, tool):
    assert summary.status == "interrupted" and summary.interrupted.exit_code == 130 and tool.calls == []
    events = _events(summary)
    [flight] = [e for e in events if e.event == "action_interrupted"]
    assert flight.parameters["phase"] == "approval" and flight.parameters["signal"] == "SIGINT"
    assert len([e for e in events if e.event == "run_interrupted"]) == 1
    return [e for e in events if e.event == "approval"]


def test_a_stop_just_before_the_approval_prompt_waits_is_no_decline(tmp_path):
    class SignalAfterTheCheck(StopController):
        """Ctrl+C right after the check that opens the prompt's interruptible region."""

        def check(self):
            super().check()
            if sys._getframe(1).f_code.co_name == "interruptible":
                signal.raise_signal(signal.SIGINT)

    never = threading.Event()
    tool = FakeTool()
    try:
        summary = _needs_approval(tmp_path, tool, SignalAfterTheCheck(), approver=ConsoleApprover(
            timeout=2, input_fn=lambda: str(never.wait(10)), print_fn=lambda s: None))
    finally:
        never.set()
    assert _assert_stopped_at_the_approval(summary, tool) == []


class _StoppedRead:
    """A terminal whose read returns ``result`` at the moment a stop arrives."""

    def __init__(self, stop, result):
        self.stop, self.result = stop, result

    def discard(self):
        return False

    def read(self, prompt, asked_at, deadline):
        self.stop.requested = Stop(signal.SIGINT, datetime.now(timezone.utc))
        return self.result


@pytest.mark.parametrize("result", [("y", "line"), ("n", "line"), (None, "timeout"), (None, "eof")])
def test_a_stop_together_with_the_approvals_answer_or_deadline_wins(tmp_path, monkeypatch, result):
    stop, tool = StopController(), FakeTool()
    monkeypatch.setattr(approval, "_source", lambda *a: _StoppedRead(stop, result))
    summary = _needs_approval(tmp_path, tool, stop, approver=ConsoleApprover(timeout=5, print_fn=lambda s: None))
    assert _assert_stopped_at_the_approval(summary, tool) == []


@pytest.mark.parametrize("result", [("run", "line"), ("exit", "line"), (None, "timeout")])
def test_a_stop_together_with_the_briefs_answer_or_deadline_wins(tmp_path, monkeypatch, result):
    stop, tool = StopController(), FakeTool()
    monkeypatch.setattr(approval, "_source", lambda *a: _StoppedRead(stop, result))
    summary = _needs_approval(tmp_path, tool, stop, run_now=False, stdin_isatty=True, stdout_isatty=True,
                              brief_prompt=lambda text: None)
    assert summary.status == "interrupted" and tool.calls == []
    events = _events(summary)
    assert not [e for e in events if e.event in ("run_brief", "approval")]
    [stopped] = [e for e in events if e.event == "run_interrupted"]
    assert len(stopped.parameters["not_run"]) == 1


def test_a_stop_while_the_approval_is_recorded_does_not_run_the_action(tmp_path, monkeypatch):
    real = AuditLog.record

    def record_then_signal(self, event, *args, **kw):
        entry = real(self, event, *args, **kw)
        if event == "approval":
            signal.raise_signal(signal.SIGINT)
        return entry

    monkeypatch.setattr(AuditLog, "record", record_then_signal)
    tool = FakeTool()
    summary = _needs_approval(tmp_path, tool, StopController(), approver=ConsoleApprover(
        timeout=5, input_fn=lambda: "y", print_fn=lambda s: None))
    [granted] = _assert_stopped_at_the_approval(summary, tool)  # the answer came first and stays on record
    assert granted.allowed is True


# --- LLM planner ---------------------------------------------------------------------

@pytest.mark.parametrize("signum,name,code", SIGNALS)
def test_llm_planner_stop_in_a_tool_closes_the_run_as_interrupted(tmp_path, signum, name, code):
    tool = FakeTool(on_call=2, signal_on=signum)
    llm = ScriptLLM([_act("22"), _act("80"), _act("443")])
    summary = _llm(tmp_path, tool, llm)

    assert summary.status == "interrupted" and summary.interrupted.exit_code == code
    assert summary.termination == "interrupted" and llm.calls == 2
    db = summary.evidence_db_path
    assert _rows(db, "SELECT iteration, outcome FROM actions") == [(1, "executed")]
    assert _rows(db, "SELECT status FROM runs") == [("interrupted",)]
    run = EvidenceStore(db).reconstruct_run(summary.run_id)
    assert run.planner["termination"] == "interrupted" and run.planner["iterations"] == 2
    assert run.planner["actions"] == 1 and run.interruption["not_run"] == []

    events = _events(summary)
    kinds = [e.event for e in events]
    loop_end = [e for e in events if e.event == "loop_terminated"]
    assert [e.reason for e in loop_end] == ["interrupted"]
    assert kinds.index("action_interrupted") < kinds.index("loop_terminated") < kinds.index("run_interrupted")

    html = summary.report_html_path.read_text(encoding="utf-8")
    assert "The LLM planner was stopped; no further actions were proposed." in html
    assert f"stopped it ({name})" in html and "interrupted" in html


def test_llm_planner_stop_during_the_model_call_abandons_it(tmp_path):
    tool = FakeTool()
    llm = ScriptLLM([_act("22"), _act("80")], signal_on_call=2, signum=signal.SIGINT)
    summary = _llm(tmp_path, tool, llm)
    assert summary.status == "interrupted" and llm.calls == 2 and not llm.after_signal
    assert len(tool.calls) == 1
    run = EvidenceStore(summary.evidence_db_path).reconstruct_run(summary.run_id)
    assert run.interruption["in_flight"] is None and run.planner["termination"] == "interrupted"
    assert not [e for e in _events(summary) if e.event == "action_interrupted"]


# --- the tool process ------------------------------------------------------------------

def test_a_stop_terminates_the_running_process_and_discards_its_output(tmp_path):
    # The child ignores SIGTERM where it can (POSIX), so the kill after the grace period ends it.
    child = ("import signal, sys, time\n"
             "if hasattr(signal, 'SIGTERM'): signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
             "print('partial', flush=True)\n"
             "time.sleep(60)\n")
    stop = StopController(grace=0.5)
    timer = threading.Timer(0.5, stop.request, args=(signal.SIGTERM,))
    started = time.monotonic()
    with stop.active():
        timer.start()
        with pytest.raises(RunInterrupted) as info:
            run_subprocess([sys.executable, "-c", child], 30, env=dict(os.environ))
    assert time.monotonic() - started < 10
    assert info.value.stop.name == "SIGTERM"


def test_no_process_starts_after_a_stop():
    stop = StopController()
    with stop.active():
        stop.request(signal.SIGINT)
        with pytest.raises(RunInterrupted):
            run_subprocess([sys.executable, "-c", "raise SystemExit(3)"], 30, env=dict(os.environ))


# --- second signal ---------------------------------------------------------------------

class ForcedExit(BaseException):
    pass


def test_second_signal_exits_at_once_with_the_signal_code():
    codes = []
    stop = StopController(force_exit=codes.append)
    stop.request(signal.SIGINT)
    stop.request(signal.SIGTERM)
    assert codes == [143]


def test_second_signal_during_shutdown_forces_exit_and_leaves_the_store(tmp_path, monkeypatch):
    def forced(code):
        raise ForcedExit(code)

    real = EvidenceStore.record_interruption

    def record_then_signal(self, run_id, interruption):
        signal.raise_signal(signal.SIGTERM)  # the second signal, during the shutdown
        return real(self, run_id, interruption)

    monkeypatch.setattr(EvidenceStore, "record_interruption", record_then_signal)
    tool = FakeTool(on_call=1, signal_on=signal.SIGINT)
    with pytest.raises(ForcedExit) as info:
        _fixed(tmp_path, tool, stop_controller=StopController(force_exit=forced))
    assert info.value.args == (143,)
    db = tmp_path / "out" / "evidence.db"
    assert _rows(db, "SELECT status, ended_at FROM runs") == [("running", None)]
    assert _rows(db, "SELECT count(*) FROM run_interruption") == [(0,)]
    assert not list((tmp_path / "out").glob("*.html"))


# --- exit codes through the CLI ----------------------------------------------------------

@pytest.mark.parametrize("signum,name,code", SIGNALS)
def test_op06d_run_exits_130_or_143_and_prints_the_partial_report(tmp_path, monkeypatch, capsys,
                                                                     signum, name, code):
    tools = [FakeTool("nmap", on_call=1, signal_on=signum), FakeTool("nuclei")]
    monkeypatch.setattr(cli, "default_tools", lambda eng, **kw: tools)
    rc = main(["run", "--run-now", "--engagement", str(_engagement(tmp_path)), "--out", str(tmp_path / "o"),
               "--non-interactive", "--quiet"])
    out = capsys.readouterr().out
    assert rc == code
    lines = out.splitlines()
    assert lines[0].startswith("run_id: ") and lines[1] == "plan: 1 nmap + 1 httpx + 1 ffuf + 1 nuclei"
    assert f"status: interrupted (stopped by {name}" in out and "report (html):" in out
    assert tools[1].calls == []


def test_completed_run_is_unchanged(tmp_path, monkeypatch, capsys):
    tools = [FakeTool("nmap"), FakeTool("nuclei")]
    monkeypatch.setattr(cli, "default_tools", lambda eng, **kw: tools)
    handlers = signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM)
    rc = main(["run", "--run-now", "--engagement", str(_engagement(tmp_path)), "--out", str(tmp_path / "o"),
               "--non-interactive"])
    out = capsys.readouterr().out
    assert rc == 0 and "status: completed" in out
    db = tmp_path / "o" / "evidence.db"
    assert _rows(db, "SELECT status FROM runs") == [("completed",)]
    assert _rows(db, "SELECT count(*) FROM actions") == [(4,)]  # httpx and ffuf: refused, no such tool here
    assert _rows(db, "SELECT count(*) FROM run_interruption") == [(0,)]
    [html] = list((tmp_path / "o").glob("*.html"))
    text = html.read_text(encoding="utf-8")
    assert "did not finish" not in text and "run_interrupted" not in text
    events = read_log(next((tmp_path / "o" / "audit").glob("*.jsonl")))
    assert not [e for e in events if e.event in ("run_interrupted", "action_interrupted")]
    # The run's handlers are removed again afterwards.
    assert (signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM)) == handlers


# --- run_id at start ------------------------------------------------------------------------

def test_run_id_is_printed_and_audited_before_the_first_action(tmp_path):
    lines: list[str] = []
    tool = FakeTool()
    seen_before_first_call = []
    real_run = tool.run

    def run(target, parameters, *, hostname=None, deadline=None):
        if not tool.calls:
            seen_before_first_call.extend(lines)
        return real_run(target, parameters, hostname=hostname, deadline=deadline)

    tool.run = run
    summary = _fixed(tmp_path, tool, lines)
    assert seen_before_first_call[0] == f"run_id: {summary.run_id}"
    events = _events(summary)
    kinds = [e.event for e in events]
    [started] = [e for e in events if e.event == "run_started"]
    assert started.parameters == {"run_id": summary.run_id, "planner": "fixed",
                                  "console_allowed_providers": ["local"]}
    assert kinds.index("run_started") < kinds.index("gate_decision")


def test_llm_run_id_is_audited_before_the_planner_starts(tmp_path):
    lines: list[str] = []
    summary = run_engagement(_engagement(tmp_path), tmp_path / "out", tools=[FakeTool()],
                             non_interactive=True, resolver=lambda h: [IP], planner_mode="llm",
                             llm_settings=LLMSettings("local"),
                             llm=ScriptLLM([json.dumps({"type": "done", "summary": "ok"})]),
                             notice=lines.append, run_now=True)
    assert lines[0] == f"run_id: {summary.run_id}" and lines[1].startswith("brief: stop-test, llm planner")
    kinds = [e.event for e in _events(summary)]
    assert kinds.index("run_started") < kinds.index("planner_config") < kinds.index("run_brief")


# --- op06d runs -------------------------------------------------------------------------------

def test_runs_lists_completed_interrupted_and_running_runs(tmp_path, capsys):
    out = tmp_path / "out"
    _fixed(tmp_path, FakeTool())  # completed: 3 executed
    _fixed(tmp_path, FakeTool(on_call=2, signal_on=signal.SIGINT))  # interrupted: 1 executed
    store = EvidenceStore(out / "evidence.db")
    from op06d.engagement import load_engagement
    store.start_run(load_engagement(_engagement(tmp_path)))  # still running (force-killed)

    assert main(["runs", "--db", str(out / "evidence.db")]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 3
    assert "status=completed" in lines[0] and "executed=3 denied=0 declined=0 tool_errors=0 findings=1" in lines[0]
    assert "status=interrupted" in lines[1] and "executed=1 " in lines[1] and "finished=-" not in lines[1]
    assert "status=running" in lines[2] and "finished=-" in lines[2] and "executed=0 " in lines[2]
    assert all("stop-test" in ln for ln in lines)


def test_runs_on_an_empty_store_says_so(tmp_path, capsys):
    db = tmp_path / "evidence.db"
    EvidenceStore(db)
    assert main(["runs", "--db", str(db)]) == 0
    assert capsys.readouterr().out.strip() == f"no runs in {db}"


def test_runs_on_a_missing_store_is_an_error(tmp_path, capsys):
    assert main(["runs", "--db", str(tmp_path / "nope.db")]) == 2
    assert "no evidence store" in capsys.readouterr().err


# --- op06d report on runs that did not finish --------------------------------------------------

def test_report_renders_an_interrupted_run(tmp_path):
    summary = _fixed(tmp_path, FakeTool(on_call=2, signal_on=signal.SIGTERM))
    assert main(["report", "--db", str(summary.evidence_db_path), "--run", summary.run_id,
                 "--out", str(tmp_path / "r")]) == 0
    [html] = list((tmp_path / "r").glob("*.html"))
    text = html.read_text(encoding="utf-8")
    assert "did not finish" in text and "stopped it (SIGTERM)" in text


def test_report_renders_a_legacy_running_run_from_an_old_store(tmp_path):
    # A store from before the interrupted status: no run_interruption table, the run
    # left running by a stop, with one finished action.
    summary = _fixed(tmp_path, FakeTool())
    db = summary.evidence_db_path
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("UPDATE runs SET status='running', ended_at=NULL, audit_log_sha256=NULL")
        conn.execute("DELETE FROM actions WHERE iteration > 1")
        conn.execute("DROP TABLE run_interruption")
        conn.commit()

    assert main(["report", "--db", str(db), "--run", summary.run_id, "--out", str(tmp_path / "r")]) == 0
    text = next((tmp_path / "r").glob("*.html")).read_text(encoding="utf-8")
    assert "This run did not finish." in text and "run_not_finished" in text
    # Read from a private copy: the old store itself is not migrated.
    assert _rows(db, "SELECT name FROM sqlite_master WHERE name='run_interruption'") == []
