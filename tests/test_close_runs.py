# SPDX-License-Identifier: AGPL-3.0-or-later
"""Closing runs on every exit path: internal errors close the run as failed,
the LLM planner's terminations map to a status, a stop during the closing
steps still closes the run as interrupted, ``op06d runs --close`` closes a run
whose process died, and tool processes run in their own process group. Fake
tools and a scripted model; the POSIX process tests spawn harmless Python
processes and are skipped on Windows."""

from __future__ import annotations

import argparse
import json
import os
import signal
import sqlite3
import subprocess
import sys
import time
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

import op06d.cli as cli
import op06d.closing as closing_mod
from op06d import children, interrupt
from op06d.audit import AuditError, AuditLog, read_log
from op06d.cli import main, run_engagement
from op06d.closing import close_run
from op06d.evidence import EvidenceError, EvidenceStore
from op06d.llm import LLMError, LLMSettings
from op06d.orchestrator import TERMINATION_STATUS, Termination, status_for
from op06d.severity_mapping import DEFAULT_SEVERITY_MAPPING_PATH, load_severity_mapping
from op06d.toolchain import TOOLCHAIN_ENV
from op06d.tools import Risk, ToolAction, ToolOutput, run_subprocess

IP = "203.0.113.5"
SRC = str(Path(__file__).resolve().parents[1] / "src")
posix_only = pytest.mark.skipif(os.name != "posix", reason="process groups are POSIX only")
linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="PR_SET_PDEATHSIG is Linux only")


@pytest.fixture(autouse=True)
def _host_mode(monkeypatch):
    monkeypatch.delenv(TOOLCHAIN_ENV, raising=False)


def _engagement(tmp_path: Path) -> Path:
    now = datetime.now(timezone.utc)
    data = {
        "engagement": "close-test",
        "authorization": {
            "client": "Test Client", "signed_scope_ref": "SOW-1", "authorized_by": "ops@example.com",
            "window": [(now - timedelta(hours=1)).isoformat(), (now + timedelta(hours=2)).isoformat()],
        },
        "scope": {"in_scope": [IP], "out_of_scope": []},
        "intensity": {"max_rps": 50, "destructive": False},
        "objective": "recon",
    }
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / "engagement.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


class FakeTool:
    """nmap-shaped output: an HTTP service without TLS on port 8080, which the
    nmap severity rules raise to medium (redirect behaviour not checked)."""

    risk = Risk.ACTIVE_RECON
    destructive = False
    allowed_parameters = frozenset({"ports", "profile", "severity", "tags", "template_ids", "port", "scheme"})

    def __init__(self, name="nmap", *, on_call=None, signal_on=None):
        self.name, self.description = name, f"fake {name}"
        self.on_call, self.signal_on = on_call, signal_on
        self.calls = 0

    def risk_for(self, parameters):
        return Risk.ACTIVE_RECON

    def run(self, target, parameters, *, hostname=None, deadline=None):
        self.calls += 1
        if self.calls == self.on_call:
            signal.raise_signal(self.signal_on)
        findings = {
            "scanner": "nmap", "version": "7.93",
            "hosts": [{
                "status": "up", "addresses": [{"address": target, "type": "ipv4"}], "hostnames": [],
                "ports": [{"port": 8080, "protocol": "tcp", "state": "open", "reason": "syn-ack",
                           "service": {"name": "http", "product": "FakeHTTP", "version": "1.0",
                                       "extrainfo": "", "tunnel": "", "cpe": []}}],
            }],
            "summary": {"hosts_up": 1, "hosts_down": 0, "hosts_total": 1, "elapsed_seconds": 0.1},
        }
        return ToolOutput(findings, raw="<nmap/>", status="ok")


def _three(eng):
    return [ToolAction("nmap", IP, {"ports": p}) for p in ("22", "80", "443")]


def _fixed(tmp_path, tool=None, lines=None, **kw):
    return run_engagement(_engagement(tmp_path), tmp_path / "out", tools=[tool or FakeTool()],
                          non_interactive=True, resolver=lambda h: [IP], planner=_three,
                          notice=(lines.append if lines is not None else lambda line: None), run_now=True, **kw)


def _act(ports):
    return json.dumps({"type": "action", "tool": "nmap", "target": IP,
                       "parameters": {"ports": ports}, "reason": "recon"})


class ScriptLLM:
    def __init__(self, replies):
        self.replies = list(replies)
        self.last_usage = None

    def complete(self, system, messages):
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply


def _llm(tmp_path, llm, **kw):
    return run_engagement(_engagement(tmp_path), tmp_path / "out", tools=[FakeTool()], non_interactive=True,
                          resolver=lambda h: [IP], planner_mode="llm", llm_settings=LLMSettings("local"),
                          llm=llm, notice=lambda line: None, run_now=True, **kw)


def _rows(db: Path, sql: str, *params):
    with closing(sqlite3.connect(db)) as conn:
        return conn.execute(sql, params).fetchall()


def _db(tmp_path) -> Path:
    return tmp_path / "out" / "evidence.db"


def _log_path(tmp_path) -> Path:
    return next((tmp_path / "out" / "audit").glob("*.jsonl"))


def _events(tmp_path) -> list:
    return read_log(_log_path(tmp_path))  # read_log verifies the hash chain


def _fail_on_action(monkeypatch, n: int, exc: BaseException) -> None:
    """Make the n-th EvidenceStore.record_action raise ``exc``."""
    real = EvidenceStore.record_action
    seen = {"n": 0}

    def record_action(self, *a, **kw):
        seen["n"] += 1
        if seen["n"] == n:
            raise exc
        return real(self, *a, **kw)

    monkeypatch.setattr(EvidenceStore, "record_action", record_action)


def _severities(db: Path) -> list[tuple[str, str]]:
    return _rows(db, "SELECT finding_id, severity FROM findings ORDER BY finding_id")


def _crashed_run(tmp_path, monkeypatch) -> str:
    """A run whose process 'died' during its second action: the store is left
    as it is (status running), as after a SIGKILL."""
    _fail_on_action(monkeypatch, 2, SystemExit(137))
    with pytest.raises(SystemExit):
        _fixed(tmp_path)
    monkeypatch.undo()
    monkeypatch.delenv(TOOLCHAIN_ENV, raising=False)
    [(run_id, status)] = _rows(_db(tmp_path), "SELECT run_id, status FROM runs")
    assert status == "running"
    return run_id


# --- internal errors close the run as failed ---------------------------------------------

CRASHES = [
    AuditError("audit write failed: disk full"),
    EvidenceError("cannot write the evidence store"),
    sqlite3.OperationalError("database disk image is malformed"),
    RuntimeError("something broke"),
]


@pytest.mark.parametrize("exc", CRASHES, ids=lambda e: type(e).__name__)
def test_an_internal_error_closes_the_run_as_failed_with_a_report(tmp_path, monkeypatch, capsys, exc):
    _fail_on_action(monkeypatch, 2, exc)
    monkeypatch.setattr(cli, "default_tools", lambda eng, **kw: [FakeTool()])
    monkeypatch.setattr(cli, "plan_targets", lambda eng, preview: cli.TargetPlan("once", tuple(_three(eng)), ()))
    rc = main(["run", "--run-now", "--engagement", str(_engagement(tmp_path)), "--out", str(tmp_path / "out"),
               "--non-interactive", "--quiet"])
    err = capsys.readouterr().err
    assert rc == 1
    assert "Traceback" not in err
    [line] = [x for x in err.splitlines() if x.startswith("error:")]
    [(run_id, status, ended, sha)] = _rows(_db(tmp_path), "SELECT run_id, status, ended_at, audit_log_sha256 "
                                                           "FROM runs")
    assert status == "failed" and ended and sha
    assert type(exc).__name__ in line and run_id in line and "report: " in line
    [html] = list((tmp_path / "out").glob("*.html"))
    assert str(html) in line
    text = html.read_text(encoding="utf-8")
    assert "internal error" in text and type(exc).__name__ in text
    failed = [e for e in _events(tmp_path) if e.event == "run_failed"]
    assert len(failed) == 1 and failed[0].parameters["error"] == type(exc).__name__
    interruption = json.loads(_rows(_db(tmp_path), "SELECT interruption_json FROM run_interruption")[0][0])
    assert interruption["error"] == type(exc).__name__ and interruption["failed"] is True
    # The first action's finding is in the report, rated.
    assert _rows(_db(tmp_path), "SELECT count(*) FROM actions") == [(1,)]


def test_an_exception_from_on_step_closes_an_llm_run_as_failed(tmp_path, monkeypatch):
    _fail_on_action(monkeypatch, 1, RuntimeError("on_step broke"))
    llm = ScriptLLM([_act("22"), '{"type": "done", "summary": "done"}'])
    with pytest.raises(RuntimeError, match="on_step broke") as info:
        _llm(tmp_path, llm)
    run_id, report, closed_ok = info.value.op06d_run
    assert closed_ok and report is not None and report.is_file()
    assert _rows(_db(tmp_path), "SELECT status FROM runs") == [("failed",)]
    events = _events(tmp_path)
    ends = [e for e in events if e.event == "loop_terminated"]
    assert len(ends) == 1 and ends[0].reason == "internal_error"
    assert [e.event for e in events].index("loop_terminated") < [e.event for e in events].index("run_failed")


def test_run_failed_is_not_written_when_the_log_no_longer_accepts_writes(tmp_path, monkeypatch):
    real = AuditLog.record

    def record(self, event, **kw):
        if event == "run_failed":
            raise AuditError("audit log is unusable after an earlier write failure")
        return real(self, event, **kw)

    monkeypatch.setattr(AuditLog, "record", record)
    _fail_on_action(monkeypatch, 2, RuntimeError("boom"))
    with pytest.raises(RuntimeError):
        _fixed(tmp_path)
    assert _rows(_db(tmp_path), "SELECT status FROM runs") == [("failed",)]
    assert not [e for e in _events(tmp_path) if e.event == "run_failed"]
    assert list((tmp_path / "out").glob("*.html"))


def test_when_closing_fails_the_original_error_is_reported_and_the_run_stays_running(
        tmp_path, monkeypatch, capsys):
    _fail_on_action(monkeypatch, 2, RuntimeError("the original error"))

    def unwritable(self, run_id, **kw):
        raise sqlite3.OperationalError("attempt to write a readonly database")

    monkeypatch.setattr(EvidenceStore, "finish_run", unwritable)
    monkeypatch.setattr(cli, "default_tools", lambda eng, **kw: [FakeTool()])
    monkeypatch.setattr(cli, "plan_targets", lambda eng, preview: cli.TargetPlan("once", tuple(_three(eng)), ()))
    rc = main(["run", "--run-now", "--engagement", str(_engagement(tmp_path)), "--out", str(tmp_path / "out"),
               "--non-interactive", "--quiet"])
    err = capsys.readouterr().err
    assert rc == 1 and "Traceback" not in err
    [(run_id, status, ended)] = _rows(_db(tmp_path), "SELECT run_id, status, ended_at FROM runs")
    assert status == "running" and ended is None
    [closing_line] = [x for x in err.splitlines() if "could not be closed" in x]
    assert f"op06d runs --db {_db(tmp_path)} --close {run_id}" in closing_line
    [last] = [x for x in err.splitlines() if x.startswith("error: internal error")]
    assert "RuntimeError: the original error" in last and run_id in last


# --- close_run --------------------------------------------------------------------------

def test_close_run_is_idempotent(tmp_path):
    summary = _fixed(tmp_path)
    db = _db(tmp_path)
    before = _rows(db, "SELECT * FROM runs"), _rows(db, "SELECT * FROM findings")
    mtime = summary.report_html_path.stat().st_mtime_ns
    with EvidenceStore.open(db) as store:
        again = close_run(store, summary.run_id, log=summary.audit_log_path,
                          severity_mapping=load_severity_mapping(DEFAULT_SEVERITY_MAPPING_PATH),
                          status="failed", out_dir=tmp_path / "out")
    assert again.already_closed and again.status == "completed"
    assert again.report_html_path == summary.report_html_path
    assert (_rows(db, "SELECT * FROM runs"), _rows(db, "SELECT * FROM findings")) == before
    assert summary.report_html_path.stat().st_mtime_ns == mtime


def test_rules_are_not_applied_twice_after_a_close_that_did_not_finish(tmp_path, monkeypatch):
    run_id = _crashed_run(tmp_path, monkeypatch)
    db = _db(tmp_path)
    mapping = load_severity_mapping(DEFAULT_SEVERITY_MAPPING_PATH)
    real = EvidenceStore.finish_run
    monkeypatch.setattr(EvidenceStore, "finish_run",
                        lambda self, *a, **k: (_ for _ in ()).throw(sqlite3.OperationalError("locked")))
    with EvidenceStore.open(db) as store, pytest.raises(sqlite3.OperationalError):
        close_run(store, run_id, log=_log_path(tmp_path), severity_mapping=mapping, status="crashed",
                  out_dir=tmp_path / "out")
    first = _rows(db, "SELECT finding_id, severity, evidence_json FROM findings")
    monkeypatch.setattr(EvidenceStore, "finish_run", real)
    with EvidenceStore.open(db) as store:
        close_run(store, run_id, log=_log_path(tmp_path), severity_mapping=mapping, status="crashed",
                  out_dir=tmp_path / "out")
    assert _rows(db, "SELECT finding_id, severity, evidence_json FROM findings") == first
    [(evidence,)] = _rows(db, "SELECT evidence_json FROM findings")
    assert json.loads(evidence)["source_severity"] == "info"


def test_severity_rules_apply_to_interrupted_failed_and_crashed_runs(tmp_path, monkeypatch):
    # The same finding (the first action's) in each run: the counts match a completed run.
    done = _fixed(tmp_path / "completed")
    expected = _severities(done.evidence_db_path)
    assert expected and all(sev == "medium" for _, sev in expected)

    stopped = _fixed(tmp_path / "interrupted", FakeTool(on_call=2, signal_on=signal.SIGINT))
    assert stopped.status == "interrupted"
    assert _severities(stopped.evidence_db_path) == expected

    _fail_on_action(monkeypatch, 2, RuntimeError("boom"))
    with pytest.raises(RuntimeError):
        _fixed(tmp_path / "failed")
    monkeypatch.undo()
    monkeypatch.delenv(TOOLCHAIN_ENV, raising=False)
    assert _rows(_db(tmp_path / "failed"), "SELECT status FROM runs") == [("failed",)]
    assert _severities(_db(tmp_path / "failed")) == expected

    crashed = tmp_path / "crashed"
    run_id = _crashed_run(crashed, monkeypatch)
    rc = main(["runs", "--db", str(_db(crashed)), "--close", run_id, "--yes"])
    assert rc == 0
    assert _rows(_db(crashed), "SELECT status FROM runs") == [("crashed",)]
    assert _severities(_db(crashed)) == expected


# --- statuses from the planner's termination ----------------------------------------------

def test_every_termination_has_a_status():
    assert set(TERMINATION_STATUS) == set(Termination)
    assert status_for(Termination.MODEL_FAILURE) == "incomplete"
    assert status_for(Termination.WINDOW_EXPIRED) == "incomplete"
    assert status_for(Termination.OBJECTIVE_MET) == "completed"
    assert status_for(Termination.MAX_ACTIONS) == "completed"
    assert status_for(Termination.INTERNAL_ERROR) == "failed"
    for t in (Termination.WINDOW_NOT_OPEN, Termination.WINDOW_ENDING, Termination.MODEL_REFUSED,
              Termination.PLANNER_FAILURE, Termination.GATE_UNUSABLE, Termination.AUDIT_FAILURE):
        assert status_for(t) == "incomplete"


def test_a_model_failure_closes_the_run_as_incomplete(tmp_path):
    summary = _llm(tmp_path, ScriptLLM([_act("22"), LLMError("connection refused")]))
    assert summary.termination == "model_failure" and summary.status == "incomplete"
    assert summary.exit_code == 0
    assert _rows(_db(tmp_path), "SELECT status FROM runs") == [("incomplete",)]
    text = summary.report_html_path.read_text(encoding="utf-8")
    assert "before its objective was met" in text and "model_failure" in text


def test_objective_met_stays_completed(tmp_path):
    summary = _llm(tmp_path, ScriptLLM([_act("22"), '{"type": "done", "summary": "done"}']))
    assert summary.termination == "objective_met" and summary.status == "completed"


# --- a stop during the closing steps -----------------------------------------------------

@pytest.mark.parametrize("signum,name,code", [(signal.SIGINT, "SIGINT", 130), (signal.SIGTERM, "SIGTERM", 143)])
def test_a_stop_during_the_closing_steps_closes_the_run_as_interrupted(tmp_path, monkeypatch, capsys,
                                                                        signum, name, code):
    real = closing_mod.apply_nmap_severity_rules

    def rules_then_signal(findings, mapping):
        signal.raise_signal(signum)  # the first signal, after the last check of the run
        return real(findings, mapping)

    monkeypatch.setattr(closing_mod, "apply_nmap_severity_rules", rules_then_signal)
    monkeypatch.setattr(cli, "default_tools", lambda eng, **kw: [FakeTool()])
    monkeypatch.setattr(cli, "plan_targets", lambda eng, preview: cli.TargetPlan("once", tuple(_three(eng)), ()))
    rc = main(["run", "--run-now", "--engagement", str(_engagement(tmp_path)), "--out", str(tmp_path / "out"),
               "--non-interactive", "--quiet"])
    out = capsys.readouterr().out
    assert rc == code
    assert f"status: interrupted (stopped by {name}" in out
    [(status, sha)] = _rows(_db(tmp_path), "SELECT status, audit_log_sha256 FROM runs")
    assert status == "interrupted" and sha
    stop = json.loads(_rows(_db(tmp_path), "SELECT interruption_json FROM run_interruption")[0][0])
    assert stop["signal"] == name and stop["in_flight"] is None and stop["not_run"] == []
    # Every action finished and the closing steps completed: rated, hashed, reported.
    assert _rows(_db(tmp_path), "SELECT count(*) FROM actions") == [(3,)]
    assert {sev for _, sev in _severities(_db(tmp_path))} == {"medium"}
    assert [e for e in _events(tmp_path) if e.event == "run_interrupted"]
    assert list((tmp_path / "out").glob("*.html"))


# --- op06d runs --close --------------------------------------------------------------------

def _close_args(db, run_id, *, yes=False, out=None):
    return argparse.Namespace(db=str(db), close=run_id, yes=yes, out=out)


def test_close_closes_a_running_run_as_crashed_with_a_report(tmp_path, monkeypatch, capsys):
    run_id = _crashed_run(tmp_path, monkeypatch)
    capsys.readouterr()
    answers = iter(["closed", " Close "])
    rc = cli._cmd_close(_close_args(_db(tmp_path), run_id), input_fn=lambda *a: next(answers),
                        stdin_isatty=True, stdout_isatty=True)
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "actions stored: 1" in out, out
    # The prompt ends without a newline (the operator's Enter supplies it on a terminal).
    decision = out[out.index("decision:"):].splitlines()[0]
    assert decision.startswith(f"decision: close run {run_id} as crashed (from prompt)") and "Close" in decision
    [(status, ended, sha)] = _rows(_db(tmp_path), "SELECT status, ended_at, audit_log_sha256 FROM runs")
    assert status == "crashed" and ended
    import hashlib
    assert sha == hashlib.sha256(_log_path(tmp_path).read_bytes()).hexdigest()
    [recovered] = [e for e in _events(tmp_path) if e.event == "run_recovered"]
    assert recovered.parameters["run_id"] == run_id and recovered.parameters["source"] == "prompt"
    assert recovered.parameters["reasks"] == 1 and recovered.parameters["typed_ahead_discarded"] is None
    # the recovery writes its entries for the run: the rating of the 8080 finding, then the merge
    closing_entries = [e for e in _events(tmp_path) if e.seq >= recovered.seq]
    assert [e.event for e in closing_entries] == ["run_recovered", "finding_adjusted", "findings_merged"]
    assert all(e.parameters["run_id"] == run_id for e in closing_entries)
    [html] = list((tmp_path / "out").glob(f"*{run_id}.html"))
    text = html.read_text(encoding="utf-8")
    assert "closed afterwards with the recovery command" in text
    assert "an action in progress at that time is not" in text


def test_close_keeps_a_stop_recorded_before_the_process_died(tmp_path, monkeypatch, capsys):
    # A SIGTERM during the second action is recorded, then the process dies before closing
    # the run (as when docker stop's timeout runs out).
    real = EvidenceStore.record_interruption

    def record_then_die(self, run_id, interruption):
        real(self, run_id, interruption)
        raise SystemExit(137)

    monkeypatch.setattr(EvidenceStore, "record_interruption", record_then_die)
    with pytest.raises(SystemExit):
        _fixed(tmp_path, FakeTool(on_call=2, signal_on=signal.SIGTERM))
    monkeypatch.undo()
    monkeypatch.delenv(TOOLCHAIN_ENV, raising=False)
    [(run_id, status)] = _rows(_db(tmp_path), "SELECT run_id, status FROM runs")
    assert status == "running"
    with EvidenceStore.open(_db(tmp_path)) as store:
        stop = store.get_interruption(run_id)
    assert stop["signal"] == "SIGTERM" and stop["not_run"]

    assert main(["runs", "--db", str(_db(tmp_path)), "--close", run_id, "--yes"]) == 0
    with EvidenceStore.open(_db(tmp_path)) as store:
        recovered = store.get_interruption(run_id)
    assert recovered["recovered"] is True and recovered["before"] == stop
    [entry] = [e for e in _events(tmp_path) if e.event == "run_recovered"]
    assert entry.parameters["before"]["signal"] == "SIGTERM"
    [html] = list((tmp_path / "out").glob(f"*{run_id}.html"))
    text = html.read_text(encoding="utf-8")
    assert "stopped by the operator with SIGTERM" in text and "closed afterwards with the recovery command" in text
    for planned in stop["not_run"]:
        assert f"{planned['tool']} on {planned['target']} was planned and did not run." in text


def test_close_without_an_earlier_record_has_no_before(tmp_path, monkeypatch):
    run_id = _crashed_run(tmp_path, monkeypatch)
    assert main(["runs", "--db", str(_db(tmp_path)), "--close", run_id, "--yes"]) == 0
    with EvidenceStore.open(_db(tmp_path)) as store:
        recovered = store.get_interruption(run_id)
    assert recovered["recovered"] is True and "before" not in recovered
    [entry] = [e for e in _events(tmp_path) if e.event == "run_recovered"]
    assert "before" not in entry.parameters
    [html] = list((tmp_path / "out").glob(f"*{run_id}.html"))
    assert "stopped by the operator" not in html.read_text(encoding="utf-8")


def test_close_writes_the_report_to_out(tmp_path, monkeypatch):
    run_id = _crashed_run(tmp_path, monkeypatch)
    rc = main(["runs", "--db", str(_db(tmp_path)), "--close", run_id, "--yes", "--out", str(tmp_path / "r")])
    assert rc == 0 and list((tmp_path / "r").glob(f"*{run_id}.html"))


def test_close_refuses_a_run_that_is_not_running(tmp_path, capsys):
    summary = _fixed(tmp_path)
    rc = main(["runs", "--db", str(_db(tmp_path)), "--close", summary.run_id, "--yes"])
    assert rc == 2
    assert f"error: run {summary.run_id} is completed, not running" in capsys.readouterr().err


def test_close_refuses_an_unknown_run(tmp_path, capsys):
    _fixed(tmp_path)
    assert main(["runs", "--db", str(_db(tmp_path)), "--close", "no-such-run", "--yes"]) == 2
    assert main(["runs", "--db", str(tmp_path / "missing.db"), "--close", "x", "--yes"]) == 2
    assert not (tmp_path / "missing.db").exists()


def test_a_declined_close_changes_nothing(tmp_path, monkeypatch, capsys):
    run_id = _crashed_run(tmp_path, monkeypatch)
    log_before = _log_path(tmp_path).read_bytes()
    answers = iter(["yes", ""])
    rc = cli._cmd_close(_close_args(_db(tmp_path), run_id), input_fn=lambda *a: next(answers),
                        stdin_isatty=True, stdout_isatty=True)
    assert rc == 3
    out = capsys.readouterr().out
    # Only "close" is accepted: "yes" is said back and asked again; Enter then leaves the run as it is.
    assert ('not accepted (answer: "yes"); type close and press Enter, or press Enter alone to leave it '
            'as it is: ') in out
    assert 'decision: not closed; nothing was changed (answer: "")' in out
    assert _rows(_db(tmp_path), "SELECT status, ended_at FROM runs") == [("running", None)]
    assert _log_path(tmp_path).read_bytes() == log_before


def test_close_without_a_terminal_needs_yes(tmp_path, monkeypatch, capsys):
    run_id = _crashed_run(tmp_path, monkeypatch)
    rc = cli._cmd_close(_close_args(_db(tmp_path), run_id), stdin_isatty=False, stdout_isatty=False)
    assert rc == 2 and "--yes" in capsys.readouterr().err
    assert _rows(_db(tmp_path), "SELECT status FROM runs") == [("running",)]


def test_close_refuses_an_audit_log_that_does_not_verify(tmp_path, monkeypatch, capsys):
    run_id = _crashed_run(tmp_path, monkeypatch)
    log = _log_path(tmp_path)
    torn = log.read_bytes() + b'{"v": 1, "seq": 99, "ts": "2026'  # a torn last line
    log.write_bytes(torn)
    rc = main(["runs", "--db", str(_db(tmp_path)), "--close", run_id, "--yes"])
    assert rc == 2 and "does not verify" in capsys.readouterr().err
    assert _rows(_db(tmp_path), "SELECT status, ended_at FROM runs") == [("running", None)]
    assert log.read_bytes() == torn


def test_close_never_signals_a_recorded_pid_that_is_now_another_process(tmp_path, monkeypatch, capsys):
    run_id = _crashed_run(tmp_path, monkeypatch)
    with EvidenceStore.open(_db(tmp_path)) as store:
        # This test process's own pid, recorded with a start time that is not its own.
        store.record_child(run_id, tool="nmap", pid=os.getpid(), pgid=None, proc_starttime=1)
    rc = main(["runs", "--db", str(_db(tmp_path)), "--close", run_id, "--yes"])
    assert rc == 0  # and this process is still here
    assert "not signalled" in capsys.readouterr().out
    [recovered] = [e for e in _events(tmp_path) if e.event == "run_recovered"]
    assert recovered.parameters["children"][0]["stopped"] == "no"
    assert _rows(_db(tmp_path), "SELECT count(*) FROM run_children") == [(0,)]


@posix_only
def test_close_stops_a_recorded_tool_process_that_is_still_alive(tmp_path, monkeypatch, capsys):
    run_id = _crashed_run(tmp_path, monkeypatch)
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True)
    try:
        tool = os.path.basename(sys.executable)
        with EvidenceStore.open(_db(tmp_path)) as store:
            store.record_child(run_id, tool=tool, pid=proc.pid, pgid=proc.pid,
                               proc_starttime=children.proc_starttime(proc.pid))
        if sys.platform == "darwin":
            monkeypatch.setattr(children, "command_name", lambda pid: tool)
        rc = main(["runs", "--db", str(_db(tmp_path)), "--close", run_id, "--yes"])
        assert rc == 0
        assert proc.wait(timeout=10) is not None
        [recovered] = [e for e in _events(tmp_path) if e.event == "run_recovered"]
        assert recovered.parameters["children"][0]["stopped"] in ("terminated", "killed")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


# --- tool processes ------------------------------------------------------------------------

def _gone(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    if sys.platform.startswith("linux"):
        try:
            state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
        except (OSError, IndexError):
            return True
        return state == "Z"  # exited, waiting to be reaped by its new parent
    return False


def _wait_gone(pid: int, seconds: float = 10.0) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if _gone(pid):
            return True
        time.sleep(0.05)
    return False


FORKING_HELPER = """
import os, sys, time
child = os.fork()
if child == 0:
    time.sleep(60)
    os._exit(0)
with open(sys.argv[1], "w") as f:
    f.write(str(child))
time.sleep(60)
"""


@posix_only
def test_a_stop_kills_what_the_tool_started(tmp_path):
    pid_file = tmp_path / "grandchild.pid"
    started = time.monotonic()
    with interrupt.deadline_guard(1.0, grace=1.0) as guard:
        with pytest.raises(subprocess.TimeoutExpired):
            run_subprocess([sys.executable, "-c", FORKING_HELPER, str(pid_file)], 30, env=dict(os.environ))
    assert guard.fired
    assert time.monotonic() - started < 20  # communicate() did not wait for the grandchild's sleep
    grandchild = int(pid_file.read_text())
    assert _wait_gone(grandchild)


@posix_only
def test_tool_processes_are_recorded_while_they_run(tmp_path):
    seen, cleared = [], []
    with children.recording(lambda **kw: seen.append(kw) or len(seen), cleared.append):
        run_subprocess([sys.executable, "-c", "pass"], 30, env=dict(os.environ))
    [record] = seen
    assert record["tool"] == os.path.basename(sys.executable) and record["pgid"] == record["pid"]
    if sys.platform.startswith("linux"):
        assert isinstance(record["proc_starttime"], int)
    assert cleared == [1]


@linux_only
def test_a_tool_process_dies_when_op06d_is_killed(tmp_path):
    pid_file = tmp_path / "tool.pid"
    script = f"""
import os, sys
from op06d import children
from op06d.tools import run_subprocess
def start(**kw):
    with open({str(pid_file)!r}, "w") as f:
        f.write(str(kw["pid"]))
with children.recording(start, lambda token: None):
    run_subprocess([sys.executable, "-c", "import time; time.sleep(60)"], 120, env=dict(os.environ))
"""
    env = {**os.environ, "PYTHONPATH": SRC}
    parent = subprocess.Popen([sys.executable, "-c", script], env=env)
    try:
        end = time.monotonic() + 15
        while not pid_file.exists() or not pid_file.read_text():
            assert time.monotonic() < end, "the tool process was not started"
            time.sleep(0.05)
        tool = int(pid_file.read_text())
        assert not _gone(tool)
        parent.kill()  # SIGKILL: no handler, no cleanup
        parent.wait()
        assert _wait_gone(tool)
    finally:
        if parent.poll() is None:
            parent.kill()


def test_pdeathsig_is_skipped_where_prctl_is_not_available(monkeypatch):
    monkeypatch.setattr(children, "LINUX", False)
    assert children.pdeathsig_preexec() is None


# --- run start with a run still recorded as running ----------------------------------------

def test_a_new_run_names_runs_still_recorded_as_running_and_continues(tmp_path, monkeypatch):
    run_id = _crashed_run(tmp_path, monkeypatch)
    lines: list[str] = []
    summary = _fixed(tmp_path, lines=lines)
    [notice] = [line for line in lines if line.startswith("notice: ")]
    assert run_id in notice and f"op06d runs --db {_db(tmp_path)} --close {run_id}" in notice
    assert summary.status == "completed"
    assert sorted(_rows(_db(tmp_path), "SELECT status FROM runs")) == [("completed",), ("running",)]


def test_runs_lists_the_new_statuses(tmp_path, monkeypatch, capsys):
    run_id = _crashed_run(tmp_path, monkeypatch)
    assert main(["runs", "--db", str(_db(tmp_path)), "--close", run_id, "--yes"]) == 0
    capsys.readouterr()
    assert main(["runs", "--db", str(_db(tmp_path))]) == 0
    assert "status=crashed" in capsys.readouterr().out
