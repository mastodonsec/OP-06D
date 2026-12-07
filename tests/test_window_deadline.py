# SPDX-License-Identifier: AGPL-3.0-or-later
"""The authorization window bounds every action: each action's deadline is the
window end (capped by the LLM planner's wall-clock end), a tool that would not
fit is refused as window_too_short before the gate, wrapper timeouts are capped
at the time left, and a tool still running at the deadline is stopped there
(deadline_reached). Injected clocks and fake runners; the backstop tests start
a local Python child process that sleeps, never a network tool."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from op06d.activity import ActivityStream
from op06d.audit import AuditLog, read_log
from op06d.cli import preflight_engagement, run_engagement
from op06d.engagement import load_engagement
from op06d.evidence import EvidenceStore
from op06d.gate import Gate
from op06d.nmap_tool import NmapTool
from op06d.nuclei_tool import MIN_RUN_SECONDS, NucleiTool
from op06d.orchestrator import Orchestrator, RunLimits, Termination
from op06d.preflight import render_preflight
from op06d.redaction import clear_registered_secrets
from op06d.report import build_report
from op06d.toolchain import TOOLCHAIN_ENV
from op06d.tools import (
    DEADLINE_STOP_LEAD_S,
    PREVIEW_REFUSED,
    GatedToolbox,
    Outcome,
    ProcessResult,
    Risk,
    ToolAction,
    ToolOutput,
    run_subprocess,
)

IP = "203.0.113.5"
FIXTURE = (Path(__file__).parent / "fixtures" / "nmap_service_scan.xml").read_bytes()
T0 = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
# At max_rps 50: 'service' needs about 260 s, 'quick' about 65 s.
SERVICE, QUICK = {"profile": "service"}, {"profile": "quick"}


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.delenv(TOOLCHAIN_ENV, raising=False)
    clear_registered_secrets()
    yield
    clear_registered_secrets()


class Clock:
    def __init__(self, at: datetime):
        self.at = at

    def __call__(self) -> datetime:
        return self.at


class Runner:
    def __init__(self):
        self.calls: list[tuple[list[str], float]] = []

    def __call__(self, argv, timeout, env=None):
        self.calls.append((list(argv), timeout))
        return ProcessResult(0, FIXTURE, b"")


class Approver:
    def __init__(self, answer=True, then=None):
        self.answer, self.then, self.requests = answer, then, []

    def approve(self, request):
        self.requests.append(request)
        if self.then:
            self.then()
        return self.answer


class SpyGate(Gate):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.checks = 0

    def check(self, *a, **kw):
        self.checks += 1
        return super().check(*a, **kw)


class FakeTool:
    """Records each call's deadline; ``needs`` seconds or it refuses."""

    name, description = "fake", "fake tool"
    destructive = False
    allowed_parameters = frozenset({"needs"})

    def __init__(self, risk=Risk.ACTIVE_RECON):
        self.risk = risk
        self.calls: list[tuple[str, dict, datetime | None]] = []
        self.offered: list[float] = []

    def window_refusal(self, parameters, seconds_left):
        self.offered.append(seconds_left)
        needs = parameters.get("needs", 0)
        return f"window_too_short: needs {needs}s" if needs > seconds_left else None

    def run(self, target, parameters, *, hostname=None, deadline=None):
        self.calls.append((target, dict(parameters), deadline))
        return ToolOutput({"ok": True}, raw="raw", status="ok")


def _engagement(tmp_path, *, start: datetime, end: datetime, name="deadline-test"):
    data = {
        "engagement": name,
        "authorization": {"client": "Test Client", "signed_scope_ref": "SOW-1",
                          "authorized_by": "ops@example.com", "window": [start.isoformat(), end.isoformat()]},
        "scope": {"in_scope": [IP]},
        "intensity": {"max_rps": 50},
        "objective": "recon",
    }
    path = tmp_path / f"{name}.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def _box(tmp_path, *, left: float, tool=None, approver=None, clock=None):
    """A toolbox on a gate whose clock says ``left`` seconds remain in the window."""
    clock = clock or Clock(T0)
    eng = load_engagement(_engagement(tmp_path, start=T0 - timedelta(hours=1), end=T0 + timedelta(seconds=left)))
    runner = Runner()
    tool = tool or NmapTool.from_engagement(eng, runner=runner, which=lambda n: "/usr/bin/nmap",
                                            privilege=lambda: (None, True))
    log = AuditLog.for_engagement(eng, tmp_path / "audit", clock=clock)
    gate = SpyGate(eng, resolver=lambda h: [IP], now=clock)
    box = GatedToolbox(eng, gate, log, [tool], approver=approver or Approver())
    return box, gate, runner, log


def _entries(log):
    return [e for e in read_log(log.path) if e.event != "log_opened"]


def _flag(argv, name):
    return argv[argv.index(name) + 1]


# --- nmap ---------------------------------------------------------------------------------

def test_nmap_is_refused_before_the_gate_when_its_estimate_exceeds_the_time_left(tmp_path):
    approver = Approver(True)
    box, gate, runner, log = _box(tmp_path, left=200, approver=approver)

    preview = box.preview(ToolAction("nmap", IP, {"profile": "full"}))
    res = box.execute(ToolAction("nmap", IP, {"profile": "full"}), iteration=1)

    assert res.outcome is Outcome.DENIED and not res.executed and res.decision.stage == "tool"
    reason = res.decision.reason
    assert reason.startswith("deny: window_too_short: profile 'full' scans 65535 ports per host")
    assert f"only {int(200 - DEADLINE_STOP_LEAD_S)}s are left before the deadline" in reason
    assert "(deadline: the authorization window end, 2026-06-01T12:03:20+00:00)" in reason
    # No rate slot, no approval prompt (full would need one), nothing run.
    assert gate.checks == 0 and approver.requests == [] and runner.calls == []
    [entry] = _entries(log)
    assert (entry.event, entry.allowed, entry.reason) == ("gate_decision", False, reason)
    assert preview.decision == PREVIEW_REFUSED and preview.reason == reason


def test_nmap_runs_when_it_fits_with_both_timeouts_capped_at_the_time_left(tmp_path):
    box, gate, runner, log = _box(tmp_path, left=100)

    res = box.execute(ToolAction("nmap", IP, QUICK), iteration=1)

    assert res.outcome is Outcome.EXECUTED and gate.checks == 1
    [(argv, timeout)] = runner.calls
    host_timeout = int(_flag(argv, "--host-timeout").rstrip("s"))
    assert timeout <= 100 - DEADLINE_STOP_LEAD_S  # never past the deadline
    assert host_timeout < timeout  # nmap reaches --host-timeout and writes its XML first
    executed = [e for e in _entries(log) if e.event == "action_executed"][0]
    assert "deadline=2026-06-01T12:01:40+00:00" in executed.reason
    assert f"seconds_left={int(100 - DEADLINE_STOP_LEAD_S)}" in executed.reason


def test_nmap_timeouts_are_unchanged_when_the_window_is_long(tmp_path):
    t = NmapTool(50, runner=Runner(), which=lambda n: "/usr/bin/nmap", privilege=lambda: (None, True))
    assert t.host_timeout_for(SERVICE, 10_000) == t.host_timeout_for(SERVICE) == 300
    assert t.run_timeout_for(SERVICE, 10_000) == t.run_timeout_for(SERVICE) == 900.0


@pytest.mark.parametrize("left", [65, 70, 100, 130, 400])
def test_nmap_capped_timeouts_keep_host_timeout_below_the_run_timeout(left):
    t = NmapTool(50, runner=Runner(), which=lambda n: "/usr/bin/nmap", privilege=lambda: (None, True))
    run, host = t.run_timeout_for(QUICK, left), t.host_timeout_for(QUICK, left)
    assert run <= left and 1 <= host < run
    assert run - host >= 5


def test_nmap_window_refusal_matches_its_run_time_refusal():
    clock = Clock(T0)
    t = NmapTool(50, runner=Runner(), which=lambda n: "/usr/bin/nmap", privilege=lambda: (None, True),
                 clock=clock)
    assert t.window_refusal(QUICK, 65) is None and t.window_refusal(SERVICE, 260) is None
    why = t.window_refusal(SERVICE, 259)
    out = t.run(IP, SERVICE, deadline=T0 + timedelta(seconds=259 + DEADLINE_STOP_LEAD_S))
    assert out.status == "window_too_short"
    assert why == f"window_too_short: {out.findings['error']['message']}"


def test_nmap_cut_off_by_its_capped_timeout_reports_deadline_reached():
    def runner(argv, timeout, env=None):
        raise subprocess.TimeoutExpired(argv, timeout, b"<partial", b"")

    clock = Clock(T0)
    t = NmapTool(50, runner=runner, which=lambda n: "/usr/bin/nmap", privilege=lambda: (None, True), clock=clock)
    assert t.run(IP, QUICK, deadline=T0 + timedelta(seconds=100)).status == "deadline_reached"
    assert t.run(IP, QUICK).status == "timeout"  # no deadline: the old timeout status


# --- nuclei -------------------------------------------------------------------------------

def _nuclei(runner, clock):
    return NucleiTool(50, template_dir="/opt/t", runner=runner, which=lambda n: "/usr/bin/nuclei",
                      isdir=lambda p: True, clock=clock)


def test_nuclei_timeout_is_capped_at_the_time_left():
    runner, clock = Runner(), Clock(T0)
    t = _nuclei(runner, clock)
    t.run(IP, {}, deadline=T0 + timedelta(seconds=300))
    t.run(IP, {})
    assert [timeout for _, timeout in runner.calls] == [300 - DEADLINE_STOP_LEAD_S, 900.0]


def test_nuclei_is_refused_below_its_minimum():
    runner, clock = Runner(), Clock(T0)
    t = _nuclei(runner, clock)
    assert t.window_refusal({}, MIN_RUN_SECONDS) is None
    why = t.window_refusal({}, MIN_RUN_SECONDS - 1)
    assert why.startswith(f"window_too_short: nuclei needs at least {MIN_RUN_SECONDS}s")
    out = t.run(IP, {}, deadline=T0 + timedelta(seconds=MIN_RUN_SECONDS - 1 + DEADLINE_STOP_LEAD_S))
    assert out.status == "window_too_short" and runner.calls == []
    assert why == f"window_too_short: {out.findings['error']['message']}"


def test_nuclei_cut_off_by_its_capped_timeout_reports_deadline_reached():
    def runner(argv, timeout, env=None):
        raise subprocess.TimeoutExpired(argv, timeout, b"", b"")

    t = _nuclei(runner, Clock(T0))
    assert t.run(IP, {}, deadline=T0 + timedelta(seconds=120)).status == "deadline_reached"
    assert t.run(IP, {}).status == "timeout"


# --- the toolbox --------------------------------------------------------------------------

def test_an_action_that_waited_for_approval_is_checked_again(tmp_path):
    clock = Clock(T0)
    tool = FakeTool(Risk.INTRUSIVE)
    approver = Approver(True, then=lambda: setattr(clock, "at", clock.at + timedelta(seconds=60)))
    box, gate, _, log = _box(tmp_path, left=120, tool=tool, approver=approver, clock=clock)

    res = box.execute(ToolAction("fake", IP, {"needs": 100}), iteration=1)

    assert res.outcome is Outcome.DENIED and tool.calls == [] and len(approver.requests) == 1
    assert res.decision.reason.startswith("deny: window_too_short: needs 100s")
    assert res.decision.reason.endswith("(after operator approval)")
    assert [(e.event, e.allowed) for e in _entries(log)] == [
        ("gate_decision", True), ("approval", True), ("gate_decision", False)]


def test_the_tool_gets_its_deadline_and_the_wall_clock_end_caps_it(tmp_path):
    tool = FakeTool()
    box, _, _, log = _box(tmp_path, left=3_600, tool=tool)
    box.execute(ToolAction("fake", IP, {}), iteration=1)
    box.execute(ToolAction("fake", IP, {}), iteration=2, not_after=T0 + timedelta(seconds=200))

    assert tool.offered == [3_600 - DEADLINE_STOP_LEAD_S, 200 - DEADLINE_STOP_LEAD_S]
    now = datetime.now(timezone.utc)
    budgets = [(deadline - now).total_seconds() for _, _, deadline in tool.calls]
    assert 3_590 < budgets[0] <= 3_600 and 190 < budgets[1] <= 200
    details = [e.reason for e in _entries(log) if e.event == "action_executed"]
    assert "deadline=2026-06-01T13:00:00+00:00" in details[0]
    assert "deadline=2026-06-01T12:03:20+00:00" in details[1]


def test_after_the_wall_clock_end_an_action_is_refused(tmp_path):
    tool = FakeTool()
    box, gate, _, _ = _box(tmp_path, left=3_600, tool=tool)
    res = box.execute(ToolAction("fake", IP, {}), iteration=1, not_after=T0 - timedelta(seconds=1))
    assert res.outcome is Outcome.DENIED and tool.calls == [] and gate.checks == 0
    assert res.decision.reason.startswith("deny: deadline_passed: the run wall-clock end")


def test_after_the_window_end_the_gate_still_decides(tmp_path):
    tool = FakeTool()
    box, gate, _, _ = _box(tmp_path, left=-5, tool=tool)
    res = box.execute(ToolAction("fake", IP, {}), iteration=1)
    assert res.outcome is Outcome.DENIED and res.decision.stage == "window" and gate.checks == 1


# --- the hard backstop --------------------------------------------------------------------

class SleepingTool:
    """Starts a local child process that sleeps far past the deadline."""

    name, description = "nmap", "sleeps"
    risk = Risk.ACTIVE_RECON
    destructive = False
    allowed_parameters = frozenset()

    def __init__(self):
        self.ended: float | None = None

    def run(self, target, parameters, *, hostname=None, deadline=None):
        try:
            run_subprocess([sys.executable, "-c", "import time; time.sleep(60)"], 120, env=dict(os.environ))
        except subprocess.TimeoutExpired:
            pass  # the toolbox reports the deadline whatever the tool returns
        finally:
            self.ended = time.monotonic()
        return ToolOutput({"status": "ok", "hosts": []}, raw="", status="ok")


def test_a_tool_still_running_at_the_deadline_is_stopped_there(tmp_path):
    lead = DEADLINE_STOP_LEAD_S
    now = datetime.now(timezone.utc)
    path = _engagement(tmp_path, start=now - timedelta(minutes=5), end=now + timedelta(seconds=lead + 6))
    tool = SleepingTool()
    out = io.StringIO()
    stream = ActivityStream(out, mode="jsonl", environ={})
    began = time.monotonic()

    summary = run_engagement(path, tmp_path / "out", tools=[tool], planner=lambda eng: [ToolAction("nmap", IP, {})],
                             non_interactive=True, run_now=True, notice=lambda line: None, activity=stream)
    stream.close()

    assert tool.ended - began < 20  # stopped at the deadline, not at its 120 s timeout or its 60 s sleep
    assert summary.tool_errors == 1
    entries = read_log(summary.audit_log_path)
    [stop] = [e for e in entries if e.event == "deadline_reached"]
    [executed] = [e for e in entries if e.event == "action_executed"]
    assert stop.seq < executed.seq
    assert stop.reason.startswith("stopped at the authorization window end (")
    assert executed.reason.startswith("deadline_reached: ") and "deadline=" in executed.reason
    assert "seconds_left=" in executed.reason
    end = load_engagement(path).authorization.window[1]
    for e in entries:  # nothing ran past the window end
        if e.event in ("deadline_reached", "action_executed"):
            assert datetime.fromisoformat(e.ts.replace("Z", "+00:00")) < end + timedelta(seconds=1)

    with EvidenceStore.read_snapshot(summary.evidence_db_path) as store:
        report = build_report(store.reconstruct_run(summary.run_id))
    [action] = [a for a in report.coverage.entries if a.tool == "nmap"]
    assert action.text.startswith("Stopped at the authorization window end before it finished")
    assert "Coverage is incomplete" in report.executive_summary.headline
    assert "did not complete for 203.0.113.5 (stopped at the authorization window end)" in \
        report.executive_summary.headline
    [limitation] = [i for i in report.limitations.issues if i.kind == "deadline_reached"]
    assert "was stopped at the authorization window end" in limitation.detail
    assert "was not covered" in limitation.detail

    events = [json.loads(line) for line in out.getvalue().splitlines() if line.startswith("{")]
    [line] = [ev for ev in events if ev["kind"] == "deadline"]
    assert "stopped at the authorization window end" in line["text"]


# --- the LLM planner ----------------------------------------------------------------------

class StubLLM:
    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = 0

    def complete(self, system, messages):
        self.calls += 1
        return self.replies.pop(0)


def _action(needs):
    return json.dumps({"type": "action", "tool": "fake", "target": IP, "parameters": {"needs": needs},
                       "reason": "r"})


def _llm_rig(tmp_path, *, window_s, wall_clock_s, replies):
    now = datetime.now(timezone.utc)
    eng = load_engagement(_engagement(tmp_path, start=now - timedelta(minutes=5),
                                      end=now + timedelta(seconds=window_s)))
    log = AuditLog.for_engagement(eng, tmp_path / "audit")
    tool = FakeTool()
    box = GatedToolbox(eng, Gate(eng, resolver=lambda h: [IP]), log, [tool])
    llm = StubLLM(replies)
    orch = Orchestrator(eng, llm, box, log, limits=RunLimits(max_wall_clock_seconds=wall_clock_s))
    return orch, tool, llm


def test_the_llm_planners_wall_clock_end_caps_each_deadline(tmp_path):
    orch, tool, _ = _llm_rig(tmp_path, window_s=7_200, wall_clock_s=300,
                             replies=[_action(0), '{"type": "done", "summary": "ok"}'])
    result = orch.run()
    assert result.termination is Termination.OBJECTIVE_MET and len(tool.calls) == 1
    assert 280 < tool.offered[0] <= 300 - DEADLINE_STOP_LEAD_S
    budget = (tool.calls[0][2] - datetime.now(timezone.utc)).total_seconds()
    assert 280 < budget <= 300


def test_a_window_too_short_refusal_does_not_end_the_llm_run(tmp_path):
    orch, tool, _ = _llm_rig(tmp_path, window_s=7_200, wall_clock_s=300,
                             replies=[_action(1_000), _action(10), '{"type": "done", "summary": "ok"}'])
    result = orch.run()
    assert result.termination is Termination.OBJECTIVE_MET
    assert [s.kind for s in result.steps] == ["denied", "executed", "done"]
    assert [c[1] for c in tool.calls] == [{"needs": 10}]


@pytest.mark.parametrize("window_s, wall_clock_s, ending", [
    (50, 3_600, Termination.WINDOW_ENDING),
    (7_200, 50, Termination.MAX_WALL_CLOCK),
])
def test_the_llm_planner_proposes_nothing_with_less_than_the_minimum_left(tmp_path, window_s, wall_clock_s,
                                                                          ending):
    orch, tool, llm = _llm_rig(tmp_path, window_s=window_s, wall_clock_s=wall_clock_s, replies=[_action(0)])
    result = orch.run()
    assert result.termination is ending and llm.calls == 0 and tool.calls == []


# --- preflight and the run brief ----------------------------------------------------------

def test_plan_shows_the_time_left_and_flags_actions_that_would_not_fit(tmp_path):
    now = datetime.now(timezone.utc)
    path = _engagement(tmp_path, start=now - timedelta(minutes=5), end=now + timedelta(seconds=200))
    eng = load_engagement(path)
    nmap = NmapTool.from_engagement(eng, runner=Runner(), which=lambda n: "/usr/bin/nmap",
                                    privilege=lambda: (None, True))
    nuclei = NucleiTool.from_engagement(eng, template_dir="/opt/t", runner=Runner(),
                                        which=lambda n: "/usr/bin/nuclei", isdir=lambda p: True)
    pre = preflight_engagement(path, tools=[nmap, nuclei], resolver=lambda h: [IP])
    text = render_preflight(pre)

    assert text[2].startswith("time left: 3m (19") and "s from now); every action must finish" in text[2]
    [nmap_line] = [line for line in text if " nmap " in line and line.startswith("[")]
    assert ": refused: window_too_short: profile 'service' scans 1000 ports per host" in nmap_line
    [nuclei_line] = [line for line in text if " nuclei " in line and line.startswith("[")]
    assert nuclei_line.endswith(": allowed")
