# SPDX-License-Identifier: AGPL-3.0-or-later
"""Approval by volume (a tool's approval_reason hook; nmap: more ports per host
than intensity.approve_ports_over) and what the LLM planner is told after the
operator declines an action. The real nmap wrapper with a mocked subprocess;
a scripted model; no network."""

from __future__ import annotations

import html
import io
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from op06d.activity import ActivityStream
from op06d.approval import ConsoleApprover
from op06d.audit import AuditLog, read_log
from op06d.cli import run_engagement
from op06d.engagement import EngagementError, load_engagement
from op06d.gate import Gate
from op06d.llm import LLMSettings
from op06d.nmap_tool import NmapTool
from op06d.redaction import clear_registered_secrets
from op06d.toolchain import TOOLCHAIN_ENV
from op06d.tools import (
    ApprovalRequest,
    GatedToolbox,
    Outcome,
    ProcessResult,
    Risk,
    ToolAction,
    default_tools,
)

IP = "203.0.113.5"
FIXTURE = (Path(__file__).parent / "fixtures" / "nmap_service_scan.xml").read_bytes()
VOLUME = "65535 ports > 1000"


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.delenv(TOOLCHAIN_ENV, raising=False)
    clear_registered_secrets()
    yield
    clear_registered_secrets()


class Runner:
    """Mocked subprocess: records argv, returns a canned service scan."""

    def __init__(self):
        self.calls = []

    def __call__(self, argv, timeout, env=None):
        self.calls.append(list(argv))
        return ProcessResult(0, FIXTURE, b"")


class Approver:
    def __init__(self, answer):
        self.answer, self.requests = answer, []

    def approve(self, request):
        self.requests.append(request)
        return self.answer


class ScriptLLM:
    def __init__(self, replies):
        self.replies = list(replies)
        self.last_usage = None
        self.seen: list[list[dict]] = []

    def complete(self, system, messages):
        self.seen.append([dict(m) for m in messages])
        return self.replies.pop(0)


def _nmap(runner=None, **kw):
    kw.setdefault("max_rps", 50)
    return NmapTool(kw.pop("max_rps"), runner=runner or Runner(), which=lambda n: "/usr/bin/nmap",
                    privilege=lambda: (None, True), **kw)


def _data(intensity=None):
    now = datetime.now(timezone.utc)
    return {
        "engagement": "volume-test",
        "authorization": {
            "client": "Test Client", "signed_scope_ref": "SOW-1", "authorized_by": "ops@example.com",
            "window": [(now - timedelta(hours=1)).isoformat(), (now + timedelta(hours=2)).isoformat()],
        },
        "scope": {"in_scope": [IP]},
        "intensity": {"max_rps": 50, **(intensity or {})},
        "objective": "recon",
    }


def _write(tmp_path, intensity=None) -> Path:
    path = tmp_path / "engagement.yaml"
    path.write_text(yaml.safe_dump(_data(intensity)), encoding="utf-8")
    return path


def _box(tmp_path, approver, *, intensity=None, tool=None):
    eng = load_engagement(_write(tmp_path, intensity))
    runner = Runner()
    t = tool or NmapTool.from_engagement(eng, runner=runner, which=lambda n: "/usr/bin/nmap",
                                         privilege=lambda: (None, True))
    log = AuditLog.for_engagement(eng, tmp_path / "audit")
    box = GatedToolbox(eng, Gate(eng, resolver=lambda h: [IP]), log, [t], approver=approver)
    return box, runner, log


# --- the nmap hook --------------------------------------------------------------------

@pytest.mark.parametrize("params, reason", [
    ({"profile": "full"}, VOLUME),
    ({"profile": "default", "ports": "1-65535"}, VOLUME),
    ({"profile": "service", "ports": "1-1001"}, "1001 ports > 1000"),
    ({"profile": "service", "ports": "1-1000"}, None),  # at N: no approval
    ({"profile": "default", "ports": "22,80,443"}, None),
    ({"profile": "service"}, None),  # 1,000 ports: the fixed planner's scan
    ({"profile": "default"}, None),
    ({"profile": "quick"}, None),
    ({"profile": "ping"}, None),
    ({"profile": "aggressive"}, None),  # 1,000 ports; asked for its risk instead
])
def test_nmap_asks_only_over_n_ports(params, reason):
    assert _nmap().approval_reason(params) == reason


def test_nmap_counts_overlapping_ranges_once():
    assert _nmap(approve_ports_over=10).approval_reason({"ports": "1-10,5-10"}) is None
    assert _nmap(approve_ports_over=10).approval_reason({"ports": "1-10,11"}) == "11 ports > 10"


@pytest.mark.parametrize("bad", [0, -1, True, 1.5, "1000", None])
def test_nmap_refuses_a_bad_limit(bad):
    with pytest.raises(ValueError, match="approve_ports_over"):
        _nmap(approve_ports_over=bad)


# --- the engagement field -------------------------------------------------------------

def test_engagement_default_is_1000(tmp_path):
    eng = load_engagement(_write(tmp_path))
    assert eng.intensity.approve_ports_over == 1000
    assert default_tools(eng)[0].approve_ports_over == 1000


def test_engagement_custom_limit_reaches_the_tool(tmp_path):
    eng = load_engagement(_write(tmp_path, {"approve_ports_over": 100}))
    assert eng.intensity.approve_ports_over == 100
    nmap = default_tools(eng)[0]
    assert nmap.approval_reason({"profile": "quick"}) is None
    assert nmap.approval_reason({"profile": "default"}) == "1000 ports > 100"


@pytest.mark.parametrize("bad", [0, -5, "1000", 1.5, True, None, [1000]])
def test_engagement_rejects_bad_limits(tmp_path, bad):
    with pytest.raises(EngagementError, match=r"intensity\.approve_ports_over: .*integer >= 1"):
        load_engagement(_write(tmp_path, {"approve_ports_over": bad}))


# --- the toolbox ----------------------------------------------------------------------

def test_service_scan_runs_without_a_prompt(tmp_path):
    approver = Approver(False)
    box, runner, _ = _box(tmp_path, approver)
    res = box.execute(ToolAction("nmap", IP, {"profile": "service"}), iteration=1)
    assert res.outcome is Outcome.EXECUTED and approver.requests == [] and len(runner.calls) == 1


@pytest.mark.parametrize("params", [{"profile": "full"}, {"profile": "default", "ports": "1-65535"}])
def test_over_n_is_asked_for_and_not_run_when_declined(tmp_path, params):
    approver = Approver(False)
    box, runner, log = _box(tmp_path, approver)
    res = box.execute(ToolAction("nmap", IP, params, reason="find everything"), iteration=1)
    assert res.outcome is Outcome.DECLINED and not res.executed and runner.calls == []
    assert res.risk is Risk.ACTIVE_RECON
    [req] = approver.requests
    assert req.approval_reasons == (VOLUME,) and req.risk is Risk.ACTIVE_RECON
    assert res.decision.reason == f"deny: operator approval not granted (needs approval: {VOLUME})"
    gate, approval = [e for e in read_log(log.path) if e.event in ("gate_decision", "approval")]
    assert gate.allowed and gate.parameters["approval"] == [VOLUME]
    assert approval.allowed is False and approval.parameters["approval"] == [VOLUME]
    assert approval.reason == f"operator declined ACTIVE_RECON action (needs approval: {VOLUME})"


def test_over_n_runs_when_approved_and_says_why(tmp_path):
    approver = Approver(True)
    box, runner, log = _box(tmp_path, approver)
    res = box.execute(ToolAction("nmap", IP, {"profile": "full"}), iteration=1)
    assert res.outcome is Outcome.EXECUTED and len(runner.calls) == 1
    assert res.decision.reason.endswith(f"; operator approved (needs approval: {VOLUME})")
    [approval] = [e for e in read_log(log.path) if e.event == "approval"]
    assert approval.allowed and approval.reason == f"operator approved ACTIVE_RECON action (needs approval: {VOLUME})"


def test_intrusive_is_still_asked_for_its_risk(tmp_path):
    approver = Approver(False)
    box, runner, _ = _box(tmp_path, approver)
    res = box.execute(ToolAction("nmap", IP, {"profile": "aggressive"}), iteration=1)
    assert res.outcome is Outcome.DECLINED and runner.calls == []
    assert approver.requests[0].approval_reasons == ("risk INTRUSIVE",)


def test_an_action_that_is_both_shows_both_reasons(tmp_path):
    approver = Approver(False)
    # at 50 rps this scan is too slow (refused before approval); at 100 it fits
    box, _, log = _box(tmp_path, approver, intensity={"max_rps": 100})
    params = {"profile": "service", "ports": "1-65535", "scripts": ["vuln"]}
    res = box.execute(ToolAction("nmap", IP, params), iteration=1)
    assert approver.requests[0].approval_reasons == ("risk INTRUSIVE", VOLUME)
    assert f"needs approval: risk INTRUSIVE; {VOLUME}" in res.decision.reason
    [approval] = [e for e in read_log(log.path) if e.event == "approval"]
    assert approval.reason == f"operator declined INTRUSIVE action (needs approval: risk INTRUSIVE; {VOLUME})"


def test_custom_limit_is_honoured_by_the_toolbox(tmp_path):
    approver = Approver(False)
    box, runner, _ = _box(tmp_path, approver, intensity={"approve_ports_over": 100000})
    res = box.execute(ToolAction("nmap", IP, {"profile": "full"}), iteration=1)
    assert res.outcome is Outcome.EXECUTED and approver.requests == []


class HookTool:
    name, description = "probe", "fake tool with an approval hook"
    risk, destructive = Risk.ACTIVE_RECON, False
    allowed_parameters = frozenset({"mode"})

    def __init__(self, reason):
        self.reason, self.calls = reason, 0

    def approval_reason(self, parameters):
        if isinstance(self.reason, Exception):
            raise self.reason
        return self.reason

    def run(self, target, parameters, *, hostname=None, deadline=None):
        self.calls += 1
        return {"ok": True}


@pytest.mark.parametrize("reason, shown", [
    ("too loud", "too loud"),
    (RuntimeError("boom"), "approval check failed"),
    (42, "approval check failed"),
    ("", "approval check failed"),
    ("bad\x1b[31m", "approval check failed"),
])
def test_the_hook_is_generic_and_fails_closed(tmp_path, reason, shown):
    approver = Approver(False)
    tool = HookTool(reason)
    box, _, _ = _box(tmp_path, approver, tool=tool)
    res = box.execute(ToolAction("probe", IP, {}), iteration=1)
    assert res.outcome is Outcome.DECLINED and tool.calls == 0
    assert approver.requests[0].approval_reasons == (shown,)


def test_a_hook_returning_none_asks_nothing(tmp_path):
    approver = Approver(False)
    tool = HookTool(None)
    box, _, _ = _box(tmp_path, approver, tool=tool)
    assert box.execute(ToolAction("probe", IP, {}), iteration=1).outcome is Outcome.EXECUTED
    assert approver.requests == [] and tool.calls == 1


# --- prompt, stream, audit, report ----------------------------------------------------

def test_the_prompt_shows_the_reason():
    request = ApprovalRequest(3, "nmap", IP, {"profile": "full"}, Risk.ACTIVE_RECON, "all ports", (VOLUME,))
    text = ConsoleApprover(timeout=5)._render(request)
    assert f"asked for : {VOLUME}\n" in text and "risk      : ACTIVE_RECON\n" in text
    both = ApprovalRequest(1, "nmap", IP, {}, Risk.INTRUSIVE, "", ("risk INTRUSIVE", VOLUME))
    assert f"asked for : risk INTRUSIVE; {VOLUME}\n" in ConsoleApprover(timeout=5)._render(both)


def _act(reason="recon", **params):
    return json.dumps({"type": "action", "tool": "nmap", "target": IP, "parameters": params,
                       "reason": reason})


DONE = json.dumps({"type": "done", "summary": "finished"})


def _llm_run(tmp_path, replies, *, approver=None, intensity=None):
    runner = Runner()
    stream = ActivityStream(io.StringIO())
    llm = ScriptLLM(replies)
    summary = run_engagement(_write(tmp_path, intensity), tmp_path / "out", tools=[_nmap(runner)],
                             non_interactive=approver is None, approver=approver,
                             resolver=lambda h: [IP], planner_mode="llm", llm_settings=LLMSettings("local"),
                             llm=llm, activity=stream, run_now=True)
    stream.close()
    return summary, stream, llm, runner


def test_non_interactive_run_declines_over_n_and_goes_on(tmp_path):
    summary, stream, _, runner = _llm_run(
        tmp_path, [_act("all ports", profile="full"), _act(profile="service"), DONE])
    assert summary.declined == 1 and summary.executed == 1 and len(runner.calls) == 1
    text = stream.out.getvalue()
    assert f"step 1 allowed nmap {IP} (needs approval: {VOLUME})" in text
    assert f"step 1 nmap {IP} profile=full risk=ACTIVE_RECON (needs approval: {VOLUME}): all ports" in text
    assert f"step 1 declined nmap {IP} (needs approval: {VOLUME})" in text
    [approval] = [e for e in read_log(summary.audit_log_path) if e.event == "approval"]
    assert approval.allowed is False and approval.parameters["approval"] == [VOLUME]
    report = html.unescape(summary.report_html_path.read_text(encoding="utf-8"))
    assert f"deny: operator approval not granted (needs approval: {VOLUME})" in report


def test_fixed_planner_declines_over_n_and_goes_on(tmp_path):
    runner = Runner()
    actions = [ToolAction("nmap", IP, {"profile": "full"}), ToolAction("nmap", IP, {"profile": "service"})]
    summary = run_engagement(_write(tmp_path), tmp_path / "out", tools=[_nmap(runner)], non_interactive=True,
                             resolver=lambda h: [IP], planner=lambda eng: actions, run_now=True)
    assert summary.declined == 1 and summary.executed == 1 and len(runner.calls) == 1


def test_fixed_planner_lab_plan_does_not_prompt(tmp_path):
    approver = Approver(False)
    summary = run_engagement(_write(tmp_path), tmp_path / "out", tools=[_nmap()], approver=approver,
                             resolver=lambda h: [IP], run_now=True)
    assert summary.executed >= 1 and summary.declined == 0 and approver.requests == []


DECLINE = (
    "Step 1 was NOT run: the operator declined nmap on 203.0.113.5 with {\"profile\": \"aggressive\"}. "
    "Do not propose it again, and do not propose a broader, louder or higher-risk variant of it "
    "against 203.0.113.5 (more ports, the aggressive profile, intrusive scripts). Propose something "
    "different or finish."
)


def test_llm_is_told_not_to_escalate_after_a_decline(tmp_path):
    approver = Approver(False)
    summary, stream, llm, runner = _llm_run(
        tmp_path, [_act("aggressive scan", profile="aggressive"), _act("then all ports", profile="full"), DONE],
        approver=approver)
    assert llm.seen[1][-1] == {"role": "user", "content": DECLINE}
    # the later full scan stops at an approval prompt for its volume and is not run
    assert [r.approval_reasons for r in approver.requests] == [("risk INTRUSIVE",), (VOLUME,)]
    assert runner.calls == [] and summary.declined == 2 and summary.executed == 0
    assert "Step 2 was NOT run: the operator declined nmap on 203.0.113.5 with {\"profile\": \"full\"}" \
        in llm.seen[2][-1]["content"]
    assert f"step 2 declined nmap {IP} (needs approval: {VOLUME})" in stream.out.getvalue()


def test_exact_repeat_of_a_declined_action_is_still_refused(tmp_path):
    approver = Approver(False)
    summary, stream, llm, _ = _llm_run(
        tmp_path, [_act(profile="full"), _act(profile="full"), DONE], approver=approver)
    assert len(approver.requests) == 1
    assert "already refused" in llm.seen[2][-1]["content"]


def test_decline_text_has_no_secret_parameters(tmp_path):
    box, _, _ = _box(tmp_path, Approver(False))
    from op06d.orchestrator import Orchestrator

    eng = load_engagement(_write(tmp_path))
    orch = Orchestrator(eng, ScriptLLM([]), box, AuditLog.for_engagement(eng, tmp_path / "audit2"))
    text = orch._declined_text(4, ToolAction("nmap", IP, {"token": "hunter2-SECRET", "profile": "full"}))
    assert "hunter2-SECRET" not in text and "[REDACTED]" in text
    assert orch._declined_text(5, ToolAction("nmap", IP, {})).startswith(
        f"Step 5 was NOT run: the operator declined nmap on {IP} with its default parameters.")


# --- the answer as read is said back ----------------------------------------------------------

@pytest.mark.parametrize("typed, approved, read, reasks", [
    (["n\by"], True, "y", 0), (["y\b"], False, "", 0), (["nope\b\b\b\byes"], True, "yes", 0),
    (["rnux", "n"], False, "n", 1), (["sure", "go", "Yes"], True, "Yes", 2),
])
def test_the_approval_answer_as_read_is_said_back_and_recorded(tmp_path, typed, approved, read, reasks):
    answers = iter(typed)
    approver = ConsoleApprover(timeout=5, input_fn=lambda: next(answers), print_fn=lambda s: None)
    summary, stream, _, runner = _llm_run(
        tmp_path, [_act("all ports", profile="full"), DONE], approver=approver)
    assert approver.last_answer == read
    assert len(runner.calls) == (1 if approved else 0)
    [approval] = [e for e in read_log(summary.audit_log_path) if e.event == "approval"]
    assert approval.allowed is approved and approval.parameters["answer_read"] == read
    # Re-asks are recorded; nothing is discarded from an input function (not a terminal).
    assert approval.parameters["reasks"] == reasks and approval.parameters["typed_ahead_discarded"] is None
    word = "approved" if approved else "declined"
    assert f'step 1 {word} nmap {IP} (needs approval: {VOLUME}) (answer: "{read}")' in stream.out.getvalue()


def test_no_approval_answer_records_none_and_says_nothing_back(tmp_path):
    def eof():
        raise EOFError

    approver = ConsoleApprover(timeout=5, input_fn=eof, print_fn=lambda s: None)
    summary, stream, _, _ = _llm_run(tmp_path, [_act("all ports", profile="full"), DONE], approver=approver)
    [approval] = [e for e in read_log(summary.audit_log_path) if e.event == "approval"]
    assert approval.parameters["answer_read"] is None
    assert f"step 1 declined nmap {IP} (needs approval: {VOLUME})" in stream.out.getvalue()
    assert "(answer:" not in stream.out.getvalue()


def test_an_approver_without_a_prompt_records_no_answer(tmp_path):
    summary, _, _, _ = _llm_run(tmp_path, [_act("all ports", profile="full"), DONE])
    [approval] = [e for e in read_log(summary.audit_log_path) if e.event == "approval"]
    assert "answer_read" not in approval.parameters
