# SPDX-License-Identifier: AGPL-3.0-or-later
"""A tool's refusal_for hook (nmap: profile_too_slow): asked after the
destructive check and before the gate, so a refused action never reaches the
gate, the rate limiter or the operator. The real nmap wrapper with a mocked
subprocess; no network."""

from __future__ import annotations

import io
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from op06d.activity import ActivityStream
from op06d.audit import AuditLog, read_log
from op06d.engagement import load_engagement
from op06d.gate import Gate
from op06d.nmap_tool import NmapTool
from op06d.tools import GatedToolbox, Outcome, ProcessResult, Risk, ToolAction, ToolOutput

IP = "203.0.113.5"
FIXTURE = (Path(__file__).parent / "fixtures" / "nmap_service_scan.xml").read_bytes()
# At the lab's max_rps 50 and the default 3600 s limit, full fits (about 3488 s)
# and full with NSE scripts does not (about 3713 s).
TOO_SLOW = {"profile": "full", "scripts": ["discovery"]}


class Runner:
    def __init__(self):
        self.calls = []

    def __call__(self, argv, timeout, env=None):
        self.calls.append(list(argv))
        return ProcessResult(0, FIXTURE, b"")


class Approver:
    def __init__(self, answer=True):
        self.answer, self.requests = answer, []

    def approve(self, request):
        self.requests.append(request)
        return self.answer


class SpyGate(Gate):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.checks = 0

    def check(self, *a, **kw):
        self.checks += 1
        return super().check(*a, **kw)


class FakeTool:
    """No refusal_for hook unless one is given."""

    name, description = "fake", "fake tool"
    destructive = False
    allowed_parameters = frozenset({"mode"})

    def __init__(self, risk=Risk.ACTIVE_RECON, refusal=None):
        self.risk = risk
        self.calls = []
        if refusal is not None:
            self.refusal_for = refusal

    def run(self, target, parameters, *, hostname=None, deadline=None):
        self.calls.append((target, dict(parameters)))
        return ToolOutput({"ok": True}, raw="raw", status="ok")


def _engagement(tmp_path):
    now = datetime.now(timezone.utc)
    data = {
        "engagement": "refusal-test",
        "authorization": {
            "client": "Test Client", "signed_scope_ref": "SOW-1", "authorized_by": "ops@example.com",
            "window": [(now - timedelta(hours=1)).isoformat(), (now + timedelta(hours=2)).isoformat()],
        },
        "scope": {"in_scope": [IP]},
        "intensity": {"max_rps": 50},  # the lab engagement's rate
        "objective": "recon",
    }
    path = tmp_path / "engagement.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return load_engagement(path)


def _box(tmp_path, *, tool=None, approver=None, activity=None):
    eng = _engagement(tmp_path)
    runner = Runner()
    tool = tool or NmapTool.from_engagement(eng, runner=runner, which=lambda n: "/usr/bin/nmap",
                                            privilege=lambda: (None, True))
    log = AuditLog.for_engagement(eng, tmp_path / "audit")
    if activity is not None:
        log.add_observer(activity.on_audit)
    gate = SpyGate(eng, resolver=lambda h: [IP])
    box = GatedToolbox(eng, gate, log, [tool], approver=approver or Approver(), activity=activity)
    return box, gate, runner, log


def _entries(log):
    return [e for e in read_log(log.path) if e.event != "log_opened"]


def _events(log):
    return [(e.event, e.allowed) for e in _entries(log)]


def test_too_slow_at_the_lab_rate_is_refused_before_the_gate_and_the_operator(tmp_path):
    approver = Approver(True)
    stream = ActivityStream(io.StringIO(), environ={})
    box, gate, runner, log = _box(tmp_path, approver=approver, activity=stream)

    res = box.execute(ToolAction("nmap", IP, TOO_SLOW), iteration=1)

    assert res.outcome is Outcome.DENIED and not res.executed and res.decision.stage == "tool"
    reason = res.decision.reason
    assert reason.startswith("deny: profile_too_slow: ")
    for part in ("'full'", "65535 ports", "max_rps 50", "3713s", "3600s", "'quick'", "'ports'",
                 "higher max_rps"):
        assert part in reason, part
    assert approver.requests == [] and runner.calls == [] and gate.checks == 0
    assert _events(log) == [("gate_decision", False)]  # no approval entry, nothing executed
    [entry] = _entries(log)
    assert entry.reason == reason
    assert [e.kind for e in stream.events] == ["gate"]  # no approve, no start line
    assert "DENIED nmap" in stream.events[0].text and "profile_too_slow" in stream.events[0].text


def test_an_approvable_scan_that_fits_still_prompts_and_runs_when_approved(tmp_path):
    approver = Approver(True)
    box, gate, runner, log = _box(tmp_path, approver=approver)

    res = box.execute(ToolAction("nmap", IP, {"profile": "full"}), iteration=1)  # ~3488 s at 50 rps

    assert res.outcome is Outcome.EXECUTED and res.executed
    assert [r.approval_reasons for r in approver.requests] == [("65535 ports > 1000",)]
    assert gate.checks == 1 and len(runner.calls) == 1
    assert _events(log) == [("gate_decision", True), ("approval", True), ("action_executed", None)]


def test_an_approvable_scan_that_fits_is_not_run_when_declined(tmp_path):
    box, _, runner, log = _box(tmp_path, approver=Approver(False))
    res = box.execute(ToolAction("nmap", IP, {"profile": "full"}), iteration=1)
    assert res.outcome is Outcome.DECLINED and runner.calls == []
    assert _events(log) == [("gate_decision", True), ("approval", False)]


def _raises(parameters):
    raise RuntimeError("boom")


@pytest.mark.parametrize("hook, reason", [
    (_raises, "deny: refusal check failed"),
    (lambda p: 42, "deny: refusal check failed"),
    (lambda p: "bad\x1b[31m", "deny: refusal check failed"),
    (lambda p: "", "deny: refusal check failed"),
    (lambda p: "too   busy\n now", "deny: too busy now"),
])
def test_a_hook_that_raises_or_returns_something_unusable_refuses(tmp_path, hook, reason):
    tool = FakeTool(Risk.INTRUSIVE, refusal=hook)
    approver = Approver(True)
    box, gate, _, log = _box(tmp_path, tool=tool, approver=approver)
    res = box.execute(ToolAction("fake", IP, {}), iteration=1)
    assert res.outcome is Outcome.DENIED and not res.executed and res.decision.reason == reason
    assert tool.calls == [] and approver.requests == [] and gate.checks == 0
    assert _events(log) == [("gate_decision", False)]


def test_a_hook_that_returns_none_changes_nothing(tmp_path):
    tool = FakeTool(Risk.INTRUSIVE, refusal=lambda p: None)
    approver = Approver(True)
    box, gate, _, log = _box(tmp_path, tool=tool, approver=approver)
    res = box.execute(ToolAction("fake", IP, {}), iteration=1)
    assert res.outcome is Outcome.EXECUTED and len(tool.calls) == 1 and len(approver.requests) == 1


@pytest.mark.parametrize("risk, prompted", [(Risk.ACTIVE_RECON, False), (Risk.INTRUSIVE, True)])
def test_a_tool_without_the_hook_behaves_as_before(tmp_path, risk, prompted):
    tool = FakeTool(risk)
    assert not hasattr(tool, "refusal_for")
    approver = Approver(True)
    box, gate, _, log = _box(tmp_path, tool=tool, approver=approver)
    res = box.execute(ToolAction("fake", IP, {}), iteration=1)
    assert res.outcome is Outcome.EXECUTED and len(tool.calls) == 1 and gate.checks == 1
    assert bool(approver.requests) is prompted
    expected = [("gate_decision", True)] + ([("approval", True)] if prompted else []) + [("action_executed", None)]
    assert _events(log) == expected


def test_the_destructive_check_still_comes_first(tmp_path):
    tool = FakeTool(refusal=lambda p: "would refuse")
    tool.destructive = True
    box, gate, _, _ = _box(tmp_path, tool=tool)
    res = box.execute(ToolAction("fake", IP, {}), iteration=1)
    assert res.outcome is Outcome.DENIED and "destructive" in res.decision.reason and gate.checks == 0


def test_nmap_refusal_for_matches_the_run_time_refusal():
    t = NmapTool(50, runner=Runner(), which=lambda n: "/usr/bin/nmap", privilege=lambda: (None, True))
    assert t.refusal_for({"profile": "full"}) is None
    assert t.refusal_for({"profile": "quick"}) is None
    why = t.refusal_for(TOO_SLOW)
    out = t.run(IP, TOO_SLOW)  # defence in depth: _run refuses it as well
    assert out.status == "profile_too_slow"
    assert why == f"profile_too_slow: {out.findings['error']['message']}"
