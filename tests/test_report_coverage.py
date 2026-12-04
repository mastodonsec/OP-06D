# SPDX-License-Identifier: AGPL-3.0-or-later
"""The Executive Summary flags incomplete coverage and states the highest
severity; Tools used marks a tool whose every executed action lost its
results (op06d.report)."""

from __future__ import annotations

from pathlib import Path

import pytest

from op06d.engagement import load_engagement
from op06d.evidence import EvidenceStore
from op06d.gate import ALLOWED, DENIED_SCOPE, GateDecision
from op06d.nmap_tool import NmapTool
from op06d.normalize import NormalizedResult, Provenance, normalize_execution_result, normalize_nuclei
from op06d.report import build_report, render_markdown
from op06d.report_render import render_html
from op06d.severity_mapping import load_severity_mapping
from op06d.tools import STAGE_TOOL, ExecutionResult, Outcome, ProcessResult, Risk, ToolAction

FIXTURES = Path(__file__).parent / "fixtures"
ENG = load_engagement(Path(__file__).parent.parent / "examples" / "engagement.yaml")
VERSIONS = {"nmap": "7.93", "nuclei": "3.11.1", "templates_pin": "v10.5.1"}
TIMEOUT_XML = (FIXTURES / "nmap_host_timeout.xml").read_text(encoding="utf-8")
EXPECTED_CLAUSE = "every tested asset responded within expected parameters"


# --- building blocks -----------------------------------------------------------

def _nmap_result(target: str, xml: str, params: dict | None = None) -> ExecutionResult:
    """The real wrapper's result for canned nmap XML, as the toolbox stores it."""
    params = params or {"profile": "service"}
    tool = NmapTool(5, runner=lambda argv, timeout: ProcessResult(0, xml.encode(), b""),
                    which=lambda n: "/usr/bin/nmap")
    out = tool.run(target, params)
    outcome = Outcome.EXECUTED if out.status == "ok" else Outcome.TOOL_ERROR
    return ExecutionResult(ToolAction("nmap", target, params), outcome,
                           GateDecision(target, True, "ok", ALLOWED), True, out.raw, None,
                           out.status, True, out.findings, Risk.ACTIVE_RECON)


def _nuclei_ok(target: str) -> ExecutionResult:
    return ExecutionResult(ToolAction("nuclei", target, {}), Outcome.EXECUTED,
                           GateDecision(target, True, "ok", ALLOWED), True, "", None, "ok", True,
                           None, Risk.ACTIVE_RECON)


def _nuclei_failed(target: str) -> ExecutionResult:
    return ExecutionResult(ToolAction("nuclei", target, {}), Outcome.TOOL_ERROR,
                           GateDecision(target, True, "ok", ALLOWED), True, "", None, "nuclei_failed",
                           True, None, Risk.ACTIVE_RECON)


def _declined(tool: str, target: str) -> ExecutionResult:
    return ExecutionResult(ToolAction(tool, target, {"profile": "full"}), Outcome.DECLINED,
                           GateDecision(target, False, "deny: operator approval not granted "
                                        "(needs approval: 65535 ports > 1000)", "approval"),
                           False, None, None, "", True, None, Risk.INTRUSIVE)


def _too_slow(target: str) -> ExecutionResult:
    reason = ("deny: profile_too_slow: profile 'full' scans 65535 ports per host; at max_rps 20 "
              "that needs about 8251s, over the 3600s limit, so nmap was not started.")
    return ExecutionResult(ToolAction("nmap", target, {"profile": "full"}), Outcome.DENIED,
                           GateDecision(target, False, reason, STAGE_TOOL), False, None, None, "",
                           True, None, None)


def _scope_denied(target: str) -> ExecutionResult:
    return ExecutionResult(ToolAction("nmap", target, {}), Outcome.DENIED,
                           GateDecision(target, False, "deny: host matches out-of-scope entry 'billing.acme.com'",
                                        DENIED_SCOPE), False, None, None, "", True, None, None)


def _nuclei_findings(*severities: str, host: str = "app.acme.com", ip: str = "203.0.113.2"):
    raw = {"scanner": "nuclei", "out_of_band": "off", "findings": [
        {"template_id": f"t-{n}-{s}", "name": f"t-{n}-{s}", "host": host, "matched_at": f"http://{host}",
         "ip": ip, "severity": s, "tags": ["tech"]} for n, s in enumerate(severities)],
        "summary": {"findings": len(severities), "off_target": 0, "unparsed_lines": 0}}
    found, issues = normalize_nuclei(raw, provenance=Provenance(engagement=ENG.engagement, scanner="nuclei"))
    return NormalizedResult(findings=found, issues=issues, provenance=found[0].provenance)


def _report(tmp_path, steps, *, status="completed", interruption=None):
    """``steps``: (ExecutionResult, NormalizedResult | None | "normalize")."""
    with EvidenceStore.open(tmp_path / "evidence.db") as store:
        run_id = store.start_run(ENG, tool_versions=VERSIONS)
        for i, (result, normalized) in enumerate(steps, start=1):
            action_id = store.record_action(run_id, result, iteration=i)
            if normalized == "normalize":
                normalized = normalize_execution_result(result, engagement=ENG.engagement,
                                                        severity_mapping=load_severity_mapping())
            if normalized is not None:
                store.record_findings(run_id, action_id, normalized)
        if interruption is not None:
            store.record_interruption(run_id, interruption)
        store.finish_run(run_id, status=status)
        run = store.reconstruct_run(run_id)
    return build_report(run)


def _two_hosts_one_timed_out() -> str:
    """192.0.2.9 completes with an open port; 192.0.2.10 is skipped at --host-timeout."""
    done = ('<host starttime="1794286498" endtime="1794286598"><status state="up" reason="echo-reply" '
            'reason_ttl="62"/>\n<address addr="192.0.2.9" addrtype="ipv4"/>\n<hostnames>\n</hostnames>\n'
            '<ports><port protocol="tcp" portid="22"><state state="open" reason="syn-ack" reason_ttl="62"/>'
            '<service name="ssh" method="table" conf="3"/></port></ports>\n</host>\n')
    return TIMEOUT_XML.replace('<host starttime="1794286498" endtime="1794286798" timedout="true">',
                               done + '<host starttime="1794286498" endtime="1794286798" timedout="true">')


# --- host timeout --------------------------------------------------------------

def test_host_timeout_is_named_in_the_headline_and_marks_nmap_in_tools_used(tmp_path):
    report = _report(tmp_path, [
        (_nmap_result("192.0.2.10", TIMEOUT_XML), "normalize"),
        (_nuclei_ok("app.acme.com"), _nuclei_findings("low")),
    ])
    s = report.executive_summary
    assert s.headline == (
        "1 finding(s) were identified across 2 tested asset(s). Coverage is incomplete: port and "
        "service discovery (nmap) did not complete for 192.0.2.10 (host timeout). See Limitations & "
        "Notes. The highest severity rated was low.")
    assert s.coverage_gaps == ["port and service discovery (nmap) did not complete for 192.0.2.10 (host timeout)"]
    assert report.methodology.tools == [
        "nmap 7.93 (did not complete; see Limitations & Notes)", "nuclei 3.11.1 (templates v10.5.1)"]

    markdown, html = render_markdown(report), render_html(report)
    for text in (s.headline, *report.methodology.tools):
        assert text in markdown
        assert text.replace("&", "&amp;") in html


def test_one_of_two_hosts_skipped_names_that_host_and_leaves_tools_used_unmarked(tmp_path):
    result = _nmap_result("192.0.2.8/30", _two_hosts_one_timed_out())
    assert result.status == "ok"
    report = _report(tmp_path, [(result, "normalize")])
    assert report.executive_summary.coverage_gaps == [
        "port and service discovery (nmap) did not complete for 192.0.2.10 (host timeout)"]
    assert "192.0.2.9" not in report.executive_summary.headline
    assert report.methodology.tools[0] == "nmap 7.93"


def test_status_host_timeout_is_one_gap_not_two(tmp_path):
    report = _report(tmp_path, [(_nmap_result("192.0.2.10", TIMEOUT_XML), "normalize")])
    kinds = [i.kind for i in report.limitations.issues]
    assert "nmap_degraded" in kinds and "host_timeout" in kinds
    assert len(report.executive_summary.coverage_gaps) == 1


# --- refused and declined --------------------------------------------------------

def test_declined_and_too_slow_are_gaps_but_a_scope_refusal_is_not(tmp_path):
    report = _report(tmp_path, [
        (_nuclei_ok("app.acme.com"), _nuclei_findings("medium")),
        (_declined("nmap", "203.0.113.2"), None),
        (_too_slow("203.0.113.3"), None),
        (_scope_denied("billing.acme.com"), None),
    ])
    s = report.executive_summary
    assert s.coverage_gaps == [
        "port and service discovery (nmap) did not run for 203.0.113.2 (approval not granted)",
        "port and service discovery (nmap) did not run for 203.0.113.3 "
        "(refused: too slow to finish at the engagement's max_rps)",
    ]
    assert "billing.acme.com" not in s.headline
    assert s.headline.endswith("See Assessment Activity. The highest severity rated was medium.")
    # nothing executed and failed: Tools used is unchanged
    assert report.methodology.tools[0] == "nmap 7.93"


def test_too_slow_on_an_out_of_scope_target_is_not_a_gap(tmp_path):
    report = _report(tmp_path, [(_too_slow("198.51.100.7"), None), (_too_slow("billing.acme.com"), None)])
    assert report.executive_summary.coverage_gaps == []


def test_more_than_three_gaps_names_three_and_counts_the_rest(tmp_path):
    report = _report(tmp_path, [(_declined("nmap", f"203.0.113.{n}"), None) for n in range(1, 6)])
    s = report.executive_summary
    assert len(s.coverage_gaps) == 5
    assert ("203.0.113.3 (approval not granted); and 2 more. See Assessment Activity." in s.headline)
    assert "203.0.113.4" not in s.headline


def test_ran_and_not_run_gaps_point_to_both_sections(tmp_path):
    report = _report(tmp_path, [(_nuclei_failed("app.acme.com"), None), (_declined("nmap", "203.0.113.2"), None)])
    s = report.executive_summary
    assert "template checks (nuclei) did not complete for app.acme.com (nuclei exited with an error); and" in s.headline
    assert s.headline.endswith("See Assessment Activity and Limitations & Notes.")
    assert report.methodology.tools[1] == "nuclei 3.11.1 (templates v10.5.1) (did not complete; see Limitations & Notes)"


# --- a later action on the same target covers a did-not-run gap ------------------------

SERVICE_XML = (FIXTURES / "nmap_service_scan.xml").read_text(encoding="utf-8")  # host 203.0.113.5


def test_too_slow_then_quick_ok_on_the_same_target_is_not_a_gap(tmp_path):
    report = _report(tmp_path, [
        (_too_slow("203.0.113.5"), None),
        (_nmap_result("203.0.113.5", SERVICE_XML, {"profile": "quick"}), "normalize"),
    ])
    assert report.executive_summary.coverage_gaps == []
    assert "Coverage is incomplete" not in report.executive_summary.headline
    assert report.methodology.tools[0] == "nmap 7.93"


def test_too_slow_on_one_target_stays_a_gap_when_nmap_ran_on_another(tmp_path):
    report = _report(tmp_path, [
        (_too_slow("203.0.113.3"), None),
        (_nmap_result("203.0.113.5", SERVICE_XML, {"profile": "quick"}), "normalize"),
    ])
    assert report.executive_summary.coverage_gaps == [
        "port and service discovery (nmap) did not run for 203.0.113.3 "
        "(refused: too slow to finish at the engagement's max_rps)"]


def test_declined_nuclei_then_nuclei_ok_on_the_same_target_is_not_a_gap(tmp_path):
    report = _report(tmp_path, [(_declined("nuclei", "app.acme.com"), None), (_nuclei_ok("app.acme.com"), None)])
    assert report.executive_summary.coverage_gaps == []


def test_declined_nuclei_without_a_later_nuclei_action_stays_a_gap(tmp_path):
    report = _report(tmp_path, [(_nuclei_ok("203.0.113.2"), None), (_declined("nuclei", "app.acme.com"), None),
                                (_nmap_result("203.0.113.5", SERVICE_XML), "normalize")])
    assert report.executive_summary.coverage_gaps == [
        "template checks (nuclei) did not run for app.acme.com (approval not granted)"]


def test_an_earlier_ok_action_does_not_cover_a_later_refusal(tmp_path):
    report = _report(tmp_path, [
        (_nmap_result("203.0.113.5", SERVICE_XML, {"profile": "quick"}), "normalize"),
        (_too_slow("203.0.113.5"), None),
    ])
    assert len(report.executive_summary.coverage_gaps) == 1


# --- zero findings -----------------------------------------------------------------

def test_zero_findings_with_a_gap_drops_the_expected_parameters_clause(tmp_path):
    report = _report(tmp_path, [(_nmap_result("192.0.2.10", TIMEOUT_XML), "normalize")])
    headline = report.executive_summary.headline
    assert headline.startswith("No findings were identified across 1 tested asset(s). Coverage is incomplete:")
    assert EXPECTED_CLAUSE not in headline


def test_zero_findings_without_a_gap_keeps_the_expected_parameters_clause(tmp_path):
    report = _report(tmp_path, [(_nuclei_ok("app.acme.com"), None)])
    assert report.executive_summary.headline == (
        "No findings were identified across 1 tested asset(s); every tested asset responded within "
        "expected parameters for the recon performed.")
    assert report.executive_summary.coverage_gaps == []


# --- severity wording ----------------------------------------------------------------

@pytest.mark.parametrize("severities, sentence", [
    (("info",), "The highest severity rated was info."),
    (("info", "low"), "The highest severity rated was low."),
    (("low", "medium", "info"), "The highest severity rated was medium."),
    (("high", "low"), "1 of these were rated critical or high severity."),
    (("critical", "high", "medium"), "2 of these were rated critical or high severity."),
])
def test_severity_sentence(tmp_path, severities, sentence):
    report = _report(tmp_path, [(_nuclei_ok("app.acme.com"), _nuclei_findings(*severities))])
    headline = report.executive_summary.headline
    assert headline == f"{len(severities)} finding(s) were identified across 1 tested asset(s). {sentence}"
    assert "above medium" not in headline


# --- connect-scan degradation ----------------------------------------------------------

def test_connect_scan_degradation_alone_is_not_a_gap(tmp_path):
    xml = (FIXTURES / "nmap_service_scan.xml").read_text(encoding="utf-8")
    xml = xml.replace('<scaninfo type="syn"', '<scaninfo type="connect"')
    result = _nmap_result("192.0.2.10", xml)
    assert result.status == "ok"
    report = _report(tmp_path, [(result, "normalize")])
    assert "nmap_degraded" in [i.kind for i in report.limitations.issues]
    assert report.executive_summary.coverage_gaps == []
    assert "Coverage is incomplete" not in report.executive_summary.headline
    assert report.methodology.tools[0] == "nmap 7.93"


# --- unfinished runs ---------------------------------------------------------------------

def test_interrupted_run_keeps_its_lead_and_the_in_flight_action_is_not_a_gap(tmp_path):
    report = _report(tmp_path, [(_nuclei_ok("app.acme.com"), None)], status="interrupted", interruption={
        "signal": "SIGINT", "at": "2026-11-10T03:00:00Z",
        "in_flight": {"tool": "nmap", "target": "203.0.113.2", "iteration": 2, "phase": "tool"},
        "not_run": [{"tool": "nuclei", "target": "203.0.113.3"}]})
    headline = report.executive_summary.headline
    assert headline.startswith("This run did not finish: the operator stopped it (SIGINT) at "
                               "2026-11-10T03:00:00Z. The results below cover only the actions that "
                               "finished before the stop. No findings were identified")
    assert report.executive_summary.coverage_gaps == []
    assert "Coverage is incomplete" not in headline


def test_exited_run_keeps_its_lead_and_reports_no_gap(tmp_path):
    report = _report(tmp_path, [], status="exited", interruption={
        "at": "2026-11-10T03:00:00Z", "why": "the operator chose EXIT",
        "not_run": [{"tool": "nmap", "target": "203.0.113.2"}]})
    headline = report.executive_summary.headline
    assert headline.startswith("This run was not started: at the run brief, before any action, the "
                               "operator chose EXIT")
    assert report.executive_summary.coverage_gaps == []
    assert "Coverage is incomplete" not in headline


# --- determinism ----------------------------------------------------------------------------

def test_gap_rendering_is_deterministic(tmp_path):
    steps = [(_nmap_result("192.0.2.10", TIMEOUT_XML), "normalize"), (_declined("nmap", "203.0.113.2"), None)]
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    a = _report(tmp_path / "a", steps)
    b = _report(tmp_path / "b", steps)
    assert render_markdown(a).split("## Scope")[0] == render_markdown(b).split("## Scope")[0]
    assert a.executive_summary.coverage_gaps == b.executive_summary.coverage_gaps
