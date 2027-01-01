# SPDX-License-Identifier: AGPL-3.0-or-later
"""Known false-positive nuclei matches: the bundled list, the wrapper marking a
listed (template_id, matcher_name) result, normalization keeping it out of the
findings, the evidence store keeping it as a suppressed result, and the report
noting it once under Limitations & Notes."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from op06d.engagement import load_engagement
from op06d.evidence import EvidenceStore
from op06d.gate import ALLOWED, GateDecision
from op06d.normalize import NormalizedResult, Provenance, normalize_nuclei
from op06d.nuclei_tool import (
    DEFAULT_FALSE_POSITIVES_PATH,
    NucleiTool,
    load_false_positive_suppressions,
)
from op06d.report import build_report, render_markdown
from op06d.report_render import render_html
from op06d.tools import ExecutionResult, Outcome, ProcessResult, Risk, ToolAction

ENG = load_engagement(Path(__file__).parent.parent / "examples" / "engagement.yaml")
HOST = "app.acme.com"
IP = "203.0.113.5"
NOTE = ("waf-detect matched apachegeneric on app.acme.com; not reported as a "
        "finding (known false positive: this matcher keys on generic Apache response traits, so it "
        "matches plain Apache servers and does not show a WAF).")


def _waf_line(matcher: str) -> str:
    return json.dumps({
        "template-id": "waf-detect",
        "info": {"name": "WAF Detection", "severity": "info", "tags": ["waf", "tech", "misc"],
                 "description": "A web application firewall was detected."},
        "type": "http", "host": HOST, "matched-at": f"http://{HOST}", "ip": IP,
        "matcher-name": matcher, "timestamp": "2026-12-03T10:00:00Z",
    })


class Runner:
    def __init__(self, stdout: str):
        self.stdout = stdout
        self.calls: list = []

    def __call__(self, argv, timeout, *, env=None):
        self.calls.append(argv)
        return ProcessResult(0, self.stdout.encode(), b"Templates loaded for scan: 2820\n")


def _tool(stdout: str = "", **kw) -> tuple[NucleiTool, Runner]:
    runner = Runner(stdout)
    return NucleiTool(20, template_dir="/opt/nuclei-templates", runner=runner,
                      which=lambda n: "/usr/bin/nuclei", isdir=lambda p: True, **kw), runner


def _executed() -> ExecutionResult:
    action = ToolAction("nuclei", HOST, {})
    decision = GateDecision(HOST, True, "ok", ALLOWED, ())
    return ExecutionResult(action, Outcome.EXECUTED, decision, True, "", None, "ok", True, None,
                           Risk.ACTIVE_RECON)


def _run_through_store(tmp_path, *matcher_sets: tuple[str, ...]):
    """One nuclei action per matcher set, through the wrapper, normalization
    and the evidence store; returns the reconstructed run."""
    with EvidenceStore.open(tmp_path / "evidence.db") as store:
        run_id = store.start_run(ENG, tool_versions={"nuclei": "v3.11.1"})
        for i, matchers in enumerate(matcher_sets, start=1):
            tool, _ = _tool("\n".join(_waf_line(m) for m in matchers))
            out = tool.run(HOST, {})
            assert out.status == "ok"
            prov = Provenance(engagement=ENG.engagement, scanner="nuclei")
            found, issues = normalize_nuclei(out.findings, provenance=prov)
            action_id = store.record_action(run_id, _executed(), iteration=i)
            store.record_findings(run_id, action_id,
                                  NormalizedResult(findings=found, issues=issues, provenance=prov))
        store.finish_run(run_id, status="completed")
        return store.reconstruct_run(run_id)


def _report_findings(report):
    return [f for g in report.findings.groups for f in g.findings]


def _notes(report):
    return [i for i in report.limitations.issues if i.kind == "nuclei_known_false_positive"]


# --- the bundled list ------------------------------------------------------------

def test_bundled_list_holds_waf_detect_apachegeneric_with_a_reason():
    entries = load_false_positive_suppressions(DEFAULT_FALSE_POSITIVES_PATH)
    assert list(entries) == [("waf-detect", "apachegeneric")]
    assert "plain Apache" in entries[("waf-detect", "apachegeneric")]


# --- the three cases -------------------------------------------------------------

def test_apachegeneric_alone_is_no_finding_stored_suppressed_and_one_note(tmp_path):
    run = _run_through_store(tmp_path, ("apachegeneric",))
    assert run.findings == []
    [stored] = [i for i in run.issues if i.kind == "nuclei_known_false_positive"]
    assert stored.raw["suppressed"] is True
    assert stored.raw["reason"].startswith("this matcher keys on generic Apache")
    assert stored.raw["result"]["template_id"] == "waf-detect"
    assert stored.raw["result"]["matcher_name"] == "apachegeneric"

    report = build_report(run)
    assert _report_findings(report) == []
    assert [n.detail for n in _notes(report)] == [NOTE]
    md = render_markdown(report)
    assert "- **nuclei_known_false_positive:** waf-detect matched apachegeneric on app.acme.com" in md
    assert "WAF Detection" not in md
    assert "WAF Detection" not in render_html(report)


def test_a_real_waf_matcher_is_reported_as_before(tmp_path):
    run = _run_through_store(tmp_path, ("cloudflare",))
    report = build_report(run)
    [view] = _report_findings(report)
    assert view.title == "WAF Detection: cloudflare"
    assert view.evidence["matcher_name"] == "cloudflare"
    assert _notes(report) == []


def test_both_on_one_target_report_only_the_real_one_plus_the_note(tmp_path):
    run = _run_through_store(tmp_path, ("apachegeneric", "cloudflare"))
    report = build_report(run)
    assert [f.evidence["matcher_name"] for f in _report_findings(report)] == ["cloudflare"]
    assert [n.detail for n in _notes(report)] == [NOTE]


def test_the_same_suppressed_match_from_two_actions_is_one_note(tmp_path):
    run = _run_through_store(tmp_path, ("apachegeneric",), ("apachegeneric",))
    assert len([i for i in run.issues if i.kind == "nuclei_known_false_positive"]) == 2
    assert len(_notes(build_report(run))) == 1


def test_the_note_adds_a_matched_url_with_a_port_or_path():
    tool, _ = _tool(_waf_line("apachegeneric").replace(f'"http://{HOST}"', f'"https://{HOST}:8443/app"'))
    prov = Provenance(engagement=ENG.engagement, scanner="nuclei")
    found, issues = normalize_nuclei(tool.run(HOST, {"port": 8443}).findings, provenance=prov)
    assert found == []
    [note] = [i for i in issues if i.kind == "nuclei_known_false_positive"]
    assert note.detail.startswith(f"waf-detect matched apachegeneric on {HOST} (https://{HOST}:8443/app); ")


def test_matching_needs_both_template_id_and_matcher_name():
    other_template = _waf_line("apachegeneric").replace('"waf-detect"', '"other-template"')
    tool, _ = _tool(other_template)
    [f] = tool.run(HOST, {}).findings["findings"]
    assert "suppressed" not in f


def test_the_wrapper_keeps_the_marked_result_in_its_output():
    tool, _ = _tool(_waf_line("apachegeneric"))
    out = tool.run(HOST, {})
    [f] = out.findings["findings"]
    assert f["template_id"] == "waf-detect"
    assert f["suppressed"]["reason"]


# --- fail closed -----------------------------------------------------------------

@pytest.mark.parametrize("content", [
    None,  # missing
    "not json {{{",
    json.dumps({"not_suppressions": []}),
    json.dumps({"suppressions": [{"template_id": "waf-detect", "matcher_name": "apachegeneric"}]}),
    json.dumps({"suppressions": [{"template_id": "waf-detect", "matcher_name": "", "reason": "x"}]}),
    json.dumps({"suppressions": ["waf-detect"]}),
])
def test_missing_or_malformed_list_refuses_every_run(tmp_path, content):
    path = tmp_path / "fp.json"
    if content is not None:
        path.write_text(content, encoding="utf-8")
    tool, runner = _tool(_waf_line("apachegeneric"), false_positives_path=str(path))
    out = tool.run(HOST, {})
    assert out.status == "false_positive_list_unavailable"
    assert runner.calls == []


def test_an_operator_list_is_used_in_place_of_the_bundled_one(tmp_path):
    path = tmp_path / "fp.json"
    path.write_text(json.dumps({"suppressions": [
        {"template_id": "waf-detect", "matcher_name": "cloudflare", "reason": "test entry"}]}),
        encoding="utf-8")
    tool, _ = _tool("\n".join(_waf_line(m) for m in ("apachegeneric", "cloudflare")),
                    false_positives_path=str(path))
    marked = {f["matcher_name"]: "suppressed" in f for f in tool.run(HOST, {}).findings["findings"]}
    assert marked == {"apachegeneric": False, "cloudflare": True}
