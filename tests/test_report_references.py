# SPDX-License-Identifier: AGPL-3.0-or-later
"""A nuclei finding's references in the report: a detection (technology)
finding shows none, any other nuclei finding leaves out CVE references it does
not claim, the label says they are the template's, and the evidence store
keeps the template's full list."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from op06d.engagement import load_engagement
from op06d.evidence import EvidenceStore
from op06d.gate import ALLOWED, GateDecision
from op06d.normalize import NormalizedResult, Provenance, normalize_nuclei
from op06d.nuclei_tool import parse_nuclei_jsonl
from op06d.severity_mapping import load_severity_mapping
from op06d.report import build_report, references_label, render_markdown, report_references
from op06d.report_render import render_html
from op06d.tools import ExecutionResult, Outcome, Risk, ToolAction

ENG = load_engagement(Path(__file__).parent.parent / "examples" / "engagement.yaml")

# openssh-detect as the pinned v10.5.1 set ships it: a detection template with
# no classification.cve-id, whose reading list names two OpenSSH CVEs.
OPENSSH_REFERENCES = [
    "http://www.openwall.com/lists/oss-security/2016/08/01/2",
    "http://www.openwall.com/lists/oss-security/2018/08/15/5",
    "http://seclists.org/fulldisclosure/2016/Jul/51",
    "https://nvd.nist.gov/vuln/detail/CVE-2016-6210",
    "https://nvd.nist.gov/vuln/detail/CVE-2018-15473",
]
OPENSSH_LINE = {
    "template-id": "openssh-detect",
    "info": {
        "name": "OpenSSH Service - Detect", "severity": "info",
        "description": "OpenSSH service was detected.",
        "reference": OPENSSH_REFERENCES,
        "classification": {"cvss-metrics": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
                           "cwe-id": ["CWE-200"]},
        "tags": ["seclists", "network", "ssh", "openssh", "detect", "detection", "tcp", "discovery"],
    },
    "type": "tcp", "host": "app.acme.com", "matched-at": "app.acme.com:22", "ip": "203.0.113.5",
    "extracted-results": ["SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"],
    "timestamp": "2026-12-03T10:00:00Z",
}

# A CVE template: it claims CVE-2023-48795 and its reading list also names an
# unrelated CVE.
CVE_REFERENCES = [
    "https://terrapin-attack.com/",
    "https://nvd.nist.gov/vuln/detail/CVE-2023-48795",
    "https://www.cve.org/CVERecord?id=cve-2023-48795",
    "https://nvd.nist.gov/vuln/detail/CVE-2021-41617",
]
CVE_LINE = {
    "template-id": "CVE-2023-48795",
    "info": {
        "name": "OpenSSH Terrapin", "severity": "medium",
        "reference": CVE_REFERENCES,
        "classification": {"cve-id": ["CVE-2023-48795"], "cvss-score": 5.9},
        "tags": ["cve", "cve2023", "ssh", "network"],
    },
    "type": "tcp", "host": "app.acme.com", "matched-at": "app.acme.com:22", "ip": "203.0.113.5",
    "timestamp": "2026-12-03T10:00:01Z",
}


# A misconfiguration template whose reading list names no CVE.
MISCONFIG_REFERENCES = ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"]
MISCONFIG_LINE = {
    "template-id": "hsts-missing-test",
    "info": {"name": "HSTS Missing", "severity": "info", "reference": MISCONFIG_REFERENCES,
             "tags": ["misconfig", "headers"]},
    "type": "http", "host": "app.acme.com", "matched-at": "https://app.acme.com/", "ip": "203.0.113.5",
    "timestamp": "2026-12-03T10:00:02Z",
}


def _executed(target: str) -> ExecutionResult:
    action = ToolAction("nuclei", target, {})
    decision = GateDecision(target, True, "ok", ALLOWED, ())
    return ExecutionResult(action, Outcome.EXECUTED, decision, True, "", None, "ok", True, None,
                           Risk.ACTIVE_RECON)


@pytest.fixture
def stored(tmp_path):
    """A run with both findings, recorded as a real nuclei run records them."""
    parsed, bad = parse_nuclei_jsonl("\n".join(json.dumps(x) for x in (OPENSSH_LINE, CVE_LINE, MISCONFIG_LINE)))
    assert bad == 0
    raw = {"scanner": "nuclei", "out_of_band": "off", "findings": parsed, "target_hostname": "app.acme.com",
           "summary": {"findings": len(parsed), "off_target": 0, "unparsed_lines": 0}}
    with EvidenceStore.open(tmp_path / "evidence.db") as store:
        run_id = store.start_run(ENG, tool_versions={"nuclei": "v3.11.1"})
        action_id = store.record_action(run_id, _executed("app.acme.com"), iteration=1)
        found, issues = normalize_nuclei(raw, provenance=Provenance(engagement=ENG.engagement, scanner="nuclei"),
                                         severity_mapping=load_severity_mapping())
        store.record_findings(run_id, action_id,
                              NormalizedResult(findings=found, issues=issues, provenance=found[0].provenance))
        store.finish_run(run_id, status="completed")
        run = store.reconstruct_run(run_id)
    return run


def _view(report, template_id: str):
    for group in report.findings.groups:
        for f in group.findings:
            if f.evidence.get("template_id") == template_id:
                return f
    raise AssertionError(f"no finding for {template_id}")


def test_a_detection_finding_shows_no_template_references(stored):
    view = _view(build_report(stored), "openssh-detect")
    assert view.category == "technology"  # the bundled mapping puts detect/detection templates there
    assert view.cve == []
    assert view.references == []


def test_a_misconfiguration_finding_shows_its_references(stored):
    view = _view(build_report(stored), "hsts-missing-test")
    assert view.category == "misconfiguration"
    assert view.references == MISCONFIG_REFERENCES
    assert view.references_label == "Template references"


def test_the_evidence_store_keeps_the_template_full_reference_list(stored):
    kept = [f for f in stored.findings if f.evidence.get("template_id") == "openssh-detect"]
    assert len(kept) == 1
    assert kept[0].references == OPENSSH_REFERENCES


def test_a_cve_template_keeps_its_own_cve_reference_and_drops_an_unrelated_one(stored):
    view = _view(build_report(stored), "CVE-2023-48795")
    assert view.cve == ["CVE-2023-48795"]
    assert view.cvss_score == 5.9
    assert view.references == CVE_REFERENCES[:3]  # the lower-case cve.org link names the claimed id


def test_markdown_and_html_label_and_list_only_the_kept_references(stored):
    report = build_report(stored)
    md = render_markdown(report)
    html = render_html(report)
    for text in (md, html):
        assert "CVE-2016-6210" not in text
        assert "CVE-2018-15473" not in text
        assert "CVE-2021-41617" not in text
        assert "openwall.com" not in text and "seclists.org" not in text  # the detection finding's list
        assert "nvd.nist.gov/vuln/detail/CVE-2023-48795" in text
        assert "developer.mozilla.org" in text
    assert "- **Template references:** https://terrapin-attack.com/" in md
    assert "**References:**" not in md
    assert "<dt>Template references</dt>" in html
    assert "<dt>References</dt>" not in html
    # the label appears only on the findings with references to show: the CVE and misconfiguration ones
    assert md.count("**Template references:**") == 2 and html.count("<dt>Template references</dt>") == 2


@pytest.mark.parametrize(("references", "cve", "kept"), [
    (["https://example.com/advisory"], [], ["https://example.com/advisory"]),
    (["https://nvd.nist.gov/vuln/detail/CVE-2016-6210"], [], []),
    (["https://x/cve-2016-6210.html"], ["CVE-2016-6210"], ["https://x/cve-2016-6210.html"]),
    (["https://x/CVE-2016-6210"], ["cve-2016-6210"], ["https://x/CVE-2016-6210"]),
    (["https://x/CVE-2016-6210-and-CVE-2018-15473"], ["CVE-2016-6210"], []),
    (["https://x/CVE-2021-123456"], ["CVE-2021-12345"], []),
])
def test_nuclei_reference_filter_rule(references, cve, kept):
    assert report_references("nuclei", references, cve) == kept


def test_a_technology_category_drops_only_nuclei_references():
    refs = ["https://example.com/advisory"]
    assert report_references("nuclei", refs, [], "technology") == []
    assert report_references("nuclei", refs, [], "vulnerability") == refs
    assert report_references("nuclei", refs, [], "exposure") == refs
    assert report_references("nmap", refs, [], "technology") == refs


def test_other_tools_keep_their_references_and_label():
    refs = ["https://nvd.nist.gov/vuln/detail/CVE-2016-6210"]
    assert report_references("nmap", refs, []) == refs
    assert references_label("nmap") == "References"
    assert references_label("nuclei") == "Template references"
