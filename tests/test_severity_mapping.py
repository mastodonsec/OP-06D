# SPDX-License-Identifier: AGPL-3.0-or-later
"""The bundled severity mapping: loading it fail-closed, each rule, raise-only,
once per host:port, the tag -> category table, the evidence a raised finding
keeps, and how the report (Markdown and HTML) shows a raised severity."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

import op06d.cli as cli
from op06d.cli import main, run_engagement
from op06d.engagement import load_engagement
from op06d.evidence import EvidenceStore
from op06d.gate import ALLOWED, GateDecision
from op06d.normalize import Category, Provenance, Severity, normalize_nuclei
from op06d.report import build_report, render_markdown
from op06d.report_render import render_html
from op06d.severity_mapping import (
    DEFAULT_SEVERITY_MAPPING_PATH,
    SeverityMappingError,
    load_severity_mapping,
)
from op06d.toolchain import TOOLCHAIN_ENV
from op06d.tools import ExecutionResult, Outcome, Risk, ToolAction, ToolOutput

ENG =load_engagement(Path(__file__).parent.parent / "examples" / "engagement.yaml")
HOST = "app.acme.com"
IP = "203.0.113.5"
PROV = Provenance(engagement=ENG.engagement, scanner="nuclei")
MAPPING = load_severity_mapping()

BANNER_REASON = ("The service announces its software version, which tells an attacker which known "
                 "vulnerabilities to try; configure it to leave the version out.")
PASSWORD_REASON = ("The SSH server accepts password logins, which exposes it to password guessing; "
                   "allow key-based logins only.")


@pytest.fixture(autouse=True)
def _host_mode(monkeypatch):
    monkeypatch.delenv(TOOLCHAIN_ENV, raising=False)


# --- fakes for whole runs: no subprocess, no network, no DNS -----------------------

class FakeNmapTool:
    """One open port with a product: one info "service" finding."""
    name = "nmap"
    description = "fake nmap for tests"
    risk = Risk.ACTIVE_RECON
    destructive = False
    allowed_parameters = frozenset({"profile", "ports", "scripts"})

    def risk_for(self, parameters):
        return Risk.ACTIVE_RECON

    def run(self, target, parameters, *, hostname=None, deadline=None):
        port = {"port": 80, "protocol": "tcp", "state": "open", "reason": "syn-ack",
                "service": {"name": "http", "product": "FakeHTTP", "version": "1.0"}}
        findings = {"scanner": "nmap", "version": "7.93",
                    "hosts": [{"status": "up", "addresses": [{"address": target, "type": "ipv4"}],
                               "ports": [port]}]}
        if hostname:
            findings["target_hostname"] = hostname
        return ToolOutput(findings, raw="<fake-nmap-xml/>", status="ok")


class FakeNucleiTool:
    """One info result per run; ``hit`` sets its template id, name and extracted values."""
    name = "nuclei"
    description = "fake nuclei for tests"
    risk = Risk.ACTIVE_RECON
    destructive = False
    allowed_parameters = frozenset({"severity", "tags", "template_ids", "port", "scheme"})

    def __init__(self, **hit):
        self.hit = hit
        self.calls: list[str] = []

    def run(self, target, parameters, *, hostname=None, deadline=None):
        self.calls.append(target)
        result = {**_hit(self.hit.get("template_id", "fake-tech-detect"),
                         extracted=self.hit.get("extracted", ()), name=self.hit.get("name"),
                         matched_at=f"http://{target}"), "host": target}
        findings = {"scanner": "nuclei", "templates_pin": "v10.5.1", "findings": [result],
                    "summary": {"findings": 1, "off_target": 0, "unparsed_lines": 0,
                                "templates_loaded": 2820}}
        if hostname:
            findings["target_hostname"] = hostname
        return ToolOutput(findings, raw="{}", status="ok")


def _fake_resolver(host: str) -> list[str]:
    return [IP]


def _write_engagement(path: Path, *, in_scope: list[str]) -> Path:
    now = datetime.now(timezone.utc)
    window = [(now + timedelta(hours=h)).isoformat().replace("+00:00", "Z") for h in (-1, 1)]
    path.write_text(yaml.safe_dump({
        "engagement": "severity-mapping-test",
        "authorization": {"client": "Test Client", "signed_scope_ref": "SOW-TEST-1",
                          "authorized_by": "tester@example.com", "window": window},
        "scope": {"in_scope": in_scope, "out_of_scope": []},
        "intensity": {"max_rps": 20, "destructive": False},
        "objective": "severity mapping test",
    }), encoding="utf-8")
    return path


def _hit(template_id: str, *, extracted=(), tags=("tech",), severity="info",
         matched_at: str | None = None, name: str | None = None) -> dict:
    return {
        "template_id": template_id, "name": name or template_id, "severity": severity,
        "tags": list(tags), "description": "", "type": "http", "host": HOST,
        "matched_at": matched_at or f"http://{HOST}", "ip": IP, "matcher_name": "",
        "extracted": list(extracted), "references": [], "cve": "", "cvss_score": None,
        "timestamp": "2026-12-03T10:00:00Z",
    }


def _ssh(template_id: str, *, extracted=(), tags=(), severity="info") -> dict:
    return _hit(template_id, extracted=extracted, tags=tags, severity=severity, matched_at=f"{HOST}:22")


SSH_AUTH_TAGS = ("js", "detect", "ssh", "enum", "network", "discovery")
OPENSSH_TAGS = ("seclists", "network", "ssh", "openssh", "detect", "detection", "tcp", "discovery")
SHA1_TAGS = ("enum", "js", "ssh", "misconfig", "network", "discovery")


def _normalize(*hits: dict, mapping=MAPPING):
    found, issues = normalize_nuclei({"findings": list(hits), "target_hostname": HOST},
                                     provenance=PROV, severity_mapping=mapping)
    assert issues == []
    return found


def _one(*hits: dict, mapping=MAPPING):
    found = _normalize(*hits, mapping=mapping)
    assert len(found) == 1
    return found[0]


# --- the bundled file ------------------------------------------------------------

def test_the_bundled_mapping_loads_with_the_approved_rules():
    rules = {r.id: r for r in MAPPING.rules if r.source_tool == "nuclei"}
    assert set(rules) == {"version-disclosing-banner", "ssh-password-authentication", "ssh-sha1-hmac"}
    assert rules["version-disclosing-banner"].template_ids == (
        "apache-detect", "nginx-version", "microsoft-iis-version", "lighttpd-detect",
        "openresty-detect", "php-detect", "openssh-detect", "sshd-dropbear-detect",
    )
    assert all(r.severity is Severity.LOW and r.source_tool == "nuclei" for r in rules.values())
    assert rules["version-disclosing-banner"].category is None
    assert rules["ssh-password-authentication"].category is Category.MISCONFIGURATION
    assert rules["ssh-sha1-hmac"].category is Category.MISCONFIGURATION
    assert MAPPING.tag_categories == {"detect": Category.TECHNOLOGY, "detection": Category.TECHNOLOGY}


# --- fail-closed loading ------------------------------------------------------------

def _bundled() -> dict:
    return json.loads(Path(DEFAULT_SEVERITY_MAPPING_PATH).read_text(encoding="utf-8"))


def _write(tmp_path: Path, data) -> str:
    path = tmp_path / "severity_mapping.json"
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    return str(path)


def _with_rule(**changes) -> dict:
    data = _bundled()
    rule = {**data["rules"][1], **changes}
    data["rules"][1] = {k: v for k, v in rule.items() if v is not None}
    return data


def test_a_missing_mapping_file_refuses(tmp_path):
    with pytest.raises(SeverityMappingError, match="could not read the severity mapping.*refusing to run"):
        load_severity_mapping(str(tmp_path / "absent.json"))


@pytest.mark.parametrize("content", ["", "{not json", "[]", "null"])
def test_a_corrupt_mapping_file_refuses(tmp_path, content):
    with pytest.raises(SeverityMappingError, match="refusing to run"):
        load_severity_mapping(_write(tmp_path, content))


@pytest.mark.parametrize("data, message", [
    (_with_rule(condition="extracted_matches"), "unknown condition"),
    (_with_rule(severity="severe"), "has severity 'severe'"),
    (_with_rule(severity="info"), "has severity 'info'"),
    (_with_rule(category="hardening"), "unknown category"),
    (_with_rule(template_ids=[]), "non-empty template_ids"),
    (_with_rule(template_ids=["ssh-*"]), "without wildcards"),
    (_with_rule(reason=None), "missing \\['reason'\\]"),
    (_with_rule(reason="  "), "non-empty 'reason'"),
    (_with_rule(value=None), "needs a 'value'"),
    (_with_rule(value="pass word"), "needs a 'value'"),
    (_with_rule(source_tool="nessus"), "source_tool"),
    (_with_rule(source_tool="nmap"), "used only in nuclei rules"),
    (_with_rule(templates="x"), "unknown key"),
    ({**_bundled(), "tag_categories": {"detect": "gadget"}}, "unknown category 'gadget'"),
    ({k: v for k, v in _bundled().items() if k != "tag_categories"}, "expected exactly the keys"),
    ({**_bundled(), "rules": {}}, "'rules' must be a list"),
    ({**_bundled(), "rules": _bundled()["rules"] + [_bundled()["rules"][2]]}, "used twice"),
])
def test_an_invalid_mapping_refuses(tmp_path, data, message):
    with pytest.raises(SeverityMappingError, match=message):
        load_severity_mapping(_write(tmp_path, data))


def test_value_is_only_for_extracted_contains(tmp_path):
    data = _bundled()
    data["rules"][2]["value"] = "sha1"
    with pytest.raises(SeverityMappingError, match="only with extracted_contains"):
        load_severity_mapping(_write(tmp_path, data))


def test_a_template_id_belongs_to_one_rule(tmp_path):
    data = _bundled()
    data["rules"][2]["template_ids"] = ["ssh-sha1-hmac-algo", "ssh-auth-methods"]
    with pytest.raises(SeverityMappingError, match="'ssh-auth-methods' is in rules"):
        load_severity_mapping(_write(tmp_path, data))


def test_a_run_refuses_to_start_without_a_valid_mapping(tmp_path):
    eng_path = _write_engagement(tmp_path / "engagement.yaml", in_scope=["app.example.test"])
    nuclei = FakeNucleiTool()
    with pytest.raises(SeverityMappingError, match="refusing to run"):
        run_engagement(eng_path, tmp_path / "out", tools=[FakeNmapTool(), nuclei],
                       resolver=_fake_resolver, non_interactive=True, run_now=True,
                       severity_mapping_path=_write(tmp_path, "{not json"))
    assert nuclei.calls == []
    assert not (tmp_path / "out").exists()


def test_op06d_run_exits_2_with_the_reason_when_the_mapping_is_invalid(tmp_path, capsys, monkeypatch):
    bad = _write(tmp_path, _with_rule(condition="sometimes"))
    real = cli.load_severity_mapping
    monkeypatch.setattr(cli, "load_severity_mapping", lambda path: real(bad))
    eng_path = _write_engagement(tmp_path / "engagement.yaml", in_scope=["*.example.test"])
    rc = main(["run", "--run-now", "--engagement", str(eng_path), "--out", str(tmp_path / "out"),
               "--non-interactive"])
    assert rc == 2
    err = capsys.readouterr().err
    assert "error: the severity mapping" in err
    assert "unknown condition 'sometimes'" in err
    assert not (tmp_path / "out").exists()


# --- each approved rule ---------------------------------------------------------------

@pytest.mark.parametrize("template_id, banner, tags", [
    ("apache-detect", "Apache/2.4.25 (Debian)", ("tech", "apache", "discovery")),
    ("nginx-version", "nginx/1.18.0", ("tech", "nginx", "discovery")),
    ("microsoft-iis-version", "Microsoft-IIS/10.0", ("tech", "microsoft", "iis", "discovery")),
    ("php-detect", "7.0.30", ("tech", "php", "discovery")),
])
def test_a_web_banner_with_a_version_is_low(template_id, banner, tags):
    f = _one(_hit(template_id, extracted=[banner], tags=tags))
    assert f.severity is Severity.LOW
    assert f.category is Category.TECHNOLOGY
    assert f.evidence["source_severity"] == "info"
    assert f.evidence["severity_rule"] == {"id": "version-disclosing-banner", "reason": BANNER_REASON}


def test_an_ssh_banner_with_a_version_is_low_on_its_port():
    f = _one(_ssh("openssh-detect", extracted=["SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"], tags=OPENSSH_TAGS))
    assert f.severity is Severity.LOW
    assert f.category is Category.TECHNOLOGY
    assert (f.asset.port, f.asset.scheme, f.asset.protocol) == (22, None, "tcp")


@pytest.mark.parametrize("hit", [
    _hit("apache-detect", extracted=["Apache"]),
    _hit("apache-detect", extracted=[]),
    _ssh("sshd-dropbear-detect", extracted=["SSH-2.0-dropbear"], tags=OPENSSH_TAGS),
])
def test_a_banner_without_a_version_stays_info(hit):
    f = _one(hit)
    assert f.severity is Severity.INFO
    assert "source_severity" not in f.evidence and "severity_rule" not in f.evidence


@pytest.mark.parametrize("methods", ['["publickey","password"]', '["PublicKey","PASSWORD"]', "password"])
def test_ssh_password_authentication_is_low_misconfiguration(methods):
    f = _one(_ssh("ssh-auth-methods", extracted=[methods], tags=SSH_AUTH_TAGS))
    assert f.severity is Severity.LOW
    assert f.category is Category.MISCONFIGURATION
    assert f.evidence["severity_rule"] == {"id": "ssh-password-authentication", "reason": PASSWORD_REASON}


@pytest.mark.parametrize("methods", ['["publickey"]', '["publickey","keyboard-interactive"]',
                                     '["passwordless"]', None])
def test_ssh_auth_methods_without_password_stays_info_technology(methods):
    f = _one(_ssh("ssh-auth-methods", extracted=[methods] if methods else [], tags=SSH_AUTH_TAGS))
    assert f.severity is Severity.INFO
    assert f.category is Category.TECHNOLOGY
    assert "severity_rule" not in f.evidence


def test_ssh_sha1_hmac_is_low_misconfiguration():
    f = _one(_ssh("ssh-sha1-hmac-algo", tags=SHA1_TAGS))
    assert f.severity is Severity.LOW
    assert f.category is Category.MISCONFIGURATION
    assert f.evidence["severity_rule"]["id"] == "ssh-sha1-hmac"


def test_an_unmapped_template_keeps_the_tool_severity_and_evidence():
    with_mapping = _one(_hit("tech-detect", extracted=["Apache/2.4.25"]))
    without = _one(_hit("tech-detect", extracted=["Apache/2.4.25"]), mapping=None)
    assert with_mapping == without
    assert with_mapping.severity is Severity.INFO


# --- raise-only -------------------------------------------------------------------

@pytest.mark.parametrize("source", ["low", "medium", "high", "critical"])
def test_a_rule_never_lowers_or_restates_a_severity(source):
    f = _one(_ssh("ssh-sha1-hmac-algo", tags=SHA1_TAGS, severity=source))
    assert f.severity.value == source
    assert "source_severity" not in f.evidence and "severity_rule" not in f.evidence


def test_a_rule_raises_to_its_own_severity(tmp_path):
    data = _bundled()
    data["rules"][2]["severity"] = "high"
    mapping = load_severity_mapping(_write(tmp_path, data))
    assert _one(_ssh("ssh-sha1-hmac-algo", tags=SHA1_TAGS, severity="medium"), mapping=mapping).severity \
        is Severity.HIGH
    assert _one(_ssh("ssh-sha1-hmac-algo", tags=SHA1_TAGS, severity="critical"), mapping=mapping).severity \
        is Severity.CRITICAL


# --- once per host:port ------------------------------------------------------------

def test_two_banner_matches_on_one_port_raise_one_finding():
    found = _normalize(
        _hit("php-detect", extracted=["7.0.30"], name="PHP Detect"),
        _hit("apache-detect", extracted=["Apache/2.4.25 (Debian)"], name="Apache Detection"),
    )
    by_template = {f.evidence["template_id"]: f for f in found}
    assert by_template["apache-detect"].severity is Severity.LOW  # first in the rule's list
    assert by_template["php-detect"].severity is Severity.INFO
    assert "severity_rule" not in by_template["php-detect"].evidence
    assert [f.evidence["template_id"] for f in found] == ["php-detect", "apache-detect"]  # order kept


def test_the_same_banner_twice_on_one_port_raises_once_whatever_the_order():
    a = _hit("apache-detect", extracted=["Apache/2.4.25"], matched_at=f"http://{HOST}/")
    b = _hit("apache-detect", extracted=["Apache/2.4.25"], matched_at=f"http://{HOST}:80/index.php")
    for hits in ((a, b), (b, a)):
        found = _normalize(*hits)
        assert sorted(f.severity.value for f in found) == ["info", "low"]
    assert {f.finding_id for f in _normalize(a, b) if f.severity is Severity.LOW} == \
        {f.finding_id for f in _normalize(b, a) if f.severity is Severity.LOW}


def test_banners_on_different_ports_are_each_raised():
    found = _normalize(
        _hit("apache-detect", extracted=["Apache/2.4.25"]),
        _hit("apache-detect", extracted=["Apache/2.4.25"], matched_at=f"https://{HOST}"),
        _ssh("openssh-detect", extracted=["SSH-2.0-OpenSSH_9.6p1"], tags=OPENSSH_TAGS),
    )
    assert [f.severity for f in found] == [Severity.LOW] * 3


def test_nmap_service_findings_other_than_cleartext_http_are_not_mapped():
    from op06d.normalize import normalize
    nmap = {"hosts": [{"status": "up", "addresses": [{"address": IP, "type": "ipv4"}], "ports": [{
        "port": 22, "protocol": "tcp", "state": "open", "reason": "syn-ack",
        "service": {"name": "ssh", "product": "OpenSSH", "version": "9.6p1"}}]}]}
    result = normalize("nmap", nmap, provenance=PROV, severity_mapping=MAPPING)
    assert [f.severity for f in result.findings] == [Severity.INFO]


# --- tag -> category -----------------------------------------------------------------

def test_detect_and_detection_tags_map_to_technology():
    assert _one(_ssh("ssh-auth-methods", tags=SSH_AUTH_TAGS)).category is Category.TECHNOLOGY
    assert _one(_ssh("openssh-detect", tags=("network", "detection"))).category is Category.TECHNOLOGY
    assert _one(_ssh("openssh-detect", tags=OPENSSH_TAGS), mapping=None).category is Category.OTHER


def test_the_built_in_tags_still_win_over_the_table():
    assert _one(_ssh("x", tags=("detect", "misconfig"))).category is Category.MISCONFIGURATION
    assert _one(_ssh("x", tags=("detect", "exposure"))).category is Category.EXPOSURE


def test_finding_ids_are_deterministic_and_follow_the_category():
    hit = _ssh("ssh-auth-methods", extracted=['["password"]'], tags=SSH_AUTH_TAGS)
    raised = _one(hit)
    assert raised.finding_id == _one(hit).finding_id
    plain = _one(_ssh("ssh-auth-methods", extracted=['["publickey"]'], tags=SSH_AUTH_TAGS))
    assert raised.finding_id != plain.finding_id  # misconfiguration vs technology


# --- through the evidence store into the report ------------------------------------

def _executed() -> ExecutionResult:
    action = ToolAction("nuclei", HOST, {})
    decision = GateDecision(HOST, True, "ok", ALLOWED, ())
    return ExecutionResult(action, Outcome.EXECUTED, decision, True, "", None, "ok", True, None,
                           Risk.ACTIVE_RECON)


@pytest.fixture
def report(tmp_path):
    from op06d.normalize import NormalizedResult
    found = _normalize(
        _hit("apache-detect", extracted=["Apache/2.4.25 (Debian)"], name="Apache Detection"),
        _ssh("ssh-auth-methods", extracted=['["publickey","password"]'], tags=SSH_AUTH_TAGS),
        _hit("tech-detect", extracted=["php"], name="Wappalyzer Technology Detection"),
    )
    with EvidenceStore.open(tmp_path / "evidence.db") as store:
        run_id = store.start_run(ENG, tool_versions={"nuclei": "v3.11.1"})
        action_id = store.record_action(run_id, _executed(), iteration=1)
        store.record_findings(run_id, action_id, NormalizedResult(findings=found, issues=[], provenance=PROV))
        store.finish_run(run_id, status="completed")
        run = store.reconstruct_run(run_id)
    return build_report(run)


def test_counts_and_groups_use_the_mapped_severity(report):
    counts = {c.severity: c.count for c in report.executive_summary.severity_counts}
    assert counts["low"] == 2 and counts["info"] == 1
    assert [(g.severity, len(g.findings)) for g in report.findings.groups] == [("low", 2), ("info", 1)]


def test_the_markdown_severity_line_names_the_tool_rating_and_the_rule(report):
    md = render_markdown(report)
    assert (f"- **Severity:** Low (nuclei rated info; raised by OP-06D severity mapping: "
            f"{BANNER_REASON})") in md
    assert (f"- **Severity:** Low (nuclei rated info; raised by OP-06D severity mapping: "
            f"{PASSWORD_REASON})") in md
    assert "- **Severity:** Info\n" in md  # the unmapped finding, as before
    assert "source_severity" not in md and "severity_rule" not in md


def test_the_html_severity_line_names_the_tool_rating_and_the_rule(report):
    html = render_html(report)
    assert ("(nuclei rated info; raised by OP-06D severity mapping: The SSH server accepts password "
            "logins, which exposes it to password guessing; allow key-based logins only.)") in html
    assert html.count("raised by OP-06D severity mapping") == 2
    assert "source_severity" not in html and "severity_rule" not in html


def test_the_evidence_store_keeps_the_source_severity_and_rule(report, tmp_path):
    with EvidenceStore.open(tmp_path / "evidence.db") as store:
        stored = store.reconstruct_run(store.list_runs()[0].run_id).findings
    apache = next(f for f in stored if f.evidence.get("template_id") == "apache-detect")
    assert apache.severity == "low"
    assert apache.evidence["source_severity"] == "info"
    assert apache.evidence["severity_rule"] == {"id": "version-disclosing-banner", "reason": BANNER_REASON}


def test_a_run_counts_mapped_severities(tmp_path):
    banner = FakeNucleiTool(template_id="apache-detect", name="Apache Detection",
                            extracted=["Apache/2.4.62 (Debian)"])
    eng_path = _write_engagement(tmp_path / "engagement.yaml", in_scope=["app.example.test"])
    summary = run_engagement(eng_path, tmp_path / "out", tools=[FakeNmapTool(), banner],
                             resolver=_fake_resolver, non_interactive=True, run_now=True)
    assert banner.calls == [IP]  # the pinned address; the hostname goes alongside it
    assert summary.severity_counts == {"low": 1, "info": 1}
    html = summary.report_html_path.read_text(encoding="utf-8")
    assert "nuclei rated info; raised by OP-06D severity mapping" in html
