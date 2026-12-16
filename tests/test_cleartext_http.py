# SPDX-License-Identifier: AGPL-3.0-or-later
"""The severity mapping's nmap rules: a web service served over HTTP without
TLS is rated on its nmap port finding, from the whole run's nmap, httpx and
nuclei results. Each row of the rule, the HTTPS sentence, raise-only, fail-closed
loading of a bad nmap rule, and the run and report end to end."""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from op06d.cli import run_engagement
from op06d.evidence import EvidenceStore
from op06d.normalize import (
    CLEARTEXT_HTTP_REMEDIATION,
    NUCLEI_IDENTIFIED,
    identified_as_http,
    Category,
    Finding,
    Provenance,
    Severity,
    apply_nmap_severity_rules,
    normalize_nmap,
    normalize_nuclei,
)
from op06d.nmap_tool import NmapTool
from op06d.plugins.httpx import HttpxTool, normalize_httpx
from op06d.report import build_report, render_markdown
from op06d.report_render import render_html
from op06d.severity_mapping import (
    DEFAULT_SEVERITY_MAPPING_PATH,
    SeverityMappingError,
    load_severity_mapping,
)
from op06d.toolchain import TOOLCHAIN_ENV
from op06d.tools import ProcessResult, Risk, ToolOutput

IP = "192.0.2.10"
OTHER_IP = "198.51.100.20"
PROV = Provenance(engagement="cleartext-http-test", scanner="nmap")
MAPPING = load_severity_mapping()
RULES = {r.id: r for r in MAPPING.rules}
HTTPS_OFFERED = "Also served over HTTPS; HTTP should redirect to it."
HTTPS_NOT_FOUND = "No HTTPS endpoint was found on this host."


@pytest.fixture(autouse=True)
def _host_mode(monkeypatch):
    monkeypatch.delenv(TOOLCHAIN_ENV, raising=False)


# --- builders ------------------------------------------------------------------------

_NO_TITLE = object()


def _port(port: int, *, name="http", tunnel="", title=_NO_TITLE, redirect: str | None = None,
          method="probed", conf=10) -> dict:
    entry = {"port": port, "protocol": "tcp", "state": "open", "reason": "syn-ack",
             "service": {"name": name, "product": "", "version": "", "extrainfo": "", "tunnel": tunnel,
                         "cpe": [], "method": method, "conf": conf}}
    if title is not _NO_TITLE:
        script = {"id": "http-title", "output": title}
        if redirect:
            script["redirect_url"] = redirect
        entry["scripts"] = [script]
    return entry


def _nmap(*ports: dict, ip: str = IP) -> list[Finding]:
    found, _ = normalize_nmap({"hosts": [{"status": "up", "addresses": [{"address": ip, "type": "ipv4"}],
                                          "ports": list(ports)}]}, provenance=PROV)
    return [f for f in found if f.title.startswith("Open ")]


def _nuclei(matched_at: str, *, tags=("tech",), template_id="tech-detect", ip: str = IP) -> Finding:
    hit = {"template_id": template_id, "name": template_id, "severity": "info", "tags": list(tags),
           "description": "", "type": "http", "host": ip, "matched_at": matched_at, "ip": ip,
           "matcher_name": "", "extracted": [], "references": [], "cve": "", "cvss_score": None}
    found, _ = normalize_nuclei({"findings": [hit]}, provenance=PROV, severity_mapping=MAPPING)
    return found[0]


def _httpx(port: int, *, status=200, scheme="http", location=None, ip: str = IP) -> Finding:
    result = {"answered": True, "port": port, "url": f"{scheme}://{ip}:{port}", "scheme": scheme,
              "status_code": status, "title": "Page"}
    if location:
        result["location"] = location
    found, _ = normalize_httpx({"target": ip, "results": [result]}, provenance=PROV)
    return found[0]


def _panel(matched_at: str, **kw) -> Finding:
    return _nuclei(matched_at, tags=("panel", "login"), template_id="fake-login-panel", **kw)


def _settle(*findings: Finding) -> list[Finding]:
    return apply_nmap_severity_rules(list(findings), MAPPING)


def _rated(port_finding: Finding, *others: Finding) -> Finding:
    return _settle(port_finding, *others)[0]


# --- the bundled rules ---------------------------------------------------------------------

def test_the_bundled_nmap_rules():
    nmap = {r.id: (r.condition, r.ports, r.excluded_ports, r.severity, r.category)
            for r in MAPPING.rules if r.source_tool == "nmap"}
    misconf = Category.MISCONFIGURATION
    assert nmap == {
        "cleartext-http-content-port-80": ("cleartext_http_content", (80,), (), Severity.LOW, misconf),
        "cleartext-http-content": ("cleartext_http_content", (), (80,), Severity.MEDIUM, misconf),
        "cleartext-http-panel": ("cleartext_http_panel", (), (), Severity.MEDIUM, misconf),
        "cleartext-http-unchecked-port-80": ("cleartext_http_unchecked", (80,), (), Severity.INFO, misconf),
        "cleartext-http-unchecked": ("cleartext_http_unchecked", (), (80,), Severity.MEDIUM, misconf),
    }


# --- each row of the rule ------------------------------------------------------------------

def test_content_on_port_80_is_low():
    port = _nmap(_port(80, title="Welcome"))[0]
    f = _rated(port)
    assert (f.severity, f.category) == (Severity.LOW, Category.MISCONFIGURATION)
    assert f.finding_id == port.finding_id
    assert f.evidence["source_severity"] == "info"
    assert f.evidence["severity_rule"] == {"id": "cleartext-http-content-port-80",
                                           "reason": RULES["cleartext-http-content-port-80"].reason}
    assert f.evidence["cleartext_http"]["remediation"] == CLEARTEXT_HTTP_REMEDIATION
    assert f.description == f"http://{IP}:80/ serves content over HTTP without TLS. {HTTPS_NOT_FOUND}"


def test_content_on_another_port_is_medium_and_asks_to_confirm_with_the_owner():
    f = _rated(_nmap(_port(8080, name="http-proxy", title="Admin"))[0])
    assert (f.severity, f.category) == (Severity.MEDIUM, Category.MISCONFIGURATION)
    assert f.evidence["severity_rule"]["id"] == "cleartext-http-content"
    assert "Confirm with the owner whether the service is in use." in f.description
    assert "confirm with the owner whether the service is in use" in f.evidence["severity_rule"]["reason"]


@pytest.mark.parametrize("name", ["http", "http-alt", "http-proxy", "http-mgmt"])
def test_every_http_service_name_counts(name):
    assert _rated(_nmap(_port(8000, name=name, title="x"))[0]).severity is Severity.MEDIUM


@pytest.mark.parametrize("location", [f"https://{IP}/", "https://login.example.test/start"])
def test_a_redirect_to_https_is_not_a_cleartext_finding(location):
    port = _nmap(_port(80, title="Did not follow redirect", redirect=location))[0]
    assert _rated(port) == port


def test_a_cross_host_https_redirect_keeps_its_redirect_finding_and_limitation():
    script_port = _port(80, title="Did not follow redirect", redirect="https://login.example.test/")
    found, issues = normalize_nmap({"hosts": [{"status": "up", "addresses": [{"address": IP, "type": "ipv4"}],
                                               "ports": [script_port]}]}, provenance=PROV)
    assert _settle(*found) == found
    assert any(f.title.startswith("HTTP redirect to another host") for f in found)
    assert [i.kind for i in issues] == ["redirect_target_not_assessed"]


@pytest.mark.parametrize("port, severity", [(80, Severity.LOW), (8080, Severity.MEDIUM)])
@pytest.mark.parametrize("location", ["login.php", "/login.php", f"http://{IP}/login.php",
                                      "http://www.example.test/"])
def test_a_redirect_to_an_http_url_counts_as_content(port, severity, location):
    f = _rated(_nmap(_port(port, title="Login", redirect=location))[0])
    assert f.severity is severity
    assert f.evidence["cleartext_http"]["observed"] == "content"
    assert f"its base URL redirects to {location}, which is still served over HTTP" in f.description


def test_no_http_title_on_port_80_is_info_with_redirect_not_checked():
    port = _nmap(_port(80))[0]
    f = _rated(port)
    assert (f.severity, f.category) == (Severity.INFO, Category.MISCONFIGURATION)
    assert f.evidence["severity_rule"]["id"] == "cleartext-http-unchecked-port-80"
    assert "redirect behaviour not checked" in f.evidence["severity_rule"]["reason"]
    assert ("Redirect behaviour not checked: there is no http-title result for this port."
            in f.description)


def test_no_http_title_on_another_port_is_medium():
    f = _rated(_nmap(_port(8081))[0])
    assert f.severity is Severity.MEDIUM
    assert f.evidence["severity_rule"]["id"] == "cleartext-http-unchecked"


@pytest.mark.parametrize("port, matched_at, rule", [
    (80, f"http://{IP}", "cleartext-http-panel"),
    (80, f"http://{IP}/admin/login", "cleartext-http-panel"),
    # a tie at medium goes to the rule that comes first in the file
    (8080, f"http://{IP}:8080/manager/html", "cleartext-http-content"),
])
def test_a_nuclei_panel_over_http_is_medium(port, matched_at, rule):
    f = _rated(_nmap(_port(port, title="Welcome"))[0], _panel(matched_at))
    assert f.severity is Severity.MEDIUM
    assert f.evidence["severity_rule"]["id"] == rule
    assert f"nuclei found a panel served over HTTP: fake-login-panel at {matched_at}." in f.description


def test_the_highest_severity_wins_a_panel_on_a_port_that_redirects_to_https():
    port = _nmap(_port(80, title="Did not follow redirect", redirect=f"https://{IP}/"))[0]
    f = _rated(port, _panel(f"http://{IP}/admin"))
    assert f.severity is Severity.MEDIUM
    assert f.description.endswith(HTTPS_OFFERED)


@pytest.mark.parametrize("panel", [
    _panel(f"https://{IP}/admin"),                     # over TLS
    _panel(f"http://{IP}:8080/admin"),                 # another port
    _panel(f"http://{OTHER_IP}/admin", ip=OTHER_IP),   # another host
])
def test_a_panel_elsewhere_does_not_count(panel):
    assert _rated(_nmap(_port(80, title="Welcome"))[0], panel).severity is Severity.LOW


@pytest.mark.parametrize("entry", [
    _port(443, name="http", tunnel="ssl"),
    _port(443, name="https"),
    _port(8443, name="https-alt"),
    _port(22, name="ssh"),
])
def test_tls_and_non_http_services_are_not_flagged(entry):
    port = _nmap(entry)[0]
    assert _rated(port) == port


def test_an_ssl_tunnel_is_not_flagged_even_with_a_nuclei_http_result():
    port = _nmap(_port(8443, name="http", tunnel="ssl"))[0]
    assert _rated(port, _nuclei(f"http://{IP}:8443/")) == port


# --- identified by nuclei --------------------------------------------------------------------

def test_a_port_nmap_misnamed_counts_when_nuclei_saw_http_there():
    port = _nmap(_port(3000, name="ppp", method="table", conf=3))[0]
    f = _rated(port, _nuclei(f"http://{IP}:3000/api-docs/swagger.json", tags=("exposure", "api")))
    assert f.severity is Severity.MEDIUM
    assert f.evidence["cleartext_http"]["identified_by"] == "nuclei"
    assert ("Redirect behaviour not checked: nmap's http-title did not run because nmap did not "
            "identify the service as HTTP.") in f.description


def test_a_port_nmap_misnamed_without_a_nuclei_http_result_is_not_flagged():
    port = _nmap(_port(3000, name="ppp", method="table", conf=3))[0]
    assert _rated(port, _nuclei(f"http://{IP}/")) == port


# --- identified and checked by httpx ------------------------------------------------------------

def test_a_port_nmap_misnamed_counts_when_httpx_saw_http_there():
    # Juice Shop on 3000: nmap's port-number guess is ppp; httpx got its page.
    port = _nmap(_port(3000, name="ppp", method="table", conf=3))[0]
    f = _rated(port, _httpx(3000))
    assert f.severity is Severity.MEDIUM and f.evidence["severity_rule"]["id"] == "cleartext-http-content"
    view = f.evidence["cleartext_http"]
    assert (view["identified_by"], view["checked_by"], view["observed"]) == ("httpx", "httpx", "content")
    assert f.description.startswith(f"http://{IP}:3000/ serves content over HTTP without TLS.")


def test_httpx_checks_redirect_behaviour_when_nmap_has_no_http_title():
    port = _nmap(_port(80))[0]  # named http, but no http-title result
    assert _rated(port).severity is Severity.INFO  # not checked
    f = _rated(port, _httpx(80, status=302, location="login.php"))
    assert f.severity is Severity.LOW and f.evidence["cleartext_http"]["observed"] == "content"
    assert f.evidence["cleartext_http"]["identified_by"] == "nmap"
    assert f.evidence["cleartext_http"]["checked_by"] == "httpx"
    assert "its base URL redirects to login.php, which is still served over HTTP" in f.description


def test_an_httpx_redirect_to_https_is_not_a_cleartext_finding():
    port = _nmap(_port(8080, name="http-proxy"))[0]
    assert _rated(port, _httpx(8080, status=301, location="https://app.example/")) == port


def test_nmaps_http_title_wins_over_httpx():
    port = _nmap(_port(80, title="Welcome"))[0]
    f = _rated(port, _httpx(80, status=301, location="https://app.example/"))
    assert f.severity is Severity.LOW and "checked_by" not in f.evidence["cleartext_http"]


def test_https_seen_by_httpx_on_another_port_is_named():
    f = _rated(_nmap(_port(80, title="Welcome"))[0], _httpx(8443, scheme="https"))
    assert f.description.endswith(HTTPS_OFFERED)


def test_an_httpx_answer_on_another_host_does_not_count():
    port = _nmap(_port(3000, name="ppp", method="table", conf=3))[0]
    assert _rated(port, _httpx(3000, ip=OTHER_IP)) == port


# --- raise-only, order, HTTPS sentence ----------------------------------------------------------

@pytest.mark.parametrize("source", [Severity.HIGH, Severity.CRITICAL])
def test_a_rule_never_lowers_a_higher_severity(source):
    port = _nmap(_port(8080, title="x"))[0].model_copy(update={"severity": source})
    assert _rated(port) == port


def test_low_is_kept_when_the_rule_is_info():
    port = _nmap(_port(80))[0].model_copy(update={"severity": Severity.LOW})
    assert _rated(port) == port


def test_the_result_does_not_depend_on_the_order():
    findings = [*_nmap(_port(80, title="x"), _port(8080), _port(443, tunnel="ssl"), _port(3000, name="ppp")),
                _panel(f"http://{IP}:8080/login"), _nuclei(f"http://{IP}:3000/")]
    expected = {f.finding_id: f for f in _settle(*findings)}
    for seed in range(5):
        shuffled = list(findings)
        random.Random(seed).shuffle(shuffled)
        assert {f.finding_id: f for f in _settle(*shuffled)} == expected


@pytest.mark.parametrize("other", [_port(443, name="http", tunnel="ssl"), _port(8443, name="https")])
def test_https_on_another_port_of_the_host_is_named(other):
    findings = _nmap(_port(80, title="x"), other)
    f = _settle(*findings)[0]
    assert f.description.endswith(HTTPS_OFFERED)
    assert f.evidence["cleartext_http"]["https"] == HTTPS_OFFERED


def test_https_on_another_host_does_not_count():
    findings = [*_nmap(_port(80, title="x")), *_nmap(_port(443, tunnel="ssl"), ip=OTHER_IP)]
    f = _settle(*findings)[0]
    assert f.description.endswith(HTTPS_NOT_FOUND)
    assert f.evidence["cleartext_http"]["https_available"] is False


def test_without_nmap_rules_nothing_changes():
    from op06d.normalize import SeverityMapping
    findings = _nmap(_port(80, title="x"))
    assert apply_nmap_severity_rules(findings, SeverityMapping()) == findings


# --- fail-closed loading of a bad nmap rule ---------------------------------------------------

def _bundled() -> dict:
    return json.loads(Path(DEFAULT_SEVERITY_MAPPING_PATH).read_text(encoding="utf-8"))


def _with_nmap_rule(**changes) -> dict:
    data = _bundled()
    index = next(i for i, r in enumerate(data["rules"]) if r["id"] == "cleartext-http-content-port-80")
    rule = {**data["rules"][index], **changes}
    data["rules"][index] = {k: v for k, v in rule.items() if v is not None}
    return data


@pytest.mark.parametrize("data, message", [
    (_with_nmap_rule(condition="cleartext_http"), "unknown condition 'cleartext_http'"),
    (_with_nmap_rule(condition="always"), "unknown condition 'always'"),
    (_with_nmap_rule(template_ids=["http-title"]), "used only in nuclei rules"),
    (_with_nmap_rule(value="x"), "used only in nuclei rules"),
    (_with_nmap_rule(excluded_ports=[8080]), "not both"),
    (_with_nmap_rule(ports=[]), "non-empty list of port numbers"),
    (_with_nmap_rule(ports=[0]), "non-empty list of port numbers"),
    (_with_nmap_rule(ports=["80"]), "non-empty list of port numbers"),
    (_with_nmap_rule(ports=[True]), "non-empty list of port numbers"),
    (_with_nmap_rule(ports=[80, 80]), "lists a port twice"),
    (_with_nmap_rule(severity="urgent"), "has severity 'urgent'"),
    (_with_nmap_rule(category="plaintext"), "unknown category"),
    (_with_nmap_rule(reason=None), "missing \\['reason'\\]"),
    (_with_nmap_rule(source_tool="masscan"), "source_tool"),
])
def test_a_bad_nmap_rule_refuses(tmp_path, data, message):
    path = tmp_path / "severity_mapping.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(SeverityMappingError, match=message):
        load_severity_mapping(str(path))


def test_ports_are_only_for_nmap_rules(tmp_path):
    data = _bundled()
    data["rules"][0]["ports"] = [80]
    path = tmp_path / "severity_mapping.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(SeverityMappingError, match="used only in nmap rules.*refusing to run"):
        load_severity_mapping(str(path))


# --- a whole run: settled before the run closes, shown in the report -----------------------------

class FakeNmapTool:
    name = "nmap"
    description = "fake nmap for tests"
    risk = Risk.ACTIVE_RECON
    destructive = False
    allowed_parameters = frozenset({"profile", "ports", "scripts"})
    open_tcp_ports = staticmethod(NmapTool.open_tcp_ports)

    def __init__(self, *ports: dict):
        self.ports = list(ports)

    def risk_for(self, parameters):
        return Risk.ACTIVE_RECON

    def run(self, target, parameters, *, hostname=None, deadline=None):
        findings = {"scanner": "nmap", "version": "7.93",
                    "hosts": [{"status": "up", "addresses": [{"address": target, "type": "ipv4"}],
                               "ports": self.ports}]}
        if hostname:
            findings["target_hostname"] = hostname
        return ToolOutput(findings, raw="<fake-nmap-xml/>", status="ok")


class FakeNucleiTool:
    name = "nuclei"
    description = "fake nuclei for tests"
    risk = Risk.ACTIVE_RECON
    destructive = False
    allowed_parameters = frozenset({"severity", "tags", "template_ids", "port", "scheme"})

    def __init__(self, path: str, tags: tuple[str, ...]):
        self.path, self.tags = path, tags

    def run(self, target, parameters, *, hostname=None, deadline=None):
        hit = {"template_id": "fake-hit", "name": "Fake hit", "severity": "info", "tags": list(self.tags),
               "description": "", "type": "http", "host": target, "matched_at": f"http://{target}{self.path}",
               "ip": target, "matcher_name": "", "extracted": [], "references": [], "cve": "",
               "cvss_score": None}
        findings = {"scanner": "nuclei", "templates_pin": "v10.5.1", "findings": [hit],
                    "summary": {"findings": 1, "off_target": 0, "unparsed_lines": 0, "templates_loaded": 2820}}
        if hostname:
            findings["target_hostname"] = hostname
        return ToolOutput(findings, raw="{}", status="ok")


def _engagement(path: Path) -> Path:
    now = datetime.now(timezone.utc)
    window = [(now + timedelta(hours=h)).isoformat().replace("+00:00", "Z") for h in (-1, 1)]
    path.write_text(yaml.safe_dump({
        "engagement": "cleartext-http-test",
        "authorization": {"client": "Test Client", "signed_scope_ref": "SOW-TEST-1",
                          "authorized_by": "tester@example.com", "window": window},
        "scope": {"in_scope": [IP], "out_of_scope": []},
        "intensity": {"max_rps": 20, "destructive": False},
        "objective": "cleartext http test",
    }), encoding="utf-8")
    return path


def _run(tmp_path, nmap: FakeNmapTool, nuclei: FakeNucleiTool):
    return run_engagement(_engagement(tmp_path / "engagement.yaml"), tmp_path / "out", tools=[nmap, nuclei],
                          resolver=lambda host: [IP], non_interactive=True, run_now=True)


def _stored(summary):
    with EvidenceStore.read_snapshot(summary.evidence_db_path) as store:
        return store.reconstruct_run(summary.run_id)


def test_a_run_rates_the_port_after_both_tools_and_the_report_shows_it(tmp_path):
    summary = _run(tmp_path, FakeNmapTool(_port(80, title="Welcome", redirect="login.php")),
                   FakeNucleiTool("/robots.txt", ("tech",)))
    assert summary.severity_counts == {"low": 1, "info": 1}
    run = _stored(summary)
    port = next(f for f in run.findings if f.source_tool == "nmap")
    assert (port.severity, port.category) == ("low", "misconfiguration")
    assert port.evidence["severity_rule"]["id"] == "cleartext-http-content-port-80"
    md = render_markdown(build_report(run))
    reason = RULES["cleartext-http-content-port-80"].reason
    assert f"- **Severity:** Low (nmap rated info; raised by OP-06D severity mapping: {reason})" in md
    assert "#### Served over HTTP without TLS: Open 80/tcp - HTTP" in md
    assert f"- **HTTPS:** {HTTPS_NOT_FOUND}" in md
    assert f"- **Remediation:** {CLEARTEXT_HTTP_REMEDIATION}" in md
    assert "cleartext_http" not in md and "severity_rule" not in md
    html = render_html(build_report(run))
    assert "nmap rated info; raised by OP-06D severity mapping" in html
    assert CLEARTEXT_HTTP_REMEDIATION.replace("'", "&#x27;") in html


def test_a_run_counts_a_panel_found_by_nuclei_after_nmap(tmp_path):
    summary = _run(tmp_path, FakeNmapTool(_port(80, title="Welcome")),
                   FakeNucleiTool("/admin/login", ("panel", "login")))
    assert summary.severity_counts == {"medium": 1, "info": 1}


def test_the_report_says_when_nuclei_identified_the_service(tmp_path):
    summary = _run(tmp_path, FakeNmapTool(_port(80, name="ppp", method="table", conf=3)),
                   FakeNucleiTool("/", ("tech",)))
    md = render_markdown(build_report(_stored(summary)))
    assert f"- **HTTP:** {NUCLEI_IDENTIFIED}" in md
    assert "- **Possible:** ppp (nmap port-number guess, confidence 3/10)" in md
    assert "nmap's http-title did not run because nmap did not identify the service as HTTP" in md


JUICE = (Path(__file__).parent / "fixtures" / "httpx_juice_shop.jsonl").read_text(encoding="utf-8")
PD_VERSION = (Path(__file__).parent / "fixtures" / "httpx_version_projectdiscovery.txt").read_text(encoding="utf-8")


def _httpx_tool() -> HttpxTool:
    """The real wrapper; its process answers with httpx's output captured on Juice Shop."""
    def runner(argv, timeout, *, env=None):
        if "-version" in argv:
            return ProcessResult(0, b"", PD_VERSION.encode())
        # nmap reports 22 open (ssh) here, so httpx's answer there is a non-HTTP reply, not a refusal
        out = JUICE.replace("172.31.77.10", IP).replace("connection refused", "malformed HTTP response")
        return ProcessResult(0, out.encode(), b"")
    return HttpxTool(20, httpx_path="httpx", runner=runner, which=lambda name: "/usr/local/bin/httpx")


def test_a_run_rates_the_port_httpx_identified_and_the_report_says_so(tmp_path):
    nmap = FakeNmapTool(_port(22, name="ssh"), _port(3000, name="ppp", method="table", conf=3))
    summary = run_engagement(_engagement(tmp_path / "engagement.yaml"), tmp_path / "out",
                             tools=[nmap, _httpx_tool()], resolver=lambda host: [IP],
                             non_interactive=True, run_now=True)
    assert summary.severity_counts == {"medium": 1, "info": 2}  # 3000 rated; ssh and httpx's own: info
    run = _stored(summary)
    port = next(f for f in run.findings if f.source_tool == "nmap" and f.port == 3000)
    assert port.severity == "medium" and port.evidence["cleartext_http"]["identified_by"] == "httpx"
    md = render_markdown(build_report(run))
    assert f"- **HTTP:** {identified_as_http('httpx')}" in md
    assert "#### HTTP 200 on 3000/tcp - OWASP Juice Shop" in md
