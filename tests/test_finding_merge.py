# SPDX-License-Identifier: AGPL-3.0-or-later
"""Merging duplicate findings (op06d.finding_merge): the bundled rule file
loads fail-closed; version checks of one product and installed version merge
within one tool; the same product (CPE) on one host:port merges across tools,
OpenVAS results matched by NVT OID; httpx's service findings are never members
but are cited; nothing merges across hosts, ports or rules; a rated finding
and a finding without a rule stay their own; severity, CVSS and CVEs are
taken, never re-scored; ids and order are deterministic, whatever the order of
the findings or the rules; closing a run stores the groups beside the
unchanged findings and records one findings_merged audit entry; the report
counts merged findings and lists their members with each source's version."""

from __future__ import annotations

import dataclasses
import hashlib
import json
import random
import xml.etree.ElementTree as ET
from pathlib import Path
from xml.sax.saxutils import escape

import pytest

from op06d.audit import EVENT_FINDINGS_MERGED, read_log
from op06d.cli import run_engagement
from op06d.closing import close_run
from op06d.engagement import load_engagement
from op06d.evidence import EvidenceStore
from op06d.finding_merge import (
    DEFAULT_FINDING_MERGE_PATH,
    FindingMergeError,
    load_finding_merge,
    merge_findings,
)
from op06d.gate import ALLOWED, GateDecision
from op06d.normalize import (
    Asset,
    Category,
    NormalizedResult,
    Provenance,
    Severity,
    tool_finding,
)
from op06d.plugins.openvas import normalize_openvas, parse_result
from op06d.report import build_report, render_markdown
from op06d.report_render import render_html
from op06d.severity_mapping import load_severity_mapping
from op06d.tools import ExecutionResult, Outcome, Risk, ToolAction

ROOT = Path(__file__).resolve().parents[1]
ENG = load_engagement(ROOT / "examples" / "engagement.yaml")
DVWA = "172.31.77.11"
JUICE = "172.31.77.10"
RULES = load_finding_merge()


# --- findings modelled on the recorded lab runs -------------------------------------------

def _prov(tool: str) -> Provenance:
    return Provenance(engagement="e", scanner=tool)


def _nmap(ip=DVWA, port=80, *, rated=False, product="Apache httpd", version="2.4.25",
          cpe="cpe:/a:apache:http_server:2.4.25", name="http"):
    """The nmap port finding as lab/captures/nmap_dvwa_service.findings.json records it; ``rated``:
    as the severity mapping leaves it for a web service served over HTTP without TLS."""
    evidence = {"reason": "syn-ack",
                "service": {"name": name, "product": product, "version": version, "extrainfo": "(Debian)",
                            "tunnel": "", "cpe": [cpe] if isinstance(cpe, str) else list(cpe),
                            "method": "probed", "conf": 10}}
    severity = Severity.INFO
    if rated:
        severity = Severity.LOW
        evidence.update(source_severity="info", cleartext_http={"observed": "content"},
                        severity_rule={"id": "cleartext-http-content-port-80", "reason": "cleartext"})
    return tool_finding("nmap", Category.OPEN_PORT, f"Open {port}/tcp", severity,
                        Asset(ip=ip, port=port, protocol="tcp"), None, evidence, _prov("nmap"),
                        key=f"{port}/tcp")


def _httpx(ip=DVWA, port=80, tech=("Apache HTTP Server:2.4.25", "Debian", "PHP"),
           server="Apache/2.4.25 (Debian)"):
    """The httpx finding as the recorded DVWA run stores it (tests/fixtures/httpx_dvwa.jsonl)."""
    evidence = {"url": f"http://{ip}:{port}", "status_code": 302, "server": server,
                "technologies": list(tech), "content_type": "text/html", "content_length": 0,
                "location": "login.php"}
    return tool_finding("httpx", Category.SERVICE, f"HTTP 302 on {port}/tcp", Severity.INFO,
                        Asset(ip=ip, port=port, protocol="tcp", scheme="http"), None, evidence, _prov("httpx"),
                        key=f"http {port}", tags=["http"])


def _nuclei(template_id, matcher_name=None, ip=DVWA, url=None, extracted=()):
    """A nuclei finding as lab/captures/nuclei_dvwa_default.findings.json records it (no port stored)."""
    evidence = {"matched_at": url or f"http://{ip}", "matcher_name": matcher_name, "extracted": list(extracted),
                "template_id": template_id}
    return tool_finding("nuclei", Category.TECHNOLOGY, template_id, Severity.INFO, Asset(ip=ip), None, evidence,
                        _prov("nuclei"), key=f"{template_id} {matcher_name} {url}")


def _gmp_result(name, *, oid, family, severity=0.0, port="80/tcp", cves=(), description="",
                host=DVWA, n=1) -> str:
    """One gvmd ``<result>`` in the shape get_results returns."""
    refs = "".join(f'<ref type="cve" id="{c}"/>' for c in cves)
    return (f'<result id="r-{n:04d}"><name>{escape(name)}</name><host>{host}<asset asset_id="a"/></host>'
            f'<port>{port}</port><nvt oid="{oid}"><type>nvt</type><name>{escape(name)}</name>'
            f"<family>{escape(family)}</family><cvss_base>{severity}</cvss_base>"
            f"<tags>cvss_base_vector=AV:N/AC:L/Au:N/C:P/I:P/A:P|summary={escape(name)}</tags>"
            f"<refs>{refs}</refs></nvt><severity>{severity}</severity>"
            f"<qod><value>80</value><type>remote_banner</type></qod>"
            f"<description>{escape(description)}</description></result>")


def _openvas(*results: str):
    rows = [parse_result(ET.fromstring(r)) for r in results]
    found, issues = normalize_openvas({"results": rows}, provenance=_prov("openvas"))
    assert not [i for i in issues if i.kind.startswith("malformed")]
    return found


def _version_check(fixed, cves, severity, *, n, port="80/tcp", installed="2.4.25", host=DVWA, product="Apache"):
    name = (f"Apache HTTP Server < {fixed} Multiple Vulnerabilities - Linux" if product == "Apache"
            else f"PHP < {fixed} Multiple Vulnerabilities - Linux")
    return _gmp_result(
        name, oid=f"1.3.6.1.4.1.25623.1.0.9{n:05d}", family="Web application abuses" if product == "Apache" else
        "Web application abuses", severity=severity, port=port, cves=cves, host=host, n=n,
        description=f"Installed version: {installed}\nFixed version:     {fixed}\nInstallation\n"
                    f"path / port:       {port}")


APACHE_DETECTION = dict(oid="1.3.6.1.4.1.25623.1.0.117232", family="Product detection",
                        description="Detected Apache HTTP Server\n\nVersion:       2.4.25\nLocation:      80/tcp\n"
                                    "CPE:           cpe:/a:apache:http_server:2.4.25\n\nConcluded from version/"
                                    "product identification result:\nServer: Apache/2.4.25 (Debian)")
SERVER_TYPE = dict(oid="1.3.6.1.4.1.25623.1.0.10107", family="Web Servers",
                   description="The remote HTTP Server banner is:\n\nServer: Apache/2.4.25 (Debian)")
BANNER_ENUM = dict(oid="1.3.6.1.4.1.25623.1.0.108708", family="Web Servers",
                   description="It was possible to enumerate the following HTTP server banner(s):\n\nServer "
                               "banner | Enumeration technique\n---------------------------------\nServer: "
                               "Apache/2.4.25 (Debian) | Invalid HTTP 00.5 GET request (non-existent HTTP version)")
PHP_DETECTION = dict(oid="1.3.6.1.4.1.25623.1.0.171722", family="Product detection",
                     description="Detected PHP\n\nVersion:       7.0.30\nLocation:      80/tcp\nCPE:           "
                                 "cpe:/a:php:php:7.0.30")
EOL = dict(oid="1.3.6.1.4.1.25623.1.0.103674", family="General", severity=10.0, port="general/tcp",
           description="The \"Debian GNU/Linux\" Operating System on the remote host has reached the end "
                       "of life.\n\nCPE:               cpe:/o:debian:debian_linux:9\nInstalled version,\n"
                       "build or SP:       9\nEOL date:          2022-06-30")
SSH_OID = "1.3.6.1.4.1.25623.1.0.900222"


def _dvwa_openvas():
    return _openvas(
        _gmp_result("Apache HTTP Server Detection Consolidation", n=1, **APACHE_DETECTION),
        _gmp_result("HTTP Server type and version", n=2, **SERVER_TYPE),
        _gmp_result("HTTP Server Banner Enumeration", n=3, **BANNER_ENUM),
        _gmp_result("PHP Detection Consolidation", n=4, **PHP_DETECTION),
        _gmp_result("Cleartext Transmission of Sensitive Information via HTTP", oid="1.3.6.1.4.1.25623.1.0.108440",
                    family="Web application abuses", severity=4.8, n=5,
                    description="The following input fields were identified (URL:input name):\n"
                                f"http://{DVWA}/login.php:password"),
        _gmp_result("OS End Of Life Detection", n=6, **EOL),
    )


def _titles(groups, findings):
    by_id = {f.finding_id: f for f in findings}
    return {g.title: sorted(f"{by_id[i].source_tool}: {by_id[i].title}" for i in g.member_ids) for g in groups}


# --- the rule file ----------------------------------------------------------------------

def test_the_bundled_rule_file_loads_with_its_version_and_sha256():
    raw = Path(DEFAULT_FINDING_MERGE_PATH).read_bytes()
    assert RULES.sha256 == hashlib.sha256(raw).hexdigest()
    assert RULES.version == json.loads(raw)["version"] == "3"
    assert RULES.file == "finding_merge.json"
    assert [r.id for r in RULES.rules] == ["same-product", "apache-httpd-outdated", "php-outdated"]
    same = RULES.rules[0]
    assert same.openvas_cpe_oids == ("1.3.6.1.4.1.25623.1.0.117232", "1.3.6.1.4.1.25623.1.0.171722")
    assert same.openvas_banner_oids == ("1.3.6.1.4.1.25623.1.0.10107", "1.3.6.1.4.1.25623.1.0.108708")
    assert same.openvas_cpe_port_from_location is True


def _write(tmp_path, data) -> str:
    path = tmp_path / "finding_merge.json"
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    return str(path)


def _valid() -> dict:
    return json.loads(Path(DEFAULT_FINDING_MERGE_PATH).read_text(encoding="utf-8"))


def test_a_missing_or_unreadable_rule_file_refuses_the_run(tmp_path):
    with pytest.raises(FindingMergeError, match="could not read the finding merge rules.*refusing to run"):
        load_finding_merge(str(tmp_path / "absent.json"))
    with pytest.raises(FindingMergeError, match="could not read.*refusing to run"):
        load_finding_merge(_write(tmp_path, "{not json"))


def _bad(change):
    data = _valid()
    change(data)
    return data


def _product(d, n=0):
    return d["rules"][0]["products"][n]


def _check(d):
    return d["rules"][1]["members"][0]


@pytest.mark.parametrize("change, message", [
    (lambda d: d.pop("version"), "expected exactly the keys"),
    (lambda d: d.update(extra=1), "expected exactly the keys"),
    (lambda d: d.update(version=""), "'version' must be a non-empty string"),
    (lambda d: d["rules"][0].update(kind="similar"), "has kind 'similar'"),
    (lambda d: d["rules"][0].update(category="bad"), "unknown category"),
    (lambda d: d["rules"][0].update(title="{version} only"), "must name {product}"),
    (lambda d: d["rules"][0].update(title="{product} {cvss}"), "must name {product}"),
    (lambda d: d["rules"][0].pop("description"), "is missing"),
    (lambda d: d["rules"][0].update(members=[]), "unknown key"),
    (lambda d: d["rules"][1].update(id="same-product"), "used twice"),
    (lambda d: d["rules"][0].update(openvas_cpe_oids=["Apache HTTP Server Detection Consolidation"]),
     "needs NVT OIDs"),
    (lambda d: d["rules"][0].update(openvas_banner_oids=["1.3.6.1.4.1.25623.1.0.117232"]),
     "in both openvas_cpe_oids and openvas_banner_oids"),
    (lambda d: d["rules"][0].update(openvas_cpe_port_from_location="yes"), "must be true or false"),
    (lambda d: d["rules"][0].update(openvas_cpe_port_from_location=1), "must be true or false"),
    (lambda d: d["rules"][0].update(openvas_cpe_oids=[]), "needs openvas_cpe_oids"),
    (lambda d: d["rules"][1].update(openvas_cpe_port_from_location=True), "unknown key"),
    (lambda d: _product(d).update(cpes=["cpe:/a:apache:http_server"]), "part:vendor:product"),
    (lambda d: _product(d, 1).update(cpes=["a:apache:http_server"]), "is in products"),
    (lambda d: _product(d, 1).update(nuclei_matchers=["apache"]), "is in products"),
    (lambda d: _product(d).update(banner_pattern="(unclosed"), "not a regular expression"),
    (lambda d: _product(d).update(surprise=True), "unknown key"),
    (lambda d: _check(d).update(source_tool="httpx"), "httpx's service findings are never merged"),
    (lambda d: _check(d).update(source_tool="nikto"), "has source_tool 'nikto'"),
    (lambda d: _check(d).update(template_ids=["x"]), "used only with source_tool 'nuclei'"),
    (lambda d: _check(d).update(version_pattern="Installed [0-9.]+"), "named group 'version'"),
    (lambda d: _check(d).update(anchor_cpes=["apache"]), "part:vendor:product"),
    (lambda d: d["rules"][1].update(members=[{"source_tool": "openvas", "version_pattern": "(?P<version>x)"}]),
     "would take every openvas finding"),
    (lambda d: d["rules"][1]["members"].append({"source_tool": "nuclei", "template_ids": ["x"],
                                                "version_pattern": "(?P<version>x)"}), "must name one source_tool"),
    (lambda d: _check(d).pop("version_pattern"), "every member needs a version_pattern"),
    (lambda d: _check(d).update(oids=["1.3.6.1.4.1.25623.1.0.117232"]), "is in rules 'same-product'"),
])
def test_an_invalid_rule_file_refuses_the_run(tmp_path, change, message):
    with pytest.raises(FindingMergeError, match=message) as err:
        load_finding_merge(_write(tmp_path, _bad(change)))
    assert "refusing to run" in str(err.value)


def test_an_invalid_rule_file_stops_op06d_run_before_anything_runs(tmp_path):
    bad = _write(tmp_path, _bad(lambda d: d["rules"][0].update(kind="similar")))
    with pytest.raises(FindingMergeError, match="refusing to run"):
        run_engagement(ROOT / "examples" / "engagement.yaml", tmp_path / "out", tools=[], non_interactive=True,
                       finding_merge_path=bad)
    assert not (tmp_path / "out").exists() or not any((tmp_path / "out").iterdir())


# --- within one tool ----------------------------------------------------------------------

def _apache_checks(host=DVWA, port="80/tcp", installed="2.4.25", start=1):
    """Overlapping Apache version checks for one installed version, as OpenVAS reports them."""
    specs = [("2.4.27", ["CVE-2017-3167", "CVE-2017-3169", "CVE-2017-7679"], 9.8),
             ("2.4.28", ["CVE-2017-9798"], 7.5),
             ("2.4.30", ["CVE-2017-15710", "CVE-2017-15715", "CVE-2018-1283", "CVE-2017-3169"], 8.1),
             ("2.4.34", ["CVE-2018-1333", "CVE-2018-8011"], 7.5),
             ("2.4.39", ["CVE-2019-0211", "CVE-2018-17199", "CVE-2017-15715"], 7.8),
             ("2.4.42", ["CVE-2020-1927"], 6.1)]
    return [_version_check(fixed, cves, sev, n=start + i, port=port, installed=installed, host=host)
            for i, (fixed, cves, sev) in enumerate(specs)]


def test_version_checks_of_one_product_and_version_on_one_port_become_one_outdated_finding():
    found = _openvas(*_apache_checks())
    [group] = merge_findings(found, RULES)
    assert group.rule_id == "apache-httpd-outdated" and group.kind == "version_check"
    assert group.title == "Outdated Apache HTTP Server 2.4.25"
    assert group.member_ids == tuple(sorted(f.finding_id for f in found))
    assert group.sources == ("openvas",)
    assert (group.ip, group.port, group.protocol) == (DVWA, 80, "tcp")
    assert group.severity == "critical" and group.cvss_score == 9.8
    assert group.cve == tuple(sorted({c for f in found for c in f.cve}))
    assert len(group.cve) == 12  # 14 listed; CVE-2017-3169 and CVE-2017-15715 appear twice
    assert group.versions == ("2.4.25",)
    assert group.rules_version == RULES.version


def test_the_merged_severity_is_the_highest_stored_one_never_a_new_score():
    found = _openvas(_version_check("2.4.28", ["CVE-1"], 5.0, n=1), _version_check("2.4.30", ["CVE-2"], 6.5, n=2))
    [group] = merge_findings(found, RULES)
    assert group.severity == "medium" and group.cvss_score == 6.5  # two mediums stay medium


def test_version_checks_for_two_installed_versions_hosts_or_ports_do_not_merge():
    found = _openvas(*_apache_checks(installed="2.4.25", start=1)[:2],
                     *_apache_checks(installed="2.4.29", start=10)[:2],
                     *_apache_checks(port="8080/tcp", start=20)[:2],
                     *_apache_checks(host=JUICE, start=30)[:2])
    groups = merge_findings(found, RULES)
    assert len(groups) == 4 and all(len(g.member_ids) == 2 for g in groups)
    assert {(g.ip, g.port, g.versions) for g in groups} == {
        (DVWA, 80, ("2.4.25",)), (DVWA, 80, ("2.4.29",)), (DVWA, 8080, ("2.4.25",)), (JUICE, 80, ("2.4.25",))}


def test_a_single_version_check_is_not_merged():
    assert merge_findings(_openvas(_version_check("2.4.27", ["CVE-1"], 9.8, n=1)), RULES) == []


def test_a_version_check_without_an_installed_version_stays_its_own():
    no_version = _gmp_result("Apache HTTP Server < 2.4.27 Multiple Vulnerabilities - Linux", oid="1.3.6.1.4.1.1",
                             family="Web application abuses", severity=9.8, n=9,
                             description="The version could not be read.")
    found = _openvas(no_version, *_apache_checks()[:2])
    [group] = merge_findings(found, RULES)
    assert len(group.member_ids) == 2
    assert found[0].finding_id not in group.member_ids


def test_a_version_check_whose_text_names_another_products_cpe_is_not_a_member():
    """The name pattern is anchored on the product CPE when the detection text names one."""
    other = _gmp_result("Apache HTTP Server < 2.4.30 Multiple Vulnerabilities - Linux", oid="1.3.6.1.4.1.2",
                        family="Web application abuses", severity=7.5, n=8,
                        description="Installed version: 2.4.25 Fixed version: 2.4.30 CPE: cpe:/a:apache:tomcat:9.0")
    anchored = _gmp_result("Apache HTTP Server < 2.4.34 Multiple Vulnerabilities - Linux", oid="1.3.6.1.4.1.3",
                           family="Web application abuses", severity=7.5, n=7,
                           description="Installed version: 2.4.25 Fixed version: 2.4.34 "
                                       "CPE: cpe:/a:apache:http_server:2.4.25")
    found = _openvas(other, anchored, *_apache_checks()[:1])
    [group] = merge_findings(found, RULES)
    by_oid = {f.evidence["oid"]: f.finding_id for f in found}
    assert by_oid["1.3.6.1.4.1.3"] in group.member_ids and by_oid["1.3.6.1.4.1.2"] not in group.member_ids


# --- OpenVAS by OID ---------------------------------------------------------------------

def test_openvas_detection_results_are_matched_by_oid_not_by_name():
    found = _openvas(_gmp_result("Apache HTTP Server Detection (renamed in a later feed)", n=1, **APACHE_DETECTION),
                     _gmp_result("HTTP Server type and version", n=2, **SERVER_TYPE),
                     _gmp_result("Apache HTTP Server Detection Consolidation", n=3,
                                 **{**APACHE_DETECTION, "oid": "1.3.6.1.4.1.25623.1.0.999999"}))
    [group] = merge_findings(found, RULES)
    by_oid = {f.evidence["oid"]: f.finding_id for f in found}
    assert set(group.member_ids) == {by_oid["1.3.6.1.4.1.25623.1.0.117232"], by_oid["1.3.6.1.4.1.25623.1.0.10107"]}
    assert group.cpe == "a:apache:http_server" and group.title == "Apache HTTP Server 2.4.25 detected"


def test_a_banner_result_joins_only_the_product_its_banner_names():
    nginx_banner = {**SERVER_TYPE, "description": "The remote HTTP Server banner is: Server: nginx/1.18.0"}
    unknown = {**BANNER_ENUM, "description": "Server: SomethingElse/3.1 | Invalid HTTP 00.5 GET request"}
    found = _openvas(_gmp_result("Apache HTTP Server Detection Consolidation", n=1, **APACHE_DETECTION),
                     _gmp_result("HTTP Server type and version", n=2, **nginx_banner),
                     _gmp_result("HTTP Server Banner Enumeration", n=3, **unknown))
    assert merge_findings(found, RULES) == []  # Apache has one member; the banners name nginx and nothing


# --- across tools -------------------------------------------------------------------------

def test_nmap_and_openvas_apache_on_one_port_merge_and_httpx_is_cited_not_merged():
    nmap, httpx = _nmap(port=8080), _httpx(port=8080, tech=("Apache HTTP Server:2.4.25", "Debian"))
    detection = _openvas(
        _gmp_result("Apache HTTP Server Detection Consolidation", n=1, port="8080/tcp",
                    **{**APACHE_DETECTION, "description": APACHE_DETECTION["description"].replace("80/tcp", "8080/tcp")}),
        _gmp_result("HTTP Server type and version", n=2, port="8080/tcp", **SERVER_TYPE))
    [group] = merge_findings([nmap, httpx, *detection], RULES)
    assert group.rule_id == "same-product" and group.kind == "same_product"
    assert group.title == "Apache HTTP Server 2.4.25 detected"
    assert group.sources == ("nmap", "openvas") and len(group.member_ids) == 3 and group.port == 8080
    assert httpx.finding_id not in group.member_ids
    assert group.also_seen == (("httpx", httpx.finding_id, "Apache HTTP Server:2.4.25"),)
    assert {v for _, v, _ in group.source_versions} == {"2.4.25"}


def test_nuclei_and_openvas_php_merge_and_the_httpx_service_finding_stays_its_own():
    httpx = _httpx()
    php = [_nuclei("php-detect"), _nuclei("tech-detect", "php"), httpx,
           *_openvas(_gmp_result("PHP Detection Consolidation", n=4, **PHP_DETECTION))]
    [group] = merge_findings(php, RULES)
    assert group.title == "PHP 7.0.30 detected" and group.cpe == "a:php:php"
    assert group.sources == ("nuclei", "openvas") and len(group.member_ids) == 3
    assert group.port == 80  # nuclei stores no port: its result URL gives 80
    assert httpx.finding_id not in group.member_ids
    assert group.also_seen == (("httpx", httpx.finding_id, "PHP"),)


def test_httpx_is_cited_on_every_product_it_names_and_the_result_does_not_depend_on_rule_order():
    """httpx names Apache and PHP: both merged findings cite it, it joins neither,
    and reversing the rule order gives the same groups."""
    httpx = _httpx()
    findings = [_nmap(), httpx, *_openvas(_gmp_result("HTTP Server type and version", n=2, **SERVER_TYPE)),
                _nuclei("php-detect"), _nuclei("tech-detect", "php")]
    groups = merge_findings(findings, RULES)
    assert sorted((g.product, g.also_seen) for g in groups) == [
        ("Apache HTTP Server", (("httpx", httpx.finding_id, "Apache HTTP Server:2.4.25"),)),
        ("PHP", (("httpx", httpx.finding_id, "PHP"),))]
    assert all(httpx.finding_id not in g.member_ids for g in groups)
    reversed_rules = dataclasses.replace(RULES, rules=tuple(reversed(RULES.rules)))
    assert merge_findings(findings, reversed_rules) == groups


def test_the_generic_cpe_rule_merges_nginx_across_nmap_openvas_and_nuclei_with_cpe_aliases():
    nmap = _nmap(port=8443, product="nginx", version="1.18.0", cpe="cpe:/a:igor_sysoev:nginx:1.18.0")
    banner = _openvas(_gmp_result("HTTP Server type and version", n=1, port="8443/tcp",
                                  **{**SERVER_TYPE, "description": "Server: nginx/1.18.0"}))
    nuclei = _nuclei("tech-detect", "nginx", url=f"https://{DVWA}:8443")
    [group] = merge_findings([nmap, *banner, nuclei], RULES)
    assert group.title == "nginx 1.18.0 detected" and group.cpe == "a:f5:nginx"
    assert group.sources == ("nmap", "nuclei", "openvas") and group.port == 8443


def _ssh_rules(tmp_path):
    """The bundled rules plus an OpenVAS detection OID that reports a CPE: the rule file is data."""
    data = _valid()
    data["rules"][0]["openvas_cpe_oids"].append(SSH_OID)
    return load_finding_merge(_write(tmp_path, data))


def test_the_generic_cpe_rule_merges_openssh_on_22_and_shows_each_sources_version(tmp_path):
    rules = _ssh_rules(tmp_path)
    nmap = _nmap(port=22, name="ssh", product="OpenSSH", version="7.4p1 Debian 10+deb9u7",
                 cpe=["cpe:/a:openbsd:openssh:7.4p1", "cpe:/o:linux:linux_kernel"])
    openvas = _openvas(_gmp_result("SSH Server Detection Consolidation", oid=SSH_OID,
                                   family="Product detection", port="22/tcp", n=1,
                                   description="Detected OpenSSH Version: 7.9p1 Location: 22/tcp "
                                               "CPE: cpe:/a:openbsd:openssh:7.9p1"))
    nuclei = _nuclei("openssh-detect", url=f"{DVWA}:22")
    [group] = merge_findings([nmap, *openvas, nuclei], rules)
    assert group.product == "OpenSSH" and group.port == 22 and group.sources == ("nmap", "nuclei", "openvas")
    assert group.versions == ("7.4p1", "7.9p1")
    assert group.title == "OpenSSH detected"  # the versions differ: neither is chosen
    assert sorted((t, v) for t, v, _ in group.source_versions) == [("nmap", "7.4p1"), ("openvas", "7.9p1")]


def test_a_product_without_a_table_entry_merges_on_its_cpe(tmp_path):
    rules = _ssh_rules(tmp_path)
    nmap = _nmap(port=3306, name="mysql", product="MySQL", version="5.7.30", cpe="cpe:/a:mysql:mysql:5.7.30")
    openvas = _openvas(_gmp_result("MySQL Detection", oid=SSH_OID, family="Product detection",
                                   port="3306/tcp", n=1, description="CPE: cpe:/a:mysql:mysql:5.7.30"))
    [group] = merge_findings([nmap, *openvas], rules)
    assert group.cpe == "a:mysql:mysql" and group.title == "mysql mysql 5.7.30 detected"


def test_host_level_results_merge_by_host_and_never_with_a_port(tmp_path):
    rules = _ssh_rules(tmp_path)
    general = dict(family="Product detection", port="general/tcp", description="CPE: cpe:/o:debian:debian_linux:9")
    found = _openvas(_gmp_result("A", oid=SSH_OID, n=1, **general),
                     _gmp_result("B", oid="1.3.6.1.4.1.25623.1.0.117232", n=2, **general),
                     _gmp_result("C", oid=SSH_OID, n=3, host=JUICE, **general))
    nmap = _nmap(port=80, cpe="cpe:/o:debian:debian_linux:9")
    [group] = merge_findings([*found, nmap], rules)
    assert group.port is None and group.ip == DVWA and len(group.member_ids) == 2
    assert nmap.finding_id not in group.member_ids


def test_the_dvwa_openvas_run_merges_apache_and_php_and_keeps_the_rest():
    """The DVWA OpenVAS lab run: the nmap port finding is rated (served over HTTP
    without TLS) and stays; httpx stays and is cited; OS end of life and cleartext stay."""
    nmap, httpx = _nmap(rated=True), _httpx()
    everything = [nmap, httpx, _nuclei("php-detect"), _nuclei("tech-detect", "php"), *_dvwa_openvas()]
    groups = merge_findings(everything, RULES)
    assert _titles(groups, everything) == {
        "Apache HTTP Server 2.4.25 detected": [
            "openvas: Apache HTTP Server Detection Consolidation", "openvas: HTTP Server Banner Enumeration",
            "openvas: HTTP Server type and version"],
        "PHP 7.0.30 detected": ["nuclei: php-detect", "nuclei: tech-detect", "openvas: PHP Detection Consolidation"],
    }
    assert all(g.also_seen[0][:2] == ("httpx", httpx.finding_id) for g in groups)
    merged = {i for g in groups for i in g.member_ids}
    kept = sorted(f.title for f in everything if f.finding_id not in merged)
    assert kept == ["Cleartext Transmission of Sensitive Information via HTTP", "HTTP 302 on 80/tcp",
                    "OS End Of Life Detection", "Open 80/tcp"]


def test_the_quick_start_merges_only_nucleis_two_php_findings():
    """The recorded quick start (DVWA part): nmap is rated, httpx stays; nuclei's two PHP findings merge."""
    httpx = _httpx()
    found = [_nmap(rated=True), httpx, _nuclei("php-detect"), _nuclei("tech-detect", "php")]
    [group] = merge_findings(found, RULES)
    assert group.title == "PHP detected" and group.sources == ("nuclei",) and len(group.member_ids) == 2
    assert group.also_seen == (("httpx", httpx.finding_id, "PHP"),)


# --- an OpenVAS detection result without a port joins by its Location ---------------------

APACHE_CONSOLIDATION_TEXT = ("Detected Apache HTTP Server Version: 2.4.25 Location: 80/tcp CPE: "
                             "cpe:/a:apache:http_server:2.4.25 Concluded from version/product identification "
                             "result: Server: Apache/2.4.25 (Debian)")
PHP_CONSOLIDATION_TEXT = ("Detected PHP Version: unknown Location: 80/tcp CPE: cpe:/a:php:php Concluded from "
                          "version/product identification result: X-Powered-By: PHP")


def _consolidation(product="PHP", *, location="Location: 80/tcp", port="general/tcp", n=20, host=DVWA):
    """A Detection Consolidation result as the recorded DVWA OpenVAS run stores it: gvmd's general/tcp."""
    spec = APACHE_DETECTION if product == "Apache" else PHP_DETECTION
    text = APACHE_CONSOLIDATION_TEXT if product == "Apache" else PHP_CONSOLIDATION_TEXT
    [found] = _openvas(_gmp_result(f"{product} Detection Consolidation", n=n, port=port, host=host,
                                   **{**spec, "description": text.replace("Location: 80/tcp", location)}))
    return found


def _banners():
    return _openvas(_gmp_result("HTTP Server type and version", n=2, **SERVER_TYPE),
                    _gmp_result("HTTP Server Banner Enumeration", n=3, **BANNER_ENUM))


def _lab_openvas_dvwa():
    """The recorded DVWA OpenVAS lab run's product findings on port 80, with the rated nmap port finding."""
    return [_nmap(rated=True), _httpx(), _nuclei("php-detect"), _nuclei("tech-detect", "php"), *_banners(),
            _consolidation("Apache", n=1), _consolidation("PHP", n=4)]


def test_a_portless_consolidation_joins_the_port_group_its_location_names():
    found = _lab_openvas_dvwa()
    by_title = {f.title: f for f in found}
    apache, php = merge_findings(found, RULES)
    assert _titles([apache, php], found) == {
        "Apache HTTP Server 2.4.25 detected": ["openvas: Apache Detection Consolidation",
                                               "openvas: HTTP Server Banner Enumeration",
                                               "openvas: HTTP Server type and version"],
        "PHP detected": ["nuclei: php-detect", "nuclei: tech-detect", "openvas: PHP Detection Consolidation"]}
    for group in (apache, php):
        assert (group.ip, group.port, group.protocol) == (DVWA, 80, "tcp")
    assert php.sources == ("nuclei", "openvas") and php.severity == "info"
    assert php.also_seen == (("httpx", by_title["HTTP 302 on 80/tcp"].finding_id, "PHP"),)
    assert apache.also_seen == (("httpx", by_title["HTTP 302 on 80/tcp"].finding_id, "Apache HTTP Server:2.4.25"),)
    assert ("openvas", "2.4.25", by_title["Apache Detection Consolidation"].finding_id) in apache.source_versions
    assert by_title["Open 80/tcp"].finding_id not in apache.member_ids  # rated: its own issue
    assert by_title["PHP Detection Consolidation"].asset.port is None  # the finding itself keeps no port


@pytest.mark.parametrize("location", [
    "",  # no Location
    "Location: 80/tcp Location: 443/tcp",  # two
    "Location: 0/tcp", "Location: 65536/tcp", "Location: 80/sctp", "Location: http/tcp", "Location: /",
    "Location: 80",
])
def test_a_portless_consolidation_without_one_clean_location_stays_host_level(location):
    php = _consolidation("PHP", location=location)
    nuclei = [_nuclei("php-detect"), _nuclei("tech-detect", "php")]
    [group] = merge_findings([*nuclei, php], RULES)
    assert group.member_ids == tuple(sorted(f.finding_id for f in nuclei))


def test_a_udp_location_does_not_join_a_tcp_port_group():
    nuclei = [_nuclei("php-detect"), _nuclei("tech-detect", "php")]
    [group] = merge_findings([*nuclei, _consolidation("PHP", location="Location: 80/udp")], RULES)
    assert group.member_ids == tuple(sorted(f.finding_id for f in nuclei)) and group.protocol == "tcp"


def test_a_result_with_its_own_port_never_uses_its_location():
    nuclei = [_nuclei("php-detect"), _nuclei("tech-detect", "php")]
    own = _consolidation("PHP", port="8080/tcp")  # its text still says Location: 80/tcp
    [group] = merge_findings([*nuclei, own], RULES)
    assert own.finding_id not in group.member_ids and group.port == 80


def test_location_keying_is_off_when_the_rule_does_not_set_it(tmp_path):
    rules = load_finding_merge(_write(tmp_path, _bad(lambda d: d["rules"][0].pop("openvas_cpe_port_from_location"))))
    assert rules.rules[0].openvas_cpe_port_from_location is False
    nuclei = [_nuclei("php-detect"), _nuclei("tech-detect", "php")]
    [group] = merge_findings([*nuclei, _consolidation("PHP")], rules)
    assert group.member_ids == tuple(sorted(f.finding_id for f in nuclei))


def test_location_keying_gives_the_same_groups_in_any_order():
    first = merge_findings(_lab_openvas_dvwa(), RULES)
    for seed in range(5):
        shuffled = _lab_openvas_dvwa()
        random.Random(seed).shuffle(shuffled)
        assert merge_findings(shuffled, RULES) == first


def test_a_finding_the_severity_mapping_rated_is_never_merged():
    rated = _nmap(rated=True)
    assert merge_findings([rated, *_openvas(_gmp_result("Apache HTTP Server Detection Consolidation", n=1,
                                                        **APACHE_DETECTION))], RULES) == []


def test_findings_on_two_hosts_or_two_ports_do_not_merge():
    found = [_nmap(port=8080), _nmap(ip=JUICE, port=8081), _nuclei("apache-detect", url=f"http://{DVWA}:8082"),
             *_openvas(_gmp_result("Apache HTTP Server Detection Consolidation", n=1, port="8083/tcp",
                                   **APACHE_DETECTION))]
    assert merge_findings(found, RULES) == []


def test_merges_never_join_two_rules_and_findings_without_a_rule_stay():
    ffuf = tool_finding("ffuf", Category.EXPOSURE, "Path /config/ (200)", Severity.INFO,
                        Asset(ip=DVWA, port=80, protocol="tcp"), None, {"url": f"http://{DVWA}/config/"},
                        _prov("ffuf"), key="/config/")
    detection = _openvas(_gmp_result("Apache HTTP Server Detection Consolidation", n=1, **APACHE_DETECTION))
    checks = _openvas(*_apache_checks()[:2])
    eol = _openvas(_gmp_result("OS End Of Life Detection", n=6, **EOL))
    [group] = merge_findings([ffuf, *detection, *checks, *eol], RULES)
    assert group.rule_id == "apache-httpd-outdated"  # the detection is another issue class: alone, not merged
    assert {ffuf.finding_id, detection[0].finding_id, eol[0].finding_id}.isdisjoint(group.member_ids)


def test_a_finding_two_rules_could_take_stays_its_own_whatever_the_rule_order(tmp_path):
    data = _valid()
    data["rules"].append({"id": "apache-detections", "kind": "version_check", "product": "Apache",
                          "category": "technology", "title": "{product}{version}", "description": "d",
                          "members": [{"source_tool": "openvas", "title_pattern": "^Apache HTTP Server Detection",
                                       "version_pattern": "Version:\\s*(?P<version>[0-9.]+)"}]})
    rules = load_finding_merge(_write(tmp_path, data))
    found = _openvas(_gmp_result("Apache HTTP Server Detection Consolidation", n=1, **APACHE_DETECTION),
                     _gmp_result("Apache HTTP Server Detection Consolidation", n=2,
                                 **{**APACHE_DETECTION, "oid": "1.3.6.1.4.1.5"}),
                     _gmp_result("HTTP Server type and version", n=3, **SERVER_TYPE))
    groups = merge_findings(found, rules)
    assert merge_findings(found, dataclasses.replace(rules, rules=tuple(reversed(rules.rules)))) == groups
    assert found[0].finding_id not in {i for g in groups for i in g.member_ids}  # both rules could take it


# --- determinism ------------------------------------------------------------------------

def _everything():
    return [_nmap(rated=True), _httpx(), _nuclei("php-detect"), _nuclei("tech-detect", "php"), *_dvwa_openvas(),
            *_openvas(*_apache_checks()), *_openvas(*_apache_checks(host=JUICE, start=50))]


def test_the_same_findings_in_any_order_give_the_same_groups_ids_and_order():
    first = merge_findings(_everything(), RULES)
    for seed in range(5):
        shuffled = _everything()
        random.Random(seed).shuffle(shuffled)
        assert merge_findings(shuffled, RULES) == first
    assert [(g.ip, g.port, g.rule_id) for g in first] == [
        (JUICE, 80, "apache-httpd-outdated"), (DVWA, 80, "apache-httpd-outdated"),
        (DVWA, 80, "same-product"), (DVWA, 80, "same-product")]
    assert {g.product for g in first[2:]} == {"Apache HTTP Server", "PHP"}


def test_the_merged_id_is_derived_from_the_rule_and_the_members():
    [group] = merge_findings(_openvas(*_apache_checks()), RULES)
    expected = hashlib.sha256("\x1f".join(("merge", group.rule_id, *group.member_ids)).encode()).hexdigest()[:16]
    assert group.merged_id == expected
    [fewer] = merge_findings(_openvas(*_apache_checks()[:3]), RULES)
    assert fewer.merged_id != group.merged_id


# --- closing a run: store, audit, report ---------------------------------------------------

def _store_run(tmp_path, findings):
    from op06d.audit import AuditLog
    log = AuditLog.for_engagement(ENG, tmp_path / "audit")
    store = EvidenceStore(tmp_path / "evidence.db")
    run_id = store.start_run(ENG, audit_log_path=log.path, tool_versions={"nmap": "7.93"})
    for tool in sorted({f.source_tool for f in findings}):
        action = ToolAction(tool, DVWA, {})
        result = ExecutionResult(action, Outcome.EXECUTED, GateDecision(DVWA, True, "ok", ALLOWED, (DVWA,)), True,
                                 "<raw/>", None, "ok", True, None, Risk.ACTIVE_RECON)
        action_id = store.record_action(run_id, result, iteration=1)
        mine = [f for f in findings if f.source_tool == tool]
        store.record_findings(run_id, action_id, NormalizedResult(findings=mine, provenance=mine[0].provenance))
    return store, run_id, log


def test_closing_a_run_stores_the_groups_keeps_the_findings_and_audits_the_merge(tmp_path):
    findings = _everything()
    store, run_id, log = _store_run(tmp_path, findings)
    before = [r.model_dump() for r in store.list_findings(run_id)]
    closed = close_run(store, run_id, log=log, severity_mapping=load_severity_mapping(), status="completed",
                       out_dir=tmp_path / "out", merge_rules=RULES)

    assert [r.model_dump() for r in store.list_findings(run_id)] == before  # originals unchanged
    merges = store.get_merges(run_id)
    assert merges["rules"] == {"file": "finding_merge.json", "version": "3", "sha256": RULES.sha256}
    expected = [g.as_dict() for g in merge_findings(store.list_findings(run_id), RULES)]
    assert merges["groups"] == expected and len(expected) == 4

    entries = read_log(log.path)  # verifies the hash chain
    [entry] = [e for e in entries if e.event == EVENT_FINDINGS_MERGED]
    assert entry.parameters["rules"]["sha256"] == RULES.sha256
    assert entry.parameters["tool_findings"] == len(findings) == 22
    assert entry.parameters["reported_findings"] == 22 - sum(len(g["member_ids"]) for g in expected) + 4 == 8
    assert [g["merged_id"] for g in entry.parameters["groups"]] == [g["merged_id"] for g in expected]
    assert entry.reason.startswith("22 findings from the tools, reported as 8")
    assert entries[-1].event == EVENT_FINDINGS_MERGED  # written before the log hash was taken
    assert store.get_run(run_id).audit_log_sha256 == hashlib.sha256(Path(log.path).read_bytes()).hexdigest()
    assert sum(closed.severity_counts.values()) == 8


def test_the_report_counts_merged_findings_and_lists_their_members(tmp_path):
    store, run_id, log = _store_run(tmp_path, _everything())
    close_run(store, run_id, log=log, severity_mapping=load_severity_mapping(), status="completed",
              out_dir=tmp_path / "out", merge_rules=RULES)
    report = build_report(store.reconstruct_run(run_id))

    s = report.executive_summary
    assert s.total_findings == 8 and s.tool_findings == 22
    assert "22 findings from the tools, reported as 8" in s.headline
    counts = {c.severity: c.count for c in s.severity_counts}
    assert counts == {"critical": 3, "high": 0, "medium": 1, "low": 1, "info": 3}
    assert report.findings.total == 8 and report.findings.tool_findings == 22

    views = [f for g in report.findings.groups for f in g.findings]
    outdated = [v for v in views if v.title == "Outdated Apache HTTP Server 2.4.25"]
    assert len(outdated) == 2 and all(len(v.members) == 6 and v.sources == ["openvas"] for v in outdated)
    [apache] = [v for v in views if v.title == "Apache HTTP Server 2.4.25 detected"]
    assert apache.sources == ["openvas"] and len(apache.members) == 3
    assert ("Underlying findings", "3 underlying findings") in apache.details
    assert ("Versions reported", "openvas 2.4.25") in apache.details
    [(label, cited)] = [d for d in apache.details if d[0].startswith("Also seen")]
    assert label == "Also seen by httpx" and cited.startswith("Apache HTTP Server:2.4.25 (finding ")
    assert {m.version for m in apache.members} == {"2.4.25"}
    assert {v.title for v in views if not v.members} == {
        "Served over HTTP without TLS: Open 80/tcp - HTTP (Apache httpd 2.4.25)", "HTTP 302 on 80/tcp",
        "Cleartext Transmission of Sensitive Information via HTTP", "OS End Of Life Detection"}
    m = report.methodology.merge_note
    assert f"finding_merge.json version 3 (SHA-256 {RULES.sha256})" in m
    assert "22 findings from the tools are reported as 8" in m

    html = render_html(report)
    assert html.count('<details class="members">') == 4
    assert "3 underlying findings</summary>" in html and "(from 22 tool findings)" in html
    assert "<th>Version</th>" in html and "Also seen by httpx" in html
    assert render_html(report, expanded=True).count('<details class="members" open>') == 4
    md = render_markdown(report)
    assert "## Appendix: merged findings" in md
    assert md.count(f"| `{apache.finding_id}` ") == 3
    assert "Total findings: 8 (from 22 tool findings)" in md
    assert render_markdown(build_report(store.reconstruct_run(run_id))) == md


def test_a_run_with_nothing_to_merge_reads_as_before(tmp_path):
    store, run_id, log = _store_run(tmp_path, [_nmap(rated=True), _httpx(tech=("Debian",))])
    close_run(store, run_id, log=log, severity_mapping=load_severity_mapping(), status="completed",
              out_dir=tmp_path / "out", merge_rules=RULES)
    report = build_report(store.reconstruct_run(run_id))
    assert report.executive_summary.total_findings == 2 and report.executive_summary.tool_findings is None
    assert "from the tools" not in report.executive_summary.headline
    assert "found none to merge" in report.methodology.merge_note
    assert "Appendix: merged findings" not in render_markdown(report)
    [entry] = [e for e in read_log(log.path) if e.event == EVENT_FINDINGS_MERGED]
    assert entry.parameters["groups"] == [] and entry.parameters["reported_findings"] == 2


def test_a_store_without_merge_groups_is_reported_finding_by_finding(tmp_path):
    store, run_id, _ = _store_run(tmp_path, _everything())
    report = build_report(store.reconstruct_run(run_id))
    assert report.executive_summary.total_findings == 22 and report.methodology.merge_note == ""
