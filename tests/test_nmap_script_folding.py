# SPDX-License-Identifier: AGPL-3.0-or-later
"""nmap script output is detail on the finding it describes, never a finding
of its own: port scripts on that port's open-port finding, a host's scripts on
one "Host details (nmap)" finding per host. Script output for a port with no
open-port finding becomes a Limitations entry."""

from __future__ import annotations

from pathlib import Path

from op06d.engagement import load_engagement
from op06d.evidence import EvidenceStore
from op06d.gate import ALLOWED, GateDecision
from op06d.nmap_tool import MAX_SCRIPTS_PER_PORT, parse_nmap_xml
from op06d.normalize import (
    Asset, Category, Finding, NormalizedResult, Provenance, Severity, normalize_nmap,
)
from op06d.report import build_report, render_markdown
from op06d.report_render import render_html
from op06d.tools import ExecutionResult, Outcome, Risk, ToolAction

REPO = Path(__file__).parent.parent
ENG = load_engagement(REPO / "examples" / "engagement.yaml")
PROV = Provenance(engagement=ENG.engagement, scanner="nmap")
IP = "203.0.113.30"
NO_TITLE = "Site doesn't have a title (text/plain; charset=utf-8)."
HTTP_TITLE = f'<script id="http-title" output="{NO_TITLE.replace(chr(39), "&apos;")}"/>'
SERVICE = '<service name="http" product="nginx" version="1.18.0" method="probed" conf="10"/>'


def _xml(port_scripts: str = "", host_scripts: str = "", *, ip: str = IP, state: str = "open",
         port: int = 80) -> str:
    hostscript = f"<hostscript>{host_scripts}</hostscript>" if host_scripts else ""
    return (
        '<?xml version="1.0"?><nmaprun scanner="nmap" version="7.93">'
        f'<host><status state="up" reason="echo-reply"/><address addr="{ip}" addrtype="ipv4"/>'
        f'<ports><port protocol="tcp" portid="{port}"><state state="{state}" reason="syn-ack"/>'
        f'{SERVICE}{port_scripts}</port></ports>{hostscript}</host></nmaprun>'
    )


def _normalize(xml: str, in_scope=None):
    return normalize_nmap(parse_nmap_xml(xml), provenance=PROV, in_scope=in_scope)


def _report(tmp_path, findings, issues=()):
    with EvidenceStore.open(tmp_path / "evidence.db") as store:
        run_id = store.start_run(ENG, tool_versions={"nmap": "7.93"})
        result = ExecutionResult(ToolAction("nmap", IP, {"profile": "service"}), Outcome.EXECUTED,
                                 GateDecision(IP, True, "ok", ALLOWED), True, "<xml/>", None, "ok",
                                 True, None, Risk.ACTIVE_RECON)
        action_id = store.record_action(run_id, result, iteration=1)
        store.record_findings(run_id, action_id,
                              NormalizedResult(findings=findings, issues=list(issues), provenance=PROV))
        store.finish_run(run_id, status="completed")
        return build_report(store.reconstruct_run(run_id))


def _views(report):
    return [f for g in report.findings.groups for f in g.findings]


# --- port scripts -------------------------------------------------------------------

def test_http_title_is_a_line_on_the_port_finding_not_a_finding(tmp_path):
    findings, issues = _normalize(_xml(HTTP_TITLE))
    assert issues == []
    [port] = findings
    assert port.title == "Open 80/tcp - HTTP (nginx 1.18.0)"
    assert port.evidence["scripts"] == [{"id": "http-title", "output": NO_TITLE}]
    report = _report(tmp_path, findings)
    [view] = _views(report)
    assert ("HTTP title", NO_TITLE) in view.details and "scripts" not in view.evidence
    markdown, html = render_markdown(report), render_html(report)
    assert f"- **HTTP title:** {NO_TITLE}" in markdown
    assert "HTTP title" in html and "Site doesn&#x27;t have a title" in html
    assert "nmap script http-title" not in markdown and report.findings.total == 1


def test_several_scripts_are_labelled_lines_in_order(tmp_path):
    scripts = (HTTP_TITLE
               + '<script id="http-server-header" output="nginx/1.18.0"/>'
               + '<script id="ssl-cert" output="Subject: commonName=www.example.com&#xa;  Issuer: commonName=CA&#xa;"/>'
               + '<script id="http-security-headers" output=""/>')
    findings, _ = _normalize(_xml(scripts))
    [view] = _views(_report(tmp_path, findings))
    assert view.details[-4:] == [
        ("HTTP title", NO_TITLE),
        ("nmap script http-server-header", "nginx/1.18.0"),
        ("nmap script ssl-cert", "Subject: commonName=www.example.com; Issuer: commonName=CA"),
        ("nmap script http-security-headers", "(no output)"),
    ]
    assert view.details[0] == ("Product", "nginx 1.18.0")  # the service lines come first


def test_the_per_port_script_cap_and_output_clipping_still_apply():
    many = "".join(f'<script id="s{i}" output="{"x" * 5000}"/>' for i in range(MAX_SCRIPTS_PER_PORT + 5))
    [port], _ = _normalize(_xml(many))
    assert len(port.evidence["scripts"]) == MAX_SCRIPTS_PER_PORT
    assert all(len(s["output"]) < 5000 for s in port.evidence["scripts"])


def test_scripts_do_not_change_the_port_finding_id():
    [bare], _ = _normalize(_xml())
    [with_scripts], _ = _normalize(_xml(HTTP_TITLE + '<script id="http-server-header" output="nginx"/>'))
    assert bare.finding_id == with_scripts.finding_id and bare.title == with_scripts.title


def test_script_output_on_a_port_that_is_not_open_is_a_limitation(tmp_path):
    findings, issues = _normalize(_xml(HTTP_TITLE, state="filtered"))
    assert findings == []
    [issue] = issues
    assert issue.kind == "nmap_script_without_open_port"
    assert issue.detail == (f"nmap script output for {IP}:80/tcp (port state 'filtered') has no open-port "
                            f"finding to attach to: HTTP title: {NO_TITLE}")
    assert issue.raw["scripts"] == [{"id": "http-title", "output": NO_TITLE}]
    markdown = render_markdown(_report(tmp_path, findings, issues))
    assert "**nmap_script_without_open_port:**" in markdown and NO_TITLE in markdown


# --- host scripts -------------------------------------------------------------------------

def test_a_hosts_scripts_are_one_host_details_finding(tmp_path):
    host = '<script id="smb-os-discovery" output="OS: Windows"/><script id="clock-skew" output="0s"/>'
    findings, issues = _normalize(_xml(host_scripts=host))
    assert issues == []
    [details] = [f for f in findings if not f.title.startswith("Open ")]
    assert (details.title, details.category, details.severity) == (
        "Host details (nmap)", Category.SCRIPT_OUTPUT, Severity.INFO)
    assert details.asset.port is None and details.asset.ip == IP
    [view] = [v for v in _views(_report(tmp_path, findings)) if v.title == "Host details (nmap)"]
    assert view.details == [("nmap script smb-os-discovery", "OS: Windows"), ("nmap script clock-skew", "0s")]


def test_the_host_details_id_keys_on_the_host_only():
    def host_id(scripts: str, ip: str = IP) -> str:
        findings, _ = _normalize(_xml(host_scripts=scripts, ip=ip))
        return next(f.finding_id for f in findings if f.title == "Host details (nmap)")

    one = host_id('<script id="clock-skew" output="0s"/>')
    assert one == host_id('<script id="smb-os-discovery" output="OS: Windows"/><script id="clock-skew" output="9s"/>')
    assert one != host_id('<script id="clock-skew" output="0s"/>', ip="203.0.113.31")


# --- redirects are unchanged ----------------------------------------------------------------

def test_a_cross_host_redirect_still_yields_its_finding():
    redirect = ('<script id="http-title" output="Did not follow redirect to http://other.example/">'
                '<elem key="redirect_url">http://other.example/</elem></script>')
    findings, issues = _normalize(_xml(redirect), in_scope=lambda host: False)
    assert [f for f in findings if "http-redirect" in f.tags]
    assert [i.kind for i in issues] == ["redirect_target_not_assessed"]
    [port] = [f for f in findings if f.title.startswith("Open ")]
    assert port.evidence["scripts"][0]["id"] == "http-title"


def test_a_same_host_redirect_still_yields_redirect_not_followed():
    redirect = ('<script id="http-title" output="Did not follow redirect to /login.php">'
                '<elem key="redirect_url">/login.php</elem></script>')
    findings, issues = _normalize(_xml(redirect))
    assert len(findings) == 1 and [i.kind for i in issues] == ["redirect_not_followed"]


# --- old stores -------------------------------------------------------------------------------

def test_an_old_standalone_script_finding_renders_as_stored(tmp_path):
    old = Finding(finding_id="0123456789abcdef", source_tool="nmap", category=Category.SCRIPT_OUTPUT,
                  title="nmap script http-title", severity=Severity.INFO,
                  asset=Asset(hostname=None, ip=IP, port=80, protocol="tcp", scheme=None),
                  evidence={"output": NO_TITLE}, provenance=PROV)
    [view] = _views(_report(tmp_path, [old]))
    assert (view.title, view.details, view.evidence) == ("nmap script http-title", [], {"output": NO_TITLE})
