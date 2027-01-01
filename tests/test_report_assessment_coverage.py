# SPDX-License-Identifier: AGPL-3.0-or-later
"""The report states what was assessed (Assessment coverage), the empty
Limitations sentence stops implying full coverage, a host skipped at
--host-timeout is listed once with a remedy that fits the planner, and a
same-host HTTP redirect is noted (op06d.report, op06d.normalize)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from op06d import cli
from op06d.engagement import load_engagement
from op06d.evidence import EvidenceStore
from op06d.gate import ALLOWED, GateDecision
from op06d.nmap_tool import NmapTool
from op06d.normalize import Provenance, normalize_execution_result, normalize_nmap
from op06d.nuclei_tool import NucleiTool
from op06d.plugins.nmap import TIMEOUT_REMEDY_FIXED, TIMEOUT_REMEDY_LLM
from op06d.report import EMPTY_LIMITATIONS, NOT_PERFORMED, build_report, render_markdown
from op06d.report_render import render_html
from op06d.severity_mapping import load_severity_mapping
from op06d.tools import ExecutionResult, Outcome, ProcessResult, Risk, ToolAction

FIXTURES = Path(__file__).parent / "fixtures"
SERVICE_XML = (FIXTURES / "nmap_service_scan.xml").read_text(encoding="utf-8")  # host 203.0.113.5
TIMEOUT_XML = (FIXTURES / "nmap_host_timeout.xml").read_text(encoding="utf-8")  # host 192.0.2.10
CONNECT_XML = SERVICE_XML.replace('<scaninfo type="syn"', '<scaninfo type="connect"')
ENG = load_engagement(Path(__file__).parent.parent / "examples" / "engagement.yaml")
IP = "203.0.113.5"
HOST = "app.example.test"
STATS = '{"duration":"0:00:05","templates":"2820","total":"2537"}'
OLD_REMEDY = "Rerun with fewer ports (the 'quick' profile or a 'ports' list) or a higher max_rps."


# --- helpers ----------------------------------------------------------------------

def _nmap(xml: str) -> NmapTool:
    return NmapTool(5, runner=lambda argv, timeout, **kw: ProcessResult(0, xml.encode(), b""),
                    which=lambda n: "/usr/bin/nmap")


class _Nuclei:
    def __init__(self, stderr: str):
        self.stderr = stderr

    def __call__(self, argv, timeout, *, env=None):
        return ProcessResult(0, b"", self.stderr.encode())


def _nuclei(stderr: str = STATS) -> NucleiTool:
    return NucleiTool(20, runner=_Nuclei(stderr), which=lambda n: "/usr/bin/nuclei", isdir=lambda p: True,
                      template_dir="/opt/nuclei-templates", templates_pin="v10.5.1")


def _engagement(path: Path) -> Path:
    now = datetime.now(timezone.utc)
    path.write_text(yaml.safe_dump({
        "engagement": "coverage-test",
        "authorization": {"client": "Test", "signed_scope_ref": "SOW-1", "authorized_by": "t@example.com",
                          "window": [(now - timedelta(hours=1)).isoformat(),
                                     (now + timedelta(hours=1)).isoformat()]},
        "scope": {"in_scope": [HOST]},
        "intensity": {"max_rps": 20},
        "objective": "test",
    }), encoding="utf-8")
    return path


def _fixed_run(tmp_path: Path, *, nmap_xml: str = SERVICE_XML, stderr: str = STATS):
    """A fixed-planner run end to end (real wrappers, fake processes): nmap
    service and nuclei defaults on one hostname, as in the lab quick start."""
    summary = cli.run_engagement(
        _engagement(tmp_path / "engagement.yaml"), tmp_path / "out",
        tools=[_nmap(nmap_xml), _nuclei(stderr)], resolver=lambda h: [IP], non_interactive=True,
        notice=lambda line: None, run_now=True, tool_versions={"nmap": "7.93", "nuclei": "3.11.1"},
    )
    with EvidenceStore.open(summary.evidence_db_path) as store:
        return store.reconstruct_run(summary.run_id)


def _nmap_result(target: str, xml: str, params: dict | None = None) -> ExecutionResult:
    params = params or {"profile": "service"}
    out = _nmap(xml).run(target, params)
    outcome = Outcome.EXECUTED if out.status == "ok" else Outcome.TOOL_ERROR
    return ExecutionResult(ToolAction("nmap", target, params), outcome,
                           GateDecision(target, True, "ok", ALLOWED), True, out.raw, None,
                           out.status, True, out.findings, Risk.ACTIVE_RECON)


def _stored(tmp_path: Path, results, *, planner: dict | None = None):
    with EvidenceStore.open(tmp_path / "evidence.db") as store:
        run_id = store.start_run(ENG, tool_versions={"nmap": "7.93"})
        if planner:
            store.record_planner(run_id, planner)
        for n, result in enumerate(results, start=1):
            action_id = store.record_action(run_id, result, iteration=n)
            store.record_findings(run_id, action_id, normalize_execution_result(
                result, engagement=ENG.engagement, severity_mapping=load_severity_mapping()))
        store.finish_run(run_id, status="completed")
        return store.reconstruct_run(run_id)


def _coverage(report) -> dict[str, str]:
    return {e.tool: e.text for e in report.coverage.entries}


def _limitations(report) -> list[tuple[str, str]]:
    return [(i.kind, i.detail) for i in report.limitations.issues]


# --- Assessment coverage ------------------------------------------------------------

def test_fixed_planner_run_states_what_each_action_assessed(tmp_path):
    report = build_report(_fixed_run(tmp_path))
    c = report.coverage
    assert [(e.target, e.tool) for e in c.entries] == [(f"{HOST} ({IP})", "nmap"), (f"{HOST} ({IP})", "nuclei")]
    assert _coverage(report)["nmap"] == (
        "top 1000 TCP ports (service profile), service and version detection, the http-title "
        "script, SYN scan. TCP only: no UDP.")
    assert _coverage(report)["nuclei"] == (
        "templates v10.5.1, tags tech, detect, panel, exposure, misconfig, config, 2820 templates "
        "loaded. Templates tagged vuln and the other intrusive and exploit tags are excluded, so "
        "generic web checks tagged vuln (for example missing security headers) were not run. "
        "No HTTP(S) service confirmed by httpx was available to scan, so for web services nuclei tried only "
        "ports 80 and 443, and the few ports single templates name themselves; a web service on any other "
        "port was not scanned. HTTP redirects are not followed.")
    assert c.not_performed == list(NOT_PERFORMED)
    assert c.gaps_note == ""

    markdown = render_markdown(report)
    assert markdown.index("## Methodology") < markdown.index("## Assessment coverage") < markdown.index("## Findings")
    assert ("**Not performed:** exploitation, authenticated testing, application-logic testing, web "
            "content and directory discovery, TLS/SSL configuration review, UDP scanning.") in markdown
    html = render_html(report)
    assert html.index("<h2>Methodology") < html.index("<h2>Assessment coverage") < html.index("<h2>Findings")


def test_empty_limitations_show_the_new_sentence(tmp_path):
    report = build_report(_fixed_run(tmp_path))
    assert report.limitations.issues == []
    markdown, html = render_markdown(report), render_html(report)
    assert EMPTY_LIMITATIONS == ("No tool errors, normalization issues or off-target activity were "
                                 "recorded for this engagement. See Assessment coverage for what was "
                                 "and was not assessed.")
    assert EMPTY_LIMITATIONS in markdown and EMPTY_LIMITATIONS in html
    assert "coverage gaps were recorded" not in markdown + html


def test_an_nmap_only_run_lists_only_nmap(tmp_path):
    report = build_report(_stored(tmp_path, [_nmap_result(IP, SERVICE_XML, {"profile": "quick"})]))
    assert [e.tool for e in report.coverage.entries] == ["nmap"]
    assert _coverage(report)["nmap"].startswith("top 100 TCP ports (quick profile), SYN scan.")


def test_a_ports_list_is_stated(tmp_path):
    report = build_report(_stored(tmp_path, [_nmap_result(IP, SERVICE_XML, {"profile": "service", "ports": "22,80,8000-8010"})]))
    assert _coverage(report)["nmap"].startswith("13 listed TCP port(s) (22,80,8000-8010) (service profile)")


def test_a_zero_template_nuclei_run_says_so_and_keeps_its_limitation(tmp_path):
    report = build_report(_fixed_run(tmp_path, stderr='{"templates":"0"}'))
    assert "0 templates loaded" in _coverage(report)["nuclei"]
    assert "nuclei_low_template_coverage" in [k for k, _ in _limitations(report)]


def test_a_connect_scan_run_says_connect_scan(tmp_path):
    report = build_report(_fixed_run(tmp_path, nmap_xml=CONNECT_XML))
    assert "TCP connect scan (no raw-socket privileges). TCP only: no UDP." in _coverage(report)["nmap"]
    assert "SYN scan" not in _coverage(report)["nmap"]


def test_actions_that_lost_results_are_referenced_not_restated(tmp_path):
    report = build_report(_stored(tmp_path, [_nmap_result("192.0.2.10", TIMEOUT_XML),
                                             _nmap_result(IP, SERVICE_XML)]))
    assert [e.target for e in report.coverage.entries] == [IP]
    assert report.coverage.gaps_note == ("1 action(s) did not complete or did not run and are not covered "
                                         "above; the Executive Summary lists them.")
    assert report.executive_summary.coverage_gaps == [
        "port and service discovery (nmap) did not complete for 192.0.2.10 (host timeout)"]


def test_an_action_without_recorded_coverage_says_so(tmp_path):
    result = ExecutionResult(ToolAction("nuclei", IP, {}), Outcome.EXECUTED, GateDecision(IP, True, "ok", ALLOWED),
                             True, "", None, "ok", True, None, Risk.ACTIVE_RECON)
    report = build_report(_stored(tmp_path, [result]))
    assert _coverage(report)["nuclei"] == "what this action covered was not recorded."


def test_no_completed_action_says_nothing_was_assessed(tmp_path):
    report = build_report(_stored(tmp_path, []))
    assert report.coverage.entries == []
    assert "No action completed, so nothing was assessed." in render_markdown(report)


# --- one Limitations entry per skipped host ------------------------------------------

def test_host_timeout_and_its_nmap_degraded_render_as_one_entry(tmp_path):
    run = _stored(tmp_path, [_nmap_result("192.0.2.10", TIMEOUT_XML)])
    assert {"host_timeout", "nmap_degraded"} <= {i.kind for i in run.issues}  # the store keeps both
    report = build_report(run)
    [(kind, detail)] = _limitations(report)
    assert kind == "nmap_degraded"
    assert "192.0.2.10" in detail and "profile 'service'" in detail and "max_rps 5" in detail
    for text in (render_markdown(report), render_html(report)):
        assert "host_timeout:" not in text


def test_a_timed_out_host_and_another_degraded_host_render_both(tmp_path):
    report = build_report(_stored(tmp_path, [_nmap_result("192.0.2.10", TIMEOUT_XML),
                                             _nmap_result(IP, CONNECT_XML)]))
    degraded = [d for k, d in _limitations(report) if k == "nmap_degraded"]
    assert len(degraded) == 2
    assert any("192.0.2.10" in d and "--host-timeout" in d for d in degraded)
    assert any("TCP connect scan" in d for d in degraded)
    assert "host_timeout" not in [k for k, _ in _limitations(report)]


# --- the remedy fits the planner -------------------------------------------------------

def _timeout_detail(report) -> str:
    [detail] = [d for k, d in _limitations(report) if k == "nmap_degraded"]
    return detail


def test_fixed_planner_remedy_is_max_rps_and_the_network(tmp_path):
    detail = _timeout_detail(build_report(_stored(tmp_path, [_nmap_result("192.0.2.10", TIMEOUT_XML)])))
    assert detail.endswith("does not mean no ports are open. " + TIMEOUT_REMEDY_FIXED)
    assert TIMEOUT_REMEDY_FIXED == ("Raise the engagement's max_rps, and if the scanning host is a VM, "
                                    "check that it uses bridged networking, not the hypervisor's NAT.")
    assert "fewer ports" not in detail


def test_llm_planner_remedy_keeps_fewer_ports(tmp_path):
    run = _stored(tmp_path, [_nmap_result("192.0.2.10", TIMEOUT_XML)], planner={"planner": "llm"})
    detail = _timeout_detail(build_report(run))
    assert detail.endswith(TIMEOUT_REMEDY_LLM)
    assert "fewer ports (the 'quick' profile or a 'ports' list) or a higher max_rps" in TIMEOUT_REMEDY_LLM
    assert "bridged networking" in TIMEOUT_REMEDY_LLM


def test_a_stored_old_remedy_is_replaced_not_repeated(tmp_path):
    result = _nmap_result("192.0.2.10", TIMEOUT_XML)
    result.findings["degraded_reason"] += " " + OLD_REMEDY
    detail = _timeout_detail(build_report(_stored(tmp_path, [result])))
    assert OLD_REMEDY not in detail and detail.count("max_rps") == 2  # "max_rps 5" and the remedy


def test_the_skipped_hosts_regex_still_drives_the_coverage_gap(tmp_path):
    report = build_report(_stored(tmp_path, [_nmap_result("192.0.2.8/30", TIMEOUT_XML.replace(
        '<host starttime="1794286498" endtime="1794286798" timedout="true">',
        '<host starttime="1" endtime="2"><status state="up" reason="echo-reply" reason_ttl="62"/>'
        '<address addr="192.0.2.9" addrtype="ipv4"/><hostnames></hostnames><ports><port protocol="tcp" '
        'portid="22"><state state="open" reason="syn-ack" reason_ttl="62"/><service name="ssh"/></port>'
        '</ports></host>\n<host starttime="1794286498" endtime="1794286798" timedout="true">'))]))
    assert report.executive_summary.coverage_gaps == [
        "port and service discovery (nmap) did not complete for 192.0.2.10 (host timeout)"]


# --- same-host redirects ---------------------------------------------------------------

def _http_title(redirect_url: str | None, *, output: str, service: dict | None = None) -> dict:
    script = {"id": "http-title", "output": output}
    if redirect_url is not None:
        script["redirect_url"] = redirect_url
    return {"hosts": [{"status": "up", "addresses": [{"address": "203.0.113.10", "type": "ipv4"}],
                       "ports": [{"port": 80, "protocol": "tcp", "state": "open",
                                  "service": service or {"name": "http"}, "scripts": [script]}]}]}


def _issues(findings: dict, in_scope=None):
    _, issues = normalize_nmap(findings, provenance=Provenance(engagement="e", scanner="nmap"), in_scope=in_scope)
    return [(i.kind, i.detail) for i in issues]


PATH_NOTE = ("answered with a redirect to /login.php. Checks that read the base URL's response saw only "
             "the redirect; the pages behind it were not assessed. Templates that request their own "
             "paths were not affected.")
REDIRECT_XML = (FIXTURES / "nmap_http_title_same_host_redirect.xml").read_text(encoding="utf-8")
HTTPS_REDIRECT_XML = (REDIRECT_XML.replace("172.31.77.12", "203.0.113.10")
                      .replace('<elem key="redirect_url">/login.php</elem>',
                               '<elem key="redirect_url">https://203.0.113.10/</elem>'))


def _nuclei_result(target: str, params: dict) -> ExecutionResult:
    out = _nuclei().run(target, params)
    return ExecutionResult(ToolAction("nuclei", target, params), Outcome.EXECUTED,
                           GateDecision(target, True, "ok", ALLOWED), True, out.raw, None, out.status,
                           True, out.findings, Risk.ACTIVE_RECON)


def _redirect_note(report) -> str:
    [detail] = [d for k, d in _limitations(report) if k == "redirect_not_followed"]
    return detail


def test_a_path_redirect_on_the_same_origin_says_only_the_base_response_was_read(tmp_path):
    report = build_report(_stored(tmp_path, [_nmap_result("172.31.77.12", REDIRECT_XML)]))
    assert _redirect_note(report) == f"http://172.31.77.12:80/ {PATH_NOTE}"
    assert f"**redirect_not_followed:** http://172.31.77.12:80/ {PATH_NOTE}" in render_markdown(report)
    [port] = [f for g in report.findings.groups for f in g.findings if f.title.startswith("Open 80/tcp")]
    assert any(label == "HTTP title" for label, _ in port.details)  # shown on the port finding


def test_a_scheme_change_this_run_assessed_says_so(tmp_path):
    report = build_report(_stored(tmp_path, [
        _nmap_result("203.0.113.10", HTTPS_REDIRECT_XML),
        _nuclei_result("203.0.113.10", {"scheme": "https", "port": 443}),
    ]))
    assert _redirect_note(report) == (
        "http://203.0.113.10:80/ answered with a redirect to https://203.0.113.10/; checks were not "
        "run past the redirect. https://203.0.113.10 was assessed by this run.")


def test_a_scheme_change_this_run_did_not_assess_says_to_scan_it(tmp_path):
    report = build_report(_stored(tmp_path, [
        _nmap_result("203.0.113.10", HTTPS_REDIRECT_XML),
        _nuclei_result("203.0.113.10", {}),  # a bare target: nuclei chose the origin, so it does not count
        _nuclei_result("203.0.113.10", {"scheme": "https", "port": 8443}),
    ]))
    assert _redirect_note(report) == (
        "http://203.0.113.10:80/ answered with a redirect to https://203.0.113.10/; checks were not "
        "run past the redirect. https://203.0.113.10 is covered only if it is scanned separately.")


def test_a_port_change_is_an_origin_change():
    issues = _issues(_http_title("http://203.0.113.10:8080/", output="Did not follow redirect to http://203.0.113.10:8080/"))
    assert issues == [("redirect_not_followed", "http://203.0.113.10:80/ answered with a redirect to "
                       "http://203.0.113.10:8080/; checks were not run past the redirect.")]


def test_an_absolute_redirect_on_the_same_origin_is_a_path_redirect():
    issues = _issues(_http_title("http://203.0.113.10/login.php", output="Requested resource was http://203.0.113.10/login.php"))
    assert issues[0][1] == ("http://203.0.113.10:80/ answered with a redirect to http://203.0.113.10/login.php. "
                            "Checks that read the base URL's response saw only the redirect; the pages behind "
                            "it were not assessed. Templates that request their own paths were not affected.")


def test_an_ssl_service_is_named_https():
    issues = _issues(_http_title("/login", output="Requested resource was /login",
                                 service={"name": "http", "tunnel": "ssl"}))
    assert issues[0][1].startswith("https://203.0.113.10:80/ answered with a redirect to /login. Checks")


def test_cross_host_redirects_are_unchanged():
    issues = _issues(_http_title("http://site-outside.example/", output="Did not follow redirect to http://site-outside.example/"))
    assert [k for k, _ in issues] == ["redirect_target_not_assessed"]
    assert _issues(_http_title("http://site-outside.example/", output="x"), in_scope=lambda h: True) == []


def test_no_note_without_a_redirect():
    assert _issues(_http_title(None, output="Welcome")) == []
    raw = (FIXTURES / "nmap_http_title_no_redirect.xml").read_text(encoding="utf-8")
    from op06d.nmap_tool import parse_nmap_xml
    _, issues = normalize_nmap(parse_nmap_xml(raw), provenance=Provenance(engagement="e", scanner="nmap"))
    assert issues == []


# --- determinism ---------------------------------------------------------------------------

def test_the_same_run_renders_identically_twice(tmp_path):
    run = _fixed_run(tmp_path, nmap_xml=CONNECT_XML)
    a, b = build_report(run), build_report(run)
    assert render_markdown(a) == render_markdown(b)
    assert render_html(a) == render_html(b)
