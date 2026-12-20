# SPDX-License-Identifier: AGPL-3.0-or-later
"""The httpx plugin (op06d.plugins.httpx): argv, environment, identity check,
window sizing, parsing and normalization of real httpx output captured in the
lab, and the toolbox handing it the open ports nmap found in the same run.
Fake runners: no subprocess, no network."""

from __future__ import annotations

import os
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from op06d.audit import AuditLog, read_log
from op06d.engagement import parse_engagement
from op06d.gate import Gate
from op06d.limits import RateLimiter
from op06d.nmap_tool import NmapTool
from op06d.normalize import Provenance, Severity, normalize
from op06d.plugins import httpx as plugin
from op06d.plugins.httpx import (
    PORTS_FROM_RUN,
    HttpxTool,
    coverage_text,
    finding_view,
    normalize_httpx,
    parse_httpx_jsonl,
)
from op06d.tools import (
    TOOL_ENV_ALLOWLIST,
    WINDOW_TOO_SHORT,
    GatedToolbox,
    Outcome,
    ProcessResult,
    Risk,
    ToolAction,
    ToolOutput,
)

FIXTURES = Path(__file__).parent / "fixtures"
JUICE = (FIXTURES / "httpx_juice_shop.jsonl").read_text(encoding="utf-8")
DVWA = (FIXTURES / "httpx_dvwa.jsonl").read_text(encoding="utf-8")
CROSS = (FIXTURES / "httpx_cross_host_redirect.jsonl").read_text(encoding="utf-8")
TLS = (FIXTURES / "httpx_tls.jsonl").read_text(encoding="utf-8")
# httpx v1.13.1 from the lab scanner after `docker compose kill dvwa`, with the
# plugin's argv: port 80, then ports 80 and 8080.
STOPPED = (FIXTURES / "httpx_dvwa_stopped.jsonl").read_text(encoding="utf-8")
STOPPED_TWO = (FIXTURES / "httpx_dvwa_stopped_two_ports.jsonl").read_text(encoding="utf-8")
HTTPX = "/usr/local/bin/httpx"
# What ProjectDiscovery's httpx v1.13.1 prints for -version (on stderr), from the image.
PD_VERSION = (FIXTURES / "httpx_version_projectdiscovery.txt").read_text(encoding="utf-8")
# What the Python HTTP library's command-line client prints for the same argv.
PYTHON_HTTPX_VERSION = (FIXTURES / "httpx_version_python_cli.txt").read_text(encoding="utf-8")


class Runner:
    """Answers -version like ProjectDiscovery's httpx, and the probe with ``stdout``."""

    def __init__(self, stdout=JUICE, stderr="", returncode=0, version=PD_VERSION, raises=None):
        self.stdout, self.stderr, self.returncode, self.version = stdout, stderr, returncode, version
        self.raises = raises
        self.calls: list[tuple[list[str], float]] = []
        self.envs: list[dict] = []
        self.configs: list[str] = []

    def __call__(self, argv, timeout, *, env=None):
        self.calls.append((list(argv), timeout))
        self.envs.append(dict(env))
        if "-version" in argv:
            return ProcessResult(0, b"", self.version.encode())
        config = argv[argv.index("-config") + 1]
        with open(config, encoding="utf-8") as fh:
            self.configs.append(fh.read())
        if self.raises:
            raise self.raises
        return ProcessResult(self.returncode, self.stdout.encode(), self.stderr.encode())


def tool(max_rps=20, runner=None, **kw):
    kw.setdefault("which", lambda name: HTTPX)
    return HttpxTool(max_rps, httpx_path=HTTPX, runner=runner or Runner(), **kw)


def probe_argv(target="172.31.77.10", ports=(22, 3000), hostname=None, **kw):
    r = Runner()
    out = tool(runner=r, **kw).run(target, {}, hostname=hostname, open_ports=ports)
    assert out.status == "ok", out.findings
    [argv] = [a for a, _ in r.calls if "-version" not in a]
    return argv, r


def value_after(argv, flag):
    return argv[argv.index(flag) + 1]


# --- argv: the pinned address, this run's ports, the rate ---------------------------

def test_argv_targets_only_the_pinned_address_on_the_given_ports_at_the_rate():
    argv, _ = probe_argv(ports=(3000, 22, 3000), max_rps=50)
    assert argv[0] == HTTPX
    assert value_after(argv, "-u") == "172.31.77.10" and value_after(argv, "-allow") == "172.31.77.10"
    assert value_after(argv, "-p") == "22,3000"  # sorted, once each
    assert value_after(argv, "-rl") == "50"
    assert value_after(argv, "-t") == "10"  # bounded like nuclei's concurrency
    assert value_after(argv, "-timeout") == "10" and value_after(argv, "-retries") == "1"
    for flag in ("-json", "-silent", "-no-color", "-no-stdin", "-disable-update-check", "-probe",
                 "-sc", "-title", "-server", "-td", "-tls-grab", "-location"):
        assert flag in argv
    assert not {"-l", "-list", "-uu", "-resume"} & set(argv)


def test_a_low_rate_bounds_concurrency_too():
    argv, _ = probe_argv(max_rps=3)
    assert value_after(argv, "-rl") == "3" and value_after(argv, "-t") == "3"


def test_the_hostname_is_only_the_host_header_and_sni_never_a_target():
    argv, _ = probe_argv(hostname="juice-shop.lab")
    assert value_after(argv, "-u") == "172.31.77.10"
    assert value_after(argv, "-H") == "Host: juice-shop.lab" and value_after(argv, "-sni") == "juice-shop.lab"
    assert [a for a in argv if "juice-shop.lab" in a] == ["Host: juice-shop.lab", "juice-shop.lab"]
    argv, _ = probe_argv()
    assert "-H" not in argv and "-sni" not in argv


def test_redirects_are_never_followed():
    argv, _ = probe_argv(hostname="juice-shop.lab")
    assert not {"-fr", "-follow-redirects", "-fhr", "-follow-host-redirects", "-maxr", "-max-redirects"} & set(argv)


# --- environment and configuration ---------------------------------------------------

def test_the_environment_is_the_allowlist_with_a_fresh_home_and_an_empty_config(monkeypatch):
    monkeypatch.setenv("PDCP_API_KEY", "pdcp-secret")
    monkeypatch.setenv("HTTPX_CONFIG", "/etc/ambient.yaml")
    argv, r = probe_argv()
    for env in r.envs:
        assert set(env) <= set(TOOL_ENV_ALLOWLIST) | {"HOME", "XDG_CONFIG_HOME"}
        assert env["XDG_CONFIG_HOME"] == env["HOME"] != os.environ.get("HOME")
        assert "pdcp-secret" not in env.values()
    config = value_after(argv, "-config")
    assert Path(config).parent == Path(r.envs[-1]["HOME"])
    assert r.configs == [""]
    assert not Path(r.envs[-1]["HOME"]).exists()  # removed after the run


# --- identity: ProjectDiscovery's httpx only ------------------------------------------

def test_the_python_httpx_cli_is_refused_before_any_probe():
    r = Runner(version=PYTHON_HTTPX_VERSION)
    out = tool(runner=r).run("172.31.77.10", {}, open_ports=(3000,))
    assert out.status == "httpx_not_projectdiscovery"
    assert "not ProjectDiscovery's httpx" in out.findings["error"]["message"]
    assert [a for a, _ in r.calls] == [[HTTPX, "-version", "-disable-update-check", "-no-color"]]


def test_the_version_is_recorded_from_the_binary():
    out = tool().run("172.31.77.10", {}, open_ports=(22, 3000))
    assert out.findings["version"] == "1.13.1"


def test_a_missing_binary_is_refused():
    out = tool(which=lambda name: None).run("172.31.77.10", {}, open_ports=(80,))
    assert out.status == "httpx_not_found" and "OP06D_HTTPX" in out.findings["error"]["message"]


# --- input refusals --------------------------------------------------------------------

@pytest.mark.parametrize("target", ["juice-shop.lab", "10.0.0.0/24", ""])
def test_only_an_ip_address_is_a_target(target):
    r = Runner()
    out = tool(runner=r).run(target, {}, open_ports=(80,))
    assert out.status == "invalid_input" and r.calls == []


def test_httpx_takes_no_parameters_so_the_planner_cannot_choose_ports():
    t = tool()
    assert t.allowed_parameters == frozenset() and t.parameter_schema() == {}
    assert t.validate_parameters({"ports": "1-65535"})
    out = t.run("172.31.77.10", {"ports": "1-65535"}, open_ports=(80,))
    assert out.status == "invalid_input"


def test_no_ports_is_refused():
    r = Runner()
    assert tool(runner=r).run("172.31.77.10", {}).status == "invalid_input" and r.calls == []


# --- the window ------------------------------------------------------------------------

def test_a_probe_that_cannot_finish_in_the_window_is_refused_up_front():
    t = tool(max_rps=20)
    need_one, need_many = t.estimate_seconds(1), t.estimate_seconds(25)
    assert need_many > need_one  # sized by the number of ports, 10 at a time
    assert t.window_refusal({}, need_one - 1, open_ports=[80]).startswith(f"{WINDOW_TOO_SHORT}: ")
    assert t.window_refusal({}, need_one, open_ports=[80]) is None
    assert t.window_refusal({}, need_one, open_ports=list(range(1, 26))) is not None
    assert t.window_refusal({}, need_one) is None  # ports not known yet: sized for one


def test_run_refuses_without_starting_httpx_when_the_deadline_is_too_close():
    now = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    r = Runner()
    out = tool(runner=r, clock=lambda: now).run("172.31.77.10", {}, open_ports=(80,),
                                                 deadline=now + timedelta(seconds=5))
    assert out.status == WINDOW_TOO_SHORT and r.calls == []


def test_the_process_timeout_is_capped_at_the_deadline():
    now = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    r = Runner()
    t = tool(runner=r, clock=lambda: now)
    t.run("172.31.77.10", {}, open_ports=(80,), deadline=now + timedelta(seconds=60))
    [(argv, timeout)] = [c for c in r.calls if "-version" not in c[0]]
    assert timeout <= 60


def test_a_timeout_is_reported_as_such():
    r = Runner(raises=subprocess.TimeoutExpired(["httpx"], 1, output=b""))
    assert tool(runner=r).run("172.31.77.10", {}, open_ports=(80,)).status == "timeout"


# --- parsing real output -------------------------------------------------------------------

def test_juice_shop_3000_answers_http_and_22_answers_neither():
    out = tool(runner=Runner(JUICE)).run("172.31.77.10", {}, hostname="juice-shop.lab", open_ports=(22, 3000))
    assert out.status == "ok"
    f = out.findings
    assert f["target"] == "172.31.77.10" and f["target_hostname"] == "juice-shop.lab" and f["ports"] == [22, 3000]
    by_port = {r["port"]: r for r in f["results"]}
    assert by_port[22]["answered"] is False and "connection refused" in by_port[22]["error"]
    assert by_port[3000]["answered"] is True and by_port[3000]["scheme"] == "http"
    assert by_port[3000]["status_code"] == 200 and by_port[3000]["title"] == "OWASP Juice Shop"
    assert f["summary"]["http"] == 1 and f["summary"]["no_http"] == 1
    assert f["coverage"] == {"ports": [22, 3000], "follows_redirects": False}


def test_a_port_with_no_line_at_all_answered_neither():
    out = tool(runner=Runner(DVWA)).run("172.31.77.11", {}, open_ports=(80, 8080))
    results = {r["port"]: r for r in out.findings["results"]}
    assert results[80]["answered"] and results[8080] == {"port": 8080, "answered": False, "error": "no response"}


def test_results_for_another_host_or_port_are_removed_and_flagged():
    stray = DVWA.replace("172.31.77.11", "172.31.77.99")
    out = tool(runner=Runner(DVWA + stray)).run("172.31.77.11", {}, open_ports=(80,))
    assert out.status == "off_target_activity"
    assert [r["port"] for r in out.findings["results"]] == [80]
    assert out.findings["off_target_hosts"] == ["http://172.31.77.99:80"]


def test_a_stopped_targets_failure_is_its_probed_port_not_off_target():
    # httpx 1.13.1 on a stopped container, probing port 80: the record names
    # https://<ip>:443 (the scheme's default port) and no port field.
    out = tool(runner=Runner(STOPPED)).run("172.31.77.11", {}, open_ports=(80,))
    assert out.status == "ok" and out.findings["summary"]["off_target"] == 0
    assert out.findings["results"] == [{"port": 80, "answered": False, "url": "https://172.31.77.11:443",
                                        "error": "context deadline exceeded"}]


def test_with_several_ports_a_failure_naming_none_goes_to_each_port_without_a_record():
    out = tool(runner=Runner(STOPPED_TWO)).run("172.31.77.11", {}, open_ports=(80, 8080))
    assert out.status == "ok"
    by_port = {r["port"]: r["error"] for r in out.findings["results"]}
    assert by_port == {80: '443 chain="no route to host"', 8080: "8080"}  # 8080 keeps its own record
    out = tool(runner=Runner(STOPPED)).run("172.31.77.11", {}, open_ports=(80, 3000))
    assert {r["port"]: r["error"] for r in out.findings["results"]} == {
        80: "context deadline exceeded", 3000: "context deadline exceeded"}


def test_a_failure_whose_input_names_a_probed_port_is_that_port():
    line = ('{"url":"https://172.31.77.11:443","input":"172.31.77.11:80","failed":true,'
            '"error":"context deadline exceeded"}\n')
    out = tool(runner=Runner(line + DVWA.replace(":80", ":8080").replace('"80"', '"8080"'))).run(
        "172.31.77.11", {}, open_ports=(80, 8080))
    assert out.status == "ok"
    results = {r["port"]: r for r in out.findings["results"]}
    assert results[80]["error"] == "context deadline exceeded" and results[8080]["answered"] is True


def test_an_answer_from_an_unprobed_port_or_a_failure_on_another_host_is_still_off_target():
    answer = DVWA.replace(":80", ":8081").replace('"80"', '"8081"')
    out = tool(runner=Runner(DVWA + answer)).run("172.31.77.11", {}, open_ports=(80,))
    assert out.status == "off_target_activity" and out.findings["off_target_hosts"] == ["http://172.31.77.11:8081"]
    elsewhere = STOPPED.replace("172.31.77.11", "172.31.77.99")
    out = tool(runner=Runner(DVWA + elsewhere)).run("172.31.77.11", {}, open_ports=(80,))
    assert out.status == "off_target_activity" and out.findings["off_target_hosts"] == ["https://172.31.77.99:443"]


def test_a_failed_httpx_says_why():
    r = Runner(stdout="", stderr="[FTL] Could not read flags: bad flag\n", returncode=1)
    out = tool(runner=r).run("172.31.77.10", {}, open_ports=(80,))
    assert out.status == "httpx_failed" and "Could not read flags: bad flag" in out.findings["error"]["message"]


def test_parse_keeps_tls_basics():
    [entry], bad = parse_httpx_jsonl(TLS)
    assert bad == 0 and entry["scheme"] == "https" and entry["port"] == 8443
    tls = entry["tls"]
    assert tls["tls_version"] == "tls13" and tls["cipher"] == "TLS_AES_256_GCM_SHA384"
    assert tls["subject_dn"] == "O=OP-06D lab sample, CN=tls-sample.lab"
    assert tls["not_after"] == "2027-01-10T23:27:48Z" and tls["self_signed"] is True


def test_unparseable_lines_are_counted():
    results, bad = parse_httpx_jsonl("not json\n[1, 2]\n" + DVWA)
    assert bad == 2 and len(results) == 1


# --- normalization ----------------------------------------------------------------------

PROV = Provenance(engagement="e", scanner="httpx", scanned_ip="172.31.77.10")


def _normalized(stdout, target, ports, hostname=None, in_scope=None):
    out = tool(runner=Runner(stdout)).run(target, {}, hostname=hostname, open_ports=ports)
    prov = Provenance(engagement="e", scanner="httpx", scanned_ip=target)
    return normalize_httpx(out.findings, provenance=prov, in_scope=in_scope)


def test_one_informational_finding_per_http_port_and_a_note_for_the_rest():
    findings, issues = _normalized(JUICE, "172.31.77.10", (22, 3000), hostname="juice-shop.lab")
    [f] = findings
    assert f.source_tool == "httpx" and f.severity is Severity.INFO
    assert f.title == "HTTP 200 on 3000/tcp - OWASP Juice Shop"
    assert (f.asset.ip, f.asset.hostname, f.asset.port, f.asset.scheme) == (
        "172.31.77.10", "juice-shop.lab", 3000, "http")
    assert f.evidence["status_code"] == 200 and f.evidence["title"] == "OWASP Juice Shop"
    [note] = issues
    assert note.kind == "httpx_port_unreachable" and "172.31.77.10:22/tcp" in note.detail
    assert "did not accept httpx's connection (refused: " in note.detail


def test_a_port_that_answers_something_else_is_no_web_service():
    ssh = ('{"url":"http://172.31.77.10:22","input":"172.31.77.10","failed":true,'
           '"error":"malformed HTTP response \\"SSH-2.0-OpenSSH_9.6\\""}\n')
    _, [note] = _normalized(ssh, "172.31.77.10", (22,))
    assert note.kind == "httpx_no_http" and "answered neither HTTPS nor HTTP" in note.detail


def test_a_stopped_target_is_not_reported_as_no_web_service():
    _, [note] = _normalized(STOPPED, "172.31.77.11", (80,))
    assert note.kind == "httpx_no_answer"
    assert note.detail == ("172.31.77.11:80/tcp (open in this run's port scan) sent httpx no answer before its "
                           "timeout (context deadline exceeded), so it was not assessed.")
    _, notes = _normalized(STOPPED_TWO, "172.31.77.11", (80, 8080))
    assert [(n.kind, n.raw["port"]) for n in notes] == [("httpx_port_unreachable", 80), ("httpx_no_http", 8080)]
    assert "did not accept httpx's connection (silent: 443 chain=\"no route to host\")" in notes[0].detail


def test_dvwa_records_server_technologies_and_the_same_host_redirect():
    [f], issues = _normalized(DVWA, "172.31.77.11", (80,), hostname="dvwa.lab")
    assert f.title == "HTTP 302 on 80/tcp"
    assert f.evidence["server"] == "Apache/2.4.25 (Debian)"
    assert f.evidence["technologies"] == ["Apache HTTP Server:2.4.25", "Debian", "PHP"]
    assert f.evidence["location"] == "login.php"
    assert "redirects to login.php; the redirect was recorded, not followed" in f.description
    assert [i.kind for i in issues] == ["redirect_not_followed"]


def test_a_redirect_to_another_host_is_recorded_and_that_site_not_assessed():
    [f], issues = _normalized(CROSS, "172.31.77.12", (80,))
    assert f.evidence["location"] == "http://site-outside.lab/"
    [note] = issues
    assert note.kind == "redirect_target_not_assessed" and "site-outside.lab" in note.detail
    _, issues = _normalized(CROSS, "172.31.77.12", (80,), in_scope=lambda h: h == "site-outside.lab")
    assert issues == []


def test_tls_basics_reach_the_finding_and_its_view():
    [f], _ = _normalized(TLS, "127.0.0.1", (8443,))
    assert f.title.startswith("HTTPS 200 on 8443/tcp") and f.asset.scheme == "https"
    assert "TLS: tls13 TLS_AES_256_GCM_SHA384." in f.description
    title, details, rest = finding_view(f.title, 8443, "tcp", dict(f.evidence))
    shown = dict(details)
    assert shown["TLS"] == "tls13 TLS_AES_256_GCM_SHA384"
    assert shown["Certificate"].startswith("subject O=OP-06D lab sample, CN=tls-sample.lab")
    assert "self-signed" in shown["Certificate"] and "valid until 2027-01-10T23:27:48Z" in shown["Certificate"]
    assert "tls" not in rest


def test_normalization_goes_through_the_registry_and_never_raises():
    result = normalize("httpx", {"results": "nope"}, provenance=PROV)
    assert result.findings == [] and [i.kind for i in result.issues] == ["malformed_httpx_results"]
    assert normalize_httpx("garbage", provenance=PROV)[1][0].kind == "malformed_httpx_output"


def test_coverage_text_names_the_ports_and_says_redirects_are_not_followed():
    text = coverage_text({"ports": [22, 3000], "follows_redirects": False})
    assert "2 open TCP port(s) found by this run's port scan (22, 3000)" in text
    assert text.endswith("HTTP redirects are not followed.")


def test_the_plugin_declares_its_place_label_and_limitations():
    assert plugin.PLUGIN.plan_order == 15 and plugin.PLUGIN.label({}) == "HTTP(S) probe (httpx)"
    [step] = plugin.PLUGIN.plan_steps
    assert step.reason == f"recon: {PORTS_FROM_RUN}" and step.parameters == {} and step.range_reason is None
    assert dict(plugin.PLUGIN.refusal_limitations) == {"no_open_ports": "httpx_not_run"}
    assert HttpxTool.risk is Risk.ACTIVE_RECON and HttpxTool.open_ports_from_run == PORTS_FROM_RUN


# --- the toolbox: ports come from this run's nmap -------------------------------------------

NOW = datetime.now(timezone.utc)


def _engagement(in_scope=("juice-shop.lab",), window=None):
    start, end = window or (NOW - timedelta(hours=1), NOW + timedelta(hours=1))
    return parse_engagement(yaml.safe_dump({
        "engagement": "httpx-test",
        "authorization": {"client": "T", "signed_scope_ref": "SOW-1", "authorized_by": "t@example.com",
                          "window": [start.isoformat(), end.isoformat()]},
        "scope": {"in_scope": list(in_scope), "out_of_scope": []},
        "intensity": {"max_rps": 20},
        "objective": "test",
    }))


class FakeNmap:
    """nmap's output for the address it scanned: ``ports`` open (None: a failed scan)."""

    name, description, risk, destructive = "nmap", "fake nmap", Risk.ACTIVE_RECON, False
    allowed_parameters = frozenset({"profile"})
    open_tcp_ports = staticmethod(NmapTool.open_tcp_ports)

    def __init__(self, ports=(22, 3000)):
        self.ports = ports

    def run(self, target, parameters, *, hostname=None, deadline=None):
        if self.ports is None:
            return ToolOutput({"status": "error", "error": {"code": "nmap_failed", "message": "x"}},
                              raw="", status="nmap_failed")
        return ToolOutput({
            "scanner": "nmap", "hosts": [{
                "status": "up", "addresses": [{"address": target, "type": "ipv4"}], "hostnames": [],
                "ports": [{"port": p, "protocol": "tcp", "state": "open", "service": {"name": "http"}}
                          for p in self.ports],
            }], "summary": {},
        }, raw="<x/>", status="ok")


def _box(tmp_path, nmap, runner, eng=None):
    eng = eng or _engagement()
    log = AuditLog.for_engagement(eng, tmp_path / "audit")
    gate = Gate(eng, resolver=lambda host: ["172.31.77.10"])
    return GatedToolbox(eng, gate, log, [nmap, tool(runner=runner)]), log, gate


NMAP = ToolAction("nmap", "juice-shop.lab", {"profile": "service"})
PROBE = ToolAction("httpx", "juice-shop.lab", {})


def test_httpx_probes_exactly_the_open_ports_nmap_found_and_the_audit_records_them(tmp_path):
    r = Runner(JUICE)
    box, log, _ = _box(tmp_path, FakeNmap((22, 3000)), r)
    assert box.execute(NMAP, iteration=1).outcome is Outcome.EXECUTED
    result = box.execute(PROBE, iteration=2)
    assert result.outcome is Outcome.EXECUTED
    [argv] = [a for a, _ in r.calls if "-version" not in a]
    assert value_after(argv, "-u") == "172.31.77.10" and value_after(argv, "-p") == "22,3000"
    assert value_after(argv, "-H") == "Host: juice-shop.lab"
    [done] = [e for e in read_log(log.path) if e.event == "action_executed" and e.tool == "httpx"]
    assert "open_tcp_ports=22,3000" in done.reason


@pytest.mark.parametrize("nmap_ports, first, why", [
    ((), True, "nmap found no open TCP ports on 172.31.77.10 in this run"),
    (None, True, "no port scan of 172.31.77.10 completed in this run"),
    ((80,), False, "no port scan of 172.31.77.10 completed in this run"),
])
def test_without_open_ports_httpx_is_refused_before_the_gate(tmp_path, monkeypatch, nmap_ports, first, why):
    r = Runner()
    box, log, gate = _box(tmp_path, FakeNmap(nmap_ports), r)
    if first:
        box.execute(NMAP, iteration=1)
    monkeypatch.setattr(RateLimiter, "try_acquire", lambda self: pytest.fail("a rate slot was taken"))
    result = box.execute(PROBE, iteration=2)
    assert result.outcome is Outcome.DENIED and not result.executed
    assert result.decision.reason.startswith("deny: no_open_ports: ") and why in result.decision.reason
    assert r.calls == []  # httpx never started
    [entry] = [e for e in read_log(log.path) if e.tool == "httpx"]
    assert entry.event == "gate_decision" and entry.allowed is False and why in entry.reason


def test_the_preview_says_where_the_ports_come_from(tmp_path):
    box, _, _ = _box(tmp_path, FakeNmap(), Runner())
    preview = box.preview(PROBE)
    assert preview.inputs == PORTS_FROM_RUN and preview.decision == "allowed"


def test_too_many_ports_for_the_time_left_is_refused_before_the_gate(tmp_path):
    now = datetime.now(timezone.utc)  # not the module's NOW: the window must still be open when this test runs
    eng = _engagement(window=(now - timedelta(hours=1), now + timedelta(seconds=90)))
    r = Runner()
    box, _, _ = _box(tmp_path, FakeNmap(tuple(range(1, 201))), r, eng)
    box.execute(NMAP, iteration=1)
    result = box.execute(PROBE, iteration=2)
    assert result.outcome is Outcome.DENIED and f"deny: {WINDOW_TOO_SHORT}: " in result.decision.reason
    assert "to probe 200 port(s)" in result.decision.reason and r.calls == []


# --- the fixed plan: after nmap, skipped when nmap found nothing ------------------------------

def _run(tmp_path, nmap_ports, name="out"):
    from op06d.cli import run_engagement
    from op06d.evidence import EvidenceStore
    from op06d.report import build_report

    eng = tmp_path / "engagement.yaml"
    eng.write_text(yaml.safe_dump({
        "engagement": "httpx-test",
        "authorization": {"client": "T", "signed_scope_ref": "SOW-1", "authorized_by": "t@example.com",
                          "window": [(NOW - timedelta(hours=1)).isoformat(),
                                     (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()]},
        "scope": {"in_scope": ["juice-shop.lab"], "out_of_scope": []},
        "intensity": {"max_rps": 20},
        "objective": "test",
    }), encoding="utf-8")
    r = Runner(JUICE)
    summary = run_engagement(eng, tmp_path / name, tools=[FakeNmap(nmap_ports), tool(runner=r)],
                             resolver=lambda host: ["172.31.77.10"], non_interactive=True, run_now=True,
                             notice=lambda line: None)
    with EvidenceStore.open(summary.evidence_db_path) as store:
        run = store.reconstruct_run(summary.run_id)
    return summary, run, build_report(run), r


def test_httpx_runs_after_nmap_on_the_ports_it_found(tmp_path):
    summary, run, report, r = _run(tmp_path, (22, 3000))
    plan = summary.brief["plan"]
    assert [(p["tool"], p["parameters"]) for p in plan[:2]] == [("nmap", {"profile": "service"}), ("httpx", {})]
    assert [a.tool for a in sorted(run.actions, key=lambda a: a.iteration)][:2] == ["nmap", "httpx"]
    assert any("-p" in a and "22,3000" in a for a, _ in r.calls)
    assert any(e.tool == "httpx" for e in report.coverage.entries)
    assert "httpx_not_run" not in [i.kind for i in report.limitations.issues]


@pytest.mark.parametrize("nmap_ports, why", [
    ((), "nmap found no open TCP ports on 172.31.77.10 in this run"),
    (None, "no port scan of 172.31.77.10 completed in this run"),
])
def test_without_open_ports_the_report_and_audit_say_why_httpx_did_not_run(tmp_path, nmap_ports, why):
    summary, run, report, r = _run(tmp_path, nmap_ports)
    assert r.calls == []
    [entry] = [e for e in read_log(summary.audit_log_path) if e.tool == "httpx"]
    assert entry.event == "gate_decision" and not entry.allowed and why in entry.reason
    [issue] = [i for i in report.limitations.issues if i.kind == "httpx_not_run"]
    assert issue.detail.startswith("httpx on juice-shop.lab did not run: ") and why in issue.detail


def test_the_plan_hash_does_not_depend_on_what_nmap_finds(tmp_path):
    found, *_ = _run(tmp_path, (22, 3000), "a")
    nothing, *_ = _run(tmp_path, (), "b")
    assert found.brief["plan_sha256"] == nothing.brief["plan_sha256"]
    assert found.brief["plan"] == nothing.brief["plan"]
