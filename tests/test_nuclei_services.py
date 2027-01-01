# SPDX-License-Identifier: AGPL-3.0-or-later
"""nuclei on the HTTP(S) services httpx confirmed: its targets, time limits,
the ports on its results, its health signal and what the report says."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from test_ffuf_tool import GateSpy, Probe, Scan, _engagement
from test_nuclei_tool import TEMPLATES, tool, value_after

from op06d.audit import AuditLog, read_log
from op06d.evidence import EvidenceStore
from op06d.normalize import Provenance, normalize_nuclei
from op06d.nuclei_port_audit import scan_template_dir_for_fixed_ports, template_fixed_ports
from op06d.nuclei_tool import (
    DEFAULT_FIXED_PORTS_PATH,
    MIN_RUN_SECONDS,
    SERVICES_FROM_RUN,
    load_fixed_port_templates,
)
from op06d.plugins import nuclei as plugin
from op06d.report import _assessed_origins
from op06d.target_health import KIND_REQUESTS, assess, load_target_health
from op06d.tools import DEADLINE_STOP_LEAD_S, GatedToolbox, Outcome, ProcessResult, Risk, ToolAction, ToolOutput

IP = "10.0.0.1"
NAME, OTHER = "app.example.test", "other.example.test"
T0 = datetime(2026, 11, 10, 12, 0, tzinfo=timezone.utc)
EMPTY = "[FTL] Could not run nuclei: no templates provided for scan\n"


def _stats(templates, requests, errors):
    return json.dumps({"templates": str(templates), "requests": str(requests), "errors": str(errors)}) + "\n"


def _line(matched_at, template="tech-detect", kind="http", tags=("tech",), ip=IP):
    return json.dumps({"template-id": template, "type": kind, "host": ip, "ip": ip, "matched-at": matched_at,
                       "info": {"name": template, "severity": "info", "tags": list(tags)}}) + "\n"


class Nuclei:
    """Answers each process by what it was given: web (-pt http), network (-ept) or tls (-pt ssl)."""

    def __init__(self, **by_pass):
        self.calls = []
        self.by_pass = by_pass

    @staticmethod
    def kind(argv):
        if "-ept" in argv:
            return "network"
        return {"http": "web", "ssl": "tls"}[value_after(argv, "-pt")] if "-pt" in argv else "single"

    def __call__(self, argv, timeout, *, env=None):
        self.calls.append((list(argv), timeout))
        out, err, rc = self.by_pass.get(self.kind(argv), ("", _stats(100, 1000, 3), 0))
        return ProcessResult(rc, out.encode(), err.encode())

    def targets(self, kind=None):
        return [argv[i + 1] for argv, _ in self.calls if kind in (None, self.kind(argv))
                for i, a in enumerate(argv) if a == "-u"]


def _run(services, params=None, *, runner=None, **kw):
    runner = runner or Nuclei()
    return tool(runner=runner, templates_pin="v10.5.1").run(IP, params or {}, http_services=services, **kw), runner


def _text(out):
    return plugin.coverage_text(out.findings["coverage"])


# --- targets ----------------------------------------------------------------------------

def test_a_service_on_5000_only_is_the_only_web_target():
    out, runner = _run([("http", 5000)])
    assert runner.targets("web") == [f"http://{IP}:5000"]
    assert runner.targets("network") == [IP]  # a bare address, for templates with a port of their own
    network = next(a for a, _ in runner.calls if runner.kind(a) == "network")
    assert value_after(network, "-ept") == "http,headless"  # so no HTTP request to 80 or 443
    assert runner.targets("tls") == [] and len(runner.calls) == 2
    assert f"Web services scanned: http://{IP}:5000." in _text(out)
    assert out.findings["summary"]["templates_loaded"] == 200


def test_all_services_go_to_one_web_process_with_the_engagement_rate():
    out, runner = _run([("http", 80), ("http", 5000), ("https", 443), ("https", 8443)])
    assert runner.targets("web") == [f"http://{IP}:80", f"http://{IP}:5000", f"https://{IP}:443", f"https://{IP}:8443"]
    assert [Nuclei.kind(a) for a, _ in runner.calls] == ["web", "network", "tls"]
    assert runner.targets("tls") == [f"https://{IP}:8443"]  # the bare address already covers 443
    for argv, _ in runner.calls:
        assert value_after(argv, "-rate-limit") == "20" and value_after(argv, "-t") == TEMPLATES
    # the tls process loads SSL templates the network one counted already
    assert out.findings["summary"]["templates_loaded"] == 200


def test_the_url_host_is_the_pinned_address_and_the_name_only_a_header():
    _, runner = _run([("https", 8443)], hostname=NAME)
    for argv, _ in runner.calls:
        assert value_after(argv, "-H") == f"Host: {NAME}" and value_after(argv, "-sni") == NAME
        assert NAME not in runner.targets()
    six = Nuclei()
    tool(runner=six).run("2001:db8::1", {}, http_services=[("http", 5000)])
    assert six.targets("web") == ["http://[2001:db8::1]:5000"]


def test_templates_with_a_port_of_their_own_run_only_where_that_port_is_confirmed():
    fixed = load_fixed_port_templates(DEFAULT_FIXED_PORTS_PATH)
    assert fixed["milvus-detect"] == {9091}
    ids = {}
    for port in (5000, 9091):
        _, runner = _run([("http", port)])
        ids[port] = set(value_after(runner.calls[0][0], "-eid").split(","))
    assert set(fixed) <= ids[5000]
    assert "milvus-detect" not in ids[9091] and "novnc-login-panel" in ids[9091]


def test_without_services_the_bare_address_runs_as_one_process_and_the_text_says_so():
    out, runner = _run([])
    [(argv, _)] = runner.calls
    assert runner.targets() == [IP] and "-pt" not in argv and "-ept" not in argv
    assert "milvus-detect" not in value_after(argv, "-eid").split(",")
    assert "nuclei tried only ports 80 and 443" in _text(out) and "was not scanned" in _text(out)


@pytest.mark.parametrize("params,url", [
    ({"port": 3000, "scheme": "http"}, f"http://{IP}:3000"), ({"port": 8443}, f"https://{IP}:8443"),
    ({"scheme": "http"}, f"http://{IP}")])
def test_an_explicit_port_or_scheme_replaces_the_services(params, url):
    out, runner = _run([("http", 5000)], params)
    [(argv, timeout)] = runner.calls
    assert runner.targets() == [url] and "-pt" not in argv and "-ept" not in argv and round(timeout) == 900
    assert "5000" not in _text(out) and f"Web services scanned: {url}." in _text(out)


def test_a_selection_without_templates_of_one_kind_is_no_failure():
    out, runner = _run([("http", 5000)], runner=Nuclei(network=("", EMPTY, 1)))
    assert out.status == "ok" and out.findings["summary"]["templates_loaded"] == 100
    assert "network" not in _text(out)
    out, _ = _run([("http", 5000)], runner=Nuclei(web=("", EMPTY, 1)))
    assert out.status == "ok" and "no HTTP(S) service was scanned" in _text(out)
    assert "5000" not in _text(out)  # never claims a port it did not scan
    out, _ = _run([("http", 5000)], runner=Nuclei(web=("", EMPTY, 1), network=("", EMPTY, 1)))
    assert out.status == "nuclei_failed"


def test_a_failed_process_fails_the_action():
    out, _ = _run([("http", 5000)], runner=Nuclei(network=("", "[FTL] broken\n", 1)))
    assert out.status == "nuclei_failed" and "broken" in out.findings["error"]["message"]


def test_a_missing_or_malformed_port_list_refuses_every_run(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text('{"fixed_port_templates": {"x": ["80"]}}', encoding="utf-8")
    for path in (bad, tmp_path / "missing.json"):
        runner = Nuclei()
        out = tool(runner=runner, fixed_ports_path=str(path)).run(IP, {})
        assert out.status == "fixed_port_list_unavailable" and runner.calls == []


# --- time limits ------------------------------------------------------------------------

@pytest.mark.parametrize("services", [[("http", 80)], [("http", 80), ("https", 443), ("http", 5000)]])
def test_window_refusal_and_timeout_grow_with_the_services(services):
    n = len(services)
    t = tool()
    assert t.window_refusal({}, n * MIN_RUN_SECONDS, http_services=services) is None
    why = t.window_refusal({}, n * MIN_RUN_SECONDS - 1, http_services=services)
    assert why.startswith(f"window_too_short: nuclei needs at least {n * MIN_RUN_SECONDS}s")
    out, runner = _run(services)
    assert round(runner.calls[0][1]) == n * 900
    late = T0 + timedelta(seconds=n * MIN_RUN_SECONDS - 1 + DEADLINE_STOP_LEAD_S)
    runner = Nuclei()
    out = tool(runner=runner, clock=lambda: T0).run(IP, {}, http_services=services, deadline=late)
    assert out.status == "window_too_short" and runner.calls == []


def test_the_processes_share_one_time_limit_and_running_out_is_not_a_clean_result():
    now = [T0]
    calls = []

    def slow(argv, timeout, *, env=None):
        calls.append(timeout)
        now[0] += timedelta(seconds=1000)
        return ProcessResult(0, _line(f"http://{IP}:80").encode(), _stats(100, 10, 0).encode())

    two = [("http", 80), ("https", 8443)]
    out = tool(runner=slow, clock=lambda: now[0]).run(IP, {}, http_services=two)
    assert calls == [1800, 800]  # the third process has no time left
    assert out.status == "timeout" and "findings" not in out.findings
    assert "none of them counts as scanned" in out.findings["error"]["message"]
    now[0], calls[:] = T0, []
    out = tool(runner=slow, clock=lambda: now[0]).run(IP, {}, http_services=two,
                                                      deadline=T0 + timedelta(seconds=900))
    assert out.status == "deadline_reached" and calls == [900 - DEADLINE_STOP_LEAD_S]


# --- results and their ports ------------------------------------------------------------

def _normalized(out):
    return normalize_nuclei(out.findings, provenance=Provenance(engagement="e", scanner="nuclei"))[0]


def test_one_template_on_http_and_https_gives_two_findings_each_with_its_port():
    out, _ = _run([("http", 80), ("https", 443)],
                  runner=Nuclei(web=(_line(f"http://{IP}") + _line(f"https://{IP}"), _stats(100, 1000, 0), 0)))
    found = _normalized(out)
    assert [(f.asset.scheme, f.asset.port) for f in found] == [("http", 80), ("https", 443)]
    assert found[0].finding_id != found[1].finding_id


@pytest.mark.parametrize("matched,port", [
    (f"http://{IP}:80/", 80), (f"https://{IP}/x", 443), (f"{IP}:22", 22), (IP, None), (f"ws://{IP}", None)])
def test_only_http_and_https_urls_get_a_default_port(matched, port):
    raw = {"findings": [{"template_id": "t", "matched_at": matched, "ip": IP, "severity": "info"}]}
    [f], _ = normalize_nuclei(raw, provenance=Provenance(engagement="e", scanner="nuclei"))
    assert f.asset.port == port


def test_a_web_result_on_a_port_not_scanned_is_off_target_and_a_network_one_is_not():
    web = _line(f"http://{IP}:5000") + _line(f"http://{IP}:9091/healthz", "milvus-detect")
    network = _line(f"{IP}:22", "openssh-detect", "tcp") + _line(f"{IP}:443", "tls-version", "ssl")
    out, _ = _run([("http", 5000)], runner=Nuclei(web=(web, _stats(1, 1, 0), 0), network=(network, _stats(1, 1, 0), 0)))
    assert out.status == "off_target_activity"
    assert out.findings["off_target_hosts"] == [f"http://{IP}:9091/healthz"]
    assert [f["matched_at"] for f in out.findings["findings"]] == [f"http://{IP}:5000", f"{IP}:22", f"{IP}:443"]


def test_a_bare_run_accepts_80_443_and_a_templates_own_port_only():
    lines = _line(f"https://{IP}") + _line(f"http://{IP}:9091/healthz", "milvus-detect")
    out, _ = _run([], runner=Nuclei(single=(lines, _stats(1, 1, 0), 0)))
    assert out.status == "ok" and len(out.findings["findings"]) == 2
    out, _ = _run([], runner=Nuclei(single=(_line(f"http://{IP}:5000"), _stats(1, 1, 0), 0)))
    assert out.status == "off_target_activity" and out.findings["findings"] == []


def test_results_from_another_host_are_still_removed():
    out, _ = _run([("http", 5000)], runner=Nuclei(web=(_line("http://10.0.0.2:5000"), _stats(1, 1, 0), 0)))
    assert out.status == "off_target_activity" and out.findings["findings"] == []


# --- health -----------------------------------------------------------------------------

def _requests(out):
    return [s for s in plugin.health_signals(out.findings) if s["kind"] == KIND_REQUESTS]


def _judged(signals):
    return [s.code for s in assess(signals, tool="nuclei", seen_open=frozenset({80, 5000}), seen_alive=True,
                                   max_rps=50, seconds=600, rules=load_target_health())]


def test_the_request_signal_counts_only_the_confirmed_services():
    # A healthy target: the network templates' failed connections to closed ports are not in it.
    out, _ = _run([("http", 5000)], runner=Nuclei(web=("", _stats(2633, 2332, 1), 0),
                                                 network=("", _stats(181, 168, 147), 0)))
    assert out.findings["summary"]["requests"] == 2500 and out.findings["summary"]["errors"] == 148
    [signal] = _requests(out)
    assert (signal["sent"], signal["errors"]) == (2332, 1) and _judged([signal]) == []
    out, _ = _run([("http", 5000)], runner=Nuclei(web=("", _stats(2633, 2332, 400), 0)))
    assert _judged(_requests(out)) == ["request_errors"]


@pytest.mark.parametrize("services,params", [([], {}), ([("http", 5000)], {"port": 5000, "scheme": "http"})])
def test_no_request_signal_for_a_bare_address_or_a_planner_chosen_port(services, params):
    out, _ = _run(services, params, runner=Nuclei(single=("", _stats(2820, 2512, 2000), 0)))
    assert _requests(out) == []


# --- through the toolbox ----------------------------------------------------------------

class NamedProbe(Probe):
    """httpx whose answers depend on the requested name."""

    def run(self, target, parameters, *, hostname=None, deadline=None, open_ports=()):
        answers = self.answers.get(hostname, {})
        results = [{"answered": True, "scheme": answers[p], "port": p} for p in open_ports if p in answers]
        return ToolOutput({"target": target, "results": results}, raw="", status="ok")


def _box(tmp_path, answers, ports=(80, 443, 5000, 8443)):
    eng = _engagement(tmp_path)
    eng = eng.model_copy(update={"scope": eng.scope.model_copy(update={"in_scope": [*eng.scope.in_scope, OTHER]})})
    log = AuditLog.for_engagement(eng, tmp_path / "audit")
    runner = Nuclei()
    box = GatedToolbox(eng, GateSpy(eng, resolver=lambda h: ["203.0.113.5"]), log,
                       [Scan(list(ports)), NamedProbe(answers), tool(runner=runner)])
    return box, log, runner


def _recon(box, name, start=1):
    box.execute(ToolAction("nmap", name, {"profile": "service"}), iteration=start)
    box.execute(ToolAction("httpx", name, {}), iteration=start + 1)


def test_the_toolbox_hands_over_the_services_and_the_audit_names_them(tmp_path):
    box, log, runner = _box(tmp_path, {NAME: {5000: "http"}})
    _recon(box, NAME)
    result = box.execute(ToolAction("nuclei", NAME, {}), iteration=3)
    assert result.outcome is Outcome.EXECUTED and runner.targets("web") == ["http://203.0.113.5:5000"]
    [entry] = [e for e in read_log(log.path) if e.tool == "nuclei" and "http_services=" in (e.reason or "")]
    assert "http_services=http://203.0.113.5:5000 " in entry.reason


def test_nuclei_is_not_refused_without_services(tmp_path):
    box, log, runner = _box(tmp_path, {})
    first = box.execute(ToolAction("nuclei", NAME, {}), iteration=1)  # httpx never ran
    _recon(box, NAME, 2)
    second = box.execute(ToolAction("nuclei", NAME, {}), iteration=4)  # httpx confirmed nothing
    assert first.outcome is second.outcome is Outcome.EXECUTED
    assert runner.targets() == ["203.0.113.5", "203.0.113.5"]
    assert not any("http_services=" in (e.reason or "") for e in read_log(log.path))


def test_an_explicit_port_through_the_toolbox_is_unchanged(tmp_path):
    box, log, runner = _box(tmp_path, {NAME: {5000: "http"}})
    _recon(box, NAME)
    action = ToolAction("nuclei", NAME, {"port": 8443})
    assert box.preview(action).inputs == ""
    assert box.preview(ToolAction("nuclei", NAME, {})).inputs == SERVICES_FROM_RUN
    box.execute(action, iteration=3)
    assert runner.targets() == ["https://203.0.113.5:8443"]
    assert not any("http_services=" in (e.reason or "") for e in read_log(log.path) if e.tool == "nuclei")


def test_the_planner_cannot_set_the_services(tmp_path):
    box, _, runner = _box(tmp_path, {})
    result = box.execute(ToolAction("nuclei", NAME, {"http_services": ["http", 22]}), iteration=1)
    assert result.outcome is Outcome.DENIED and runner.calls == []
    [described] = [t for t in box.describe() if t["name"] == "nuclei"]
    assert "http_services" not in described["parameters"]


def test_two_names_on_one_address_each_get_their_own_services(tmp_path):
    box, _, runner = _box(tmp_path, {NAME: {80: "http"}, OTHER: {8443: "https"}})
    scanned = {}
    for i, name in enumerate((NAME, OTHER)):
        _recon(box, name, 1 + 3 * i)
        before = len(runner.calls)
        result = box.execute(ToolAction("nuclei", name, {}), iteration=3 + 3 * i)
        assert result.outcome is Outcome.EXECUTED, result.decision.reason
        web = [a for a, _ in runner.calls[before:] if runner.kind(a) == "web"]
        scanned[name] = [(value_after(a, "-u"), value_after(a, "-H")) for a in web]
    assert scanned == {NAME: [("http://203.0.113.5:80", f"Host: {NAME}")],
                       OTHER: [("https://203.0.113.5:8443", f"Host: {OTHER}")]}


def test_the_window_check_is_sized_for_the_services_before_the_gate(tmp_path):
    box, _, runner = _box(tmp_path, {NAME: {80: "http", 443: "https", 5000: "http"}})
    _recon(box, NAME)
    soon = datetime.now(timezone.utc) + timedelta(seconds=200)
    result = box.execute(ToolAction("nuclei", NAME, {}), iteration=3, not_after=soon)
    assert result.outcome is Outcome.DENIED and "needs at least 270s for 3 services" in result.decision.reason
    assert runner.calls == []
    assert box.execute(ToolAction("nuclei", NAME, {"port": 80}), iteration=4,
                       not_after=soon).outcome is Outcome.EXECUTED


# --- the report -------------------------------------------------------------------------

def test_a_redirect_to_a_scanned_service_counts_as_assessed():
    from types import SimpleNamespace as NS
    out, _ = _run([("http", 80), ("https", 443)])
    action = NS(tool="nuclei", executed=True, status="ok", target=NAME, scanned_ip=IP, coverage=out.findings["coverage"])
    assert {(NAME, "http", 80), (IP, "https", 443)} <= _assessed_origins(NS(actions=[action]))
    bare, _ = _run([])
    action.coverage = bare.findings["coverage"]
    assert _assessed_origins(NS(actions=[action])) == set()


def test_stored_coverage_without_the_new_facts_reads_as_before():
    old = {"templates_pin": "v10.5.1", "url": IP, "tags": ["tech"], "excluded_tags": ["vuln"], "template_ids": 0,
           "severity": ["info"], "templates_loaded": 2820, "follows_redirects": False}
    text = plugin.coverage_text(old)
    assert "80 and 443" not in text and "scanned" not in text


# --- the bundled list -------------------------------------------------------------------

@pytest.mark.parametrize("block,ports", [
    ({"path": ["{{BaseURL}}:9091/healthz"]}, [9091]),
    ({"path": ["https://{{Host}}:5814/autopass", "{{RootURL}}:9001"]}, [5814, 9001]),
    ({"path": ["http://{{Host}}/x"]}, [80]),
    ({"raw": ["@Host: {{Host}}:9780\nPOST /x HTTP/1.1\nHost: {{Hostname}}\n"]}, [9780]),
    ({"raw": ["@timeout: 20s\nGET http://{{Hostname}}:81/x HTTP/1.1\nHost: x\n"]}, [81]),
    ({"path": ["{{BaseURL}}/a:80", "http://{{Hostname}}/version"]}, []),
    ({"path": ["{{BaseURL}}/x"], "body": "url=https://{{Host}}:443@x"}, []),
    ({"raw": ["GET / HTTP/1.1\nHost: {{Hostname}}:6066\n"]}, []),
    ({"path": None, "raw": [3]}, []),
])
def test_a_templates_own_ports_are_read_from_where_its_requests_go(block, ports):
    assert template_fixed_ports({"id": "t", "http": [block]}) == ports


def test_the_scan_lists_ids_and_skips_malformed_files(tmp_path):
    (tmp_path / "a.yaml").write_text("id: a\nhttp:\n  - path: ['{{BaseURL}}:81']\n", encoding="utf-8")
    (tmp_path / "b.yaml").write_text("id: b\nhttp:\n  - path: ['{{BaseURL}}/x']\n", encoding="utf-8")
    (tmp_path / "c.yaml").write_text("id: [\nhttp: {{", encoding="utf-8")
    assert scan_template_dir_for_fixed_ports(tmp_path) == {"a": [81]}
