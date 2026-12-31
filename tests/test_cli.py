# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for the `op06d` CLI and its operator-approval wiring.

Uses fake nmap/nuclei tools (no real subprocess, no real network) and a
fake DNS resolver (no real DNS lookup) injected into ``run_engagement``, so
this exercises the full wiring - gate, toolbox, audit log, evidence store,
normalizer, report - deterministically and offline.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from op06d.audit import read_log, verify_log
from op06d.cli import RunSummary, build_parser, main, run_engagement
from op06d.evidence import EvidenceStore
from op06d.report import build_report
from op06d.toolchain import TOOLCHAIN_ENV
from op06d.nmap_tool import NmapTool
from op06d.tools import Outcome, Risk, ToolAction, ToolOutput


@pytest.fixture(autouse=True)
def _host_mode(monkeypatch):
    """These tests exercise the CLI on a host. The scanner image sets the
    toolchain variable, which puts the CLI in image mode (baked versions, output
    only on a mounted volume); tests/test_toolchain.py covers that mode."""
    monkeypatch.delenv(TOOLCHAIN_ENV, raising=False)


# --- fakes: no subprocess, no network ----------------------------------------


class FakeNmapTool:
    name = "nmap"
    description = "fake nmap for tests"
    risk = Risk.ACTIVE_RECON
    destructive = False
    allowed_parameters = frozenset({"profile", "ports", "scripts"})
    open_tcp_ports = staticmethod(NmapTool.open_tcp_ports)

    def __init__(self):
        self.calls: list[tuple[str, dict, str | None]] = []

    def risk_for(self, parameters):
        return Risk.INTRUSIVE if parameters.get("profile") == "aggressive" else Risk.ACTIVE_RECON

    def run(self, target, parameters, *, hostname=None, deadline=None):
        self.calls.append((target, dict(parameters), hostname))
        findings = {
            "scanner": "nmap", "version": "7.93",
            "hosts": [{
                "status": "up",
                "addresses": [{"address": target, "type": "ipv4"}],
                "hostnames": [],
                "ports": [{
                    "port": 80, "protocol": "tcp", "state": "open", "reason": "syn-ack",
                    "service": {"name": "http", "product": "FakeHTTP", "version": "1.0",
                                "extrainfo": "", "tunnel": "", "cpe": []},
                }],
            }],
            "summary": {"hosts_up": 1, "hosts_down": 0, "hosts_total": 1, "elapsed_seconds": 0.1},
        }
        if hostname:
            findings["target_hostname"] = hostname
        return ToolOutput(findings, raw="<fake-nmap-xml/>", status="ok")


class FakeNucleiTool:
    name = "nuclei"
    description = "fake nuclei for tests"
    risk = Risk.ACTIVE_RECON
    destructive = False
    allowed_parameters = frozenset({"severity", "tags", "template_ids", "port", "scheme"})

    def __init__(self):
        self.calls: list[tuple[str, dict, str | None]] = []

    def run(self, target, parameters, *, hostname=None, deadline=None):
        self.calls.append((target, dict(parameters), hostname))
        findings = {
            "scanner": "nuclei", "templates_pin": "v10.5.1",
            "selection": {"severity": ["info"], "tags": ["tech"], "template_ids": []},
            "out_of_band": "off",
            "findings": [{
                "template_id": "fake-tech-detect", "name": "Fake Tech Detect", "severity": "info",
                "tags": ["tech"], "description": "", "type": "http", "host": target,
                "matched_at": f"http://{target}", "ip": "203.0.113.5", "matcher_name": "",
                "extracted": [], "references": [], "cve": "", "cvss_score": None,
                "timestamp": "2026-11-07T00:00:00Z",
            }],
            "summary": {"findings": 1, "off_target": 0, "unparsed_lines": 0},
        }
        if hostname:
            findings["target_hostname"] = hostname
        return ToolOutput(findings, raw="{}", status="ok")


class FakeHttpxTool:
    """httpx as the toolbox sees it: no parameters, ports from the run; every
    port answers HTTP 200."""

    name = "httpx"
    description = "fake httpx for tests"
    risk = Risk.ACTIVE_RECON
    destructive = False
    allowed_parameters = frozenset()
    open_ports_from_run = "probe the open TCP ports nmap found for this address in this run"

    def __init__(self):
        self.calls: list[tuple[str, tuple[int, ...], str | None]] = []

    def run(self, target, parameters, *, hostname=None, deadline=None, open_ports=()):
        self.calls.append((target, tuple(open_ports), hostname))
        results = [{"answered": True, "port": p, "url": f"http://{target}:{p}", "scheme": "http",
                    "status_code": 200, "title": "Fake page", "server": "FakeHTTP/1.0"} for p in open_ports]
        findings = {
            "scanner": "httpx", "version": "1.13.1", "target": target, "ports": list(open_ports),
            "results": results, "summary": {"ports": len(open_ports), "http": len(results)},
            "coverage": {"ports": list(open_ports), "follows_redirects": False},
        }
        if hostname:
            findings["target_hostname"] = hostname
        return ToolOutput(findings, raw="{}", status="ok")

    @staticmethod
    def http_services(findings):
        return {findings["target"]: [(r["scheme"], r["port"]) for r in findings["results"] if r["answered"]]}


class FakeFfufTool:
    """ffuf as the toolbox sees it: no parameters, HTTP(S) services from the
    run; every service has one path, /admin, answering 200."""

    name = "ffuf"
    description = "fake ffuf for tests"
    risk = Risk.ACTIVE_RECON
    destructive = False
    allowed_parameters = frozenset()
    http_services_from_run = "discover GET paths on the HTTP(S) services httpx confirmed for this target in this run"

    def __init__(self):
        self.calls: list[tuple[str, tuple[tuple[str, int], ...], str | None]] = []

    def run(self, target, parameters, *, hostname=None, deadline=None, http_services=()):
        self.calls.append((target, tuple(http_services), hostname))
        services = [{"url": f"{s}://{target}:{p}/", "scheme": s, "port": p, "requests": 3, "planned_requests": 3,
                     "errors": 0, "calibration": {"calibrated": True, "filters": []},
                     "results": [{"url": f"{s}://{target}:{p}/admin", "path": "/admin", "status": 200,
                                  "size": 10, "words": 2, "lines": 1}]} for s, p in http_services]
        findings = {"scanner": "ffuf", "version": "2.3.0", "target": target, "services": services,
                    "coverage": {"services": services, "wordlist": {"name": "test", "entries": 1, "files": []},
                                 "rate": 20, "follows_redirects": False}}
        if hostname:
            findings["target_hostname"] = hostname
        return ToolOutput(findings, raw="{}", status="ok")


def _fake_resolver(host: str) -> list[str]:
    return ["203.0.113.5"]


def _write_engagement(path: Path, *, in_scope: list[str], out_of_scope: list[str] | None = None,
                      name_and_ip: str | None = None) -> Path:
    now = datetime.now(timezone.utc)
    data = {
        "engagement": "cli-test-2026-11",
        "authorization": {
            "client": "Test Client",
            "signed_scope_ref": "SOW-TEST-1",
            "authorized_by": "tester@example.com",
            "window": [
                (now - timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
                (now + timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
            ],
        },
        "scope": {"in_scope": in_scope, "out_of_scope": out_of_scope or []},
        "intensity": {"max_rps": 20, "destructive": False,
                      **({"name_and_ip": name_and_ip} if name_and_ip else {})},
        "objective": "CLI end-to-end test",
    }
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


# --- end-to-end -----------------------------------------------------------------

def test_run_engagement_end_to_end_produces_report_evidence_and_valid_audit_log(tmp_path):
    eng_path = _write_engagement(tmp_path / "engagement.yaml", in_scope=["app.example.test"])
    out_dir = tmp_path / "out"

    httpx, ffuf = FakeHttpxTool(), FakeFfufTool()
    summary = run_engagement(
        eng_path, out_dir,
        tools=[FakeNmapTool(), httpx, ffuf, FakeNucleiTool()],
        resolver=_fake_resolver,
        non_interactive=True, run_now=True,
    )

    assert isinstance(summary, RunSummary)
    assert summary.executed == 4  # nmap, httpx, ffuf and nuclei, all on the one hostname
    assert httpx.calls == [("203.0.113.5", (80,), "app.example.test")]  # the port nmap found open
    assert ffuf.calls == [("203.0.113.5", (("http", 80),), "app.example.test")]  # the service httpx confirmed
    assert summary.denied == 0
    assert summary.declined == 0
    # nmap's port 80 (low: httpx saw it serve content in cleartext), httpx's, ffuf's and nuclei's (info)
    assert summary.severity_counts == {"info": 3, "low": 1}

    assert summary.report_html_path.exists()
    html = summary.report_html_path.read_text(encoding="utf-8")
    assert "<html" in html
    assert "app.example.test" in html or "203.0.113.5" in html

    assert summary.evidence_db_path.exists()
    store = EvidenceStore(summary.evidence_db_path)
    run_row = store.get_run(summary.run_id)
    assert run_row is not None
    assert run_row.status == "completed"
    assert run_row.audit_log_sha256 is not None

    actions = store.list_actions(summary.run_id)
    assert len(actions) == 4
    findings = store.list_findings(summary.run_id)
    assert len(findings) == 4

    # The audit entry of the ffuf action records the services it was given.
    [ffuf_run] = [e for e in read_log(summary.audit_log_path)
                  if e.event == "action_executed" and e.tool == "ffuf"]
    assert "http_services=http://203.0.113.5:80" in ffuf_run.reason

    assert summary.audit_log_path.exists()
    assert verify_log(summary.audit_log_path) > 0


class MixedSeverityNucleiTool(FakeNucleiTool):
    """Three findings at three severities, so the count comparison covers more than info."""

    def run(self, target, parameters, *, hostname=None, deadline=None):
        out = super().run(target, parameters, hostname=hostname)
        base = out.findings["findings"][0]
        out.findings["findings"] = [
            base,
            {**base, "template_id": "fake-exposed-panel", "name": "Fake Exposed Panel", "severity": "medium"},
            {**base, "template_id": "fake-weak-config", "name": "Fake Weak Config", "severity": "high"},
        ]
        out.findings["summary"]["findings"] = 3
        return out


def _every_entry_twice(eng):
    """nmap and nuclei on every in-scope entry, so a host listed by name and by IP
    is scanned twice and every finding is produced twice."""
    return [ToolAction(tool, entry, {"profile": "service"} if tool == "nmap" else {}, reason="test")
            for entry in eng.scope.in_scope for tool in ("nmap", "nuclei")]


def test_the_same_finding_from_two_actions_counts_once(tmp_path):
    eng_path = _write_engagement(tmp_path / "engagement.yaml", in_scope=["app.example.test", "203.0.113.5"])

    summary = run_engagement(
        eng_path, tmp_path / "out", tools=[FakeNmapTool(), FakeNucleiTool()],
        resolver=_fake_resolver, non_interactive=True, planner=_every_entry_twice, run_now=True,
    )

    assert summary.executed == 4
    # nmap's port, a finding about the address, is one; nuclei's web finding is one per requested host name
    findings = EvidenceStore(summary.evidence_db_path).list_findings(summary.run_id)
    assert sorted(f.source_tool for f in findings) == ["nmap", "nuclei", "nuclei"]
    assert summary.severity_counts == {"info": 3}


def test_summary_severity_counts_match_the_report(tmp_path):
    eng_path = _write_engagement(tmp_path / "engagement.yaml", in_scope=["app.example.test", "203.0.113.5"])

    summary = run_engagement(
        eng_path, tmp_path / "out", tools=[FakeNmapTool(), MixedSeverityNucleiTool()],
        resolver=_fake_resolver, non_interactive=True, run_now=True,
    )

    with EvidenceStore.open(summary.evidence_db_path) as store:
        report = build_report(store.reconstruct_run(summary.run_id))
    report_counts = {c.severity: c.count for c in report.executive_summary.severity_counts if c.count}
    assert summary.severity_counts == report_counts
    assert sum(summary.severity_counts.values()) == report.executive_summary.total_findings
    assert set(summary.severity_counts) == {"info", "medium", "high"}


def _name_and_ip_run(tmp_path, mode=None):
    eng_path = _write_engagement(tmp_path / "engagement.yaml", in_scope=["app.example.test", "203.0.113.5"],
                                 name_and_ip=mode)
    nmap, httpx, ffuf, nuclei = FakeNmapTool(), FakeHttpxTool(), FakeFfufTool(), FakeNucleiTool()
    lines: list[str] = []

    def notice(line):
        assert not (nmap.calls or httpx.calls or ffuf.calls or nuclei.calls), "start-up lines come before any action"
        lines.append(line)

    summary = run_engagement(
        eng_path, tmp_path / "out", tools=[nmap, httpx, ffuf, nuclei], resolver=_fake_resolver,
        non_interactive=True, notice=notice, run_now=True,
    )
    return summary, nmap, nuclei, _startup(lines)


def _startup(lines):
    """The start-up lines: everything before the run brief, which follows them."""
    first = next(i for i, ln in enumerate(lines) if ln.startswith("brief: "))
    assert lines[-1] == "brief: RUN NOW from --run-now"
    return lines[:first]


def test_name_and_ip_once_scans_the_address_once_and_tells_the_operator(tmp_path):
    summary, nmap, nuclei, lines = _name_and_ip_run(tmp_path)

    assert [c[0] for c in nmap.calls] == ["203.0.113.5"]  # app.example.test, scanned on its pinned IP
    assert [(c[0], c[2]) for c in nuclei.calls] == [("203.0.113.5", "app.example.test")]
    assert summary.executed == 4 and summary.severity_counts == {"info": 3, "low": 1}
    assert lines == [
        f"run_id: {summary.run_id}",
        "scope: app.example.test and 203.0.113.5 resolve to the same address; nmap scans it once; "
        "httpx, ffuf and nuclei each scan app.example.test (203.0.113.5 default vhost "
        "not scanned; set name_and_ip: both to include it)",
        "plan: 1 nmap + 1 httpx + 1 ffuf + 1 nuclei",
    ]

    entries = read_log(summary.audit_log_path)
    [group] = [e for e in entries if e.event == "address_group"]
    assert group.parameters["name_and_ip"] == "once"
    assert group.parameters["entries"] == ["app.example.test", "203.0.113.5"]
    assert group.parameters["nuclei_targets"] == ["app.example.test"]
    assert group.parameters["httpx_targets"] == ["app.example.test"]
    assert group.parameters["ffuf_targets"] == ["app.example.test"]
    assert group.parameters["skipped_ips"] == ["203.0.113.5"]
    assert group.seq < min(e.seq for e in entries if e.event == "gate_decision")
    assert entries[0].parameters["intensity"]["name_and_ip"] == "once"
    verify_log(summary.audit_log_path)

    with EvidenceStore.open(summary.evidence_db_path) as store:
        report = build_report(store.reconstruct_run(summary.run_id))
    assert report.scope.name_and_ip == "once"
    [view] = report.scope.address_groups
    assert view.address == "203.0.113.5" and view.entry_targets == ["app.example.test"]
    [skip] = [i for i in report.limitations.issues if i.kind == "default_vhost_not_scanned"]
    assert skip.detail == (
        "203.0.113.5: httpx, ffuf and nuclei scanned app.example.test on this address, so the default virtual host of "
        "203.0.113.5 was not assessed by httpx, ffuf and nuclei. Setting intensity.name_and_ip: both in the engagement "
        "file covers it.")
    html = summary.report_html_path.read_text(encoding="utf-8")
    assert "intensity.name_and_ip: once" in html and "default virtual host of 203.0.113.5" in html


def test_name_and_ip_both_adds_the_web_tools_on_the_ip_and_no_skip_note(tmp_path):
    summary, nmap, nuclei, lines = _name_and_ip_run(tmp_path, "both")

    assert len(nmap.calls) == 1
    assert [(c[0], c[2]) for c in nuclei.calls] == [("203.0.113.5", "app.example.test"), ("203.0.113.5", None)]
    # nmap's port once; httpx's, ffuf's and nuclei's findings once for the name and once for the address
    assert summary.executed == 7 and summary.severity_counts == {"info": 6, "low": 1}
    assert lines[-1] == "plan: 1 nmap + 2 httpx + 2 ffuf + 2 nuclei"
    assert lines[1].endswith("nmap scans it once; httpx, ffuf and nuclei each scan both "
                             "(2 runs each for this address)")

    with EvidenceStore.open(summary.evidence_db_path) as store:
        report = build_report(store.reconstruct_run(summary.run_id))
    assert report.scope.name_and_ip == "both"
    assert not [i for i in report.limitations.issues if i.kind == "default_vhost_not_scanned"]


def test_a_scope_without_shared_addresses_prints_only_the_plan(tmp_path):
    eng_path = _write_engagement(tmp_path / "engagement.yaml", in_scope=["app.example.test"])
    lines: list[str] = []
    summary = run_engagement(eng_path, tmp_path / "out",
                             tools=[FakeNmapTool(), FakeHttpxTool(), FakeFfufTool(), FakeNucleiTool()],
                             resolver=_fake_resolver, non_interactive=True, notice=lines.append, run_now=True)
    assert _startup(lines) == [f"run_id: {summary.run_id}", "plan: 1 nmap + 1 httpx + 1 ffuf + 1 nuclei"]
    assert not [e for e in read_log(summary.audit_log_path) if e.event == "address_group"]


def test_audit_pin_fires_for_a_hostname_in_scope(tmp_path):
    eng_path = _write_engagement(tmp_path / "engagement.yaml", in_scope=["app.example.test"])
    out_dir = tmp_path / "out"

    summary = run_engagement(
        eng_path, out_dir, tools=[FakeNmapTool(), FakeNucleiTool()],
        resolver=_fake_resolver, non_interactive=True, run_now=True,
    )

    entries = read_log(summary.audit_log_path)
    pins = [e for e in entries if e.event == "dns_pinned"]
    assert len(pins) == 1
    assert "app.example.test" in pins[0].target


# --- unattended never auto-approves intrusive actions ---------------------------

def test_non_interactive_declines_an_intrusive_action_without_executing_it(tmp_path):
    eng_path = _write_engagement(tmp_path / "engagement.yaml", in_scope=["172.31.77.11"])
    out_dir = tmp_path / "out"
    nmap = FakeNmapTool()

    def intrusive_planner(engagement):
        return [ToolAction("nmap", "172.31.77.11", {"profile": "aggressive"}, reason="test: intrusive")]

    summary = run_engagement(
        eng_path, out_dir, tools=[nmap], planner=intrusive_planner,
        non_interactive=True, run_now=True,  # the acceptance criterion: unattended = deny
    )

    assert summary.executed == 0
    assert summary.declined == 1
    assert nmap.calls == []  # the tool was never actually invoked

    store = EvidenceStore(summary.evidence_db_path)
    actions = store.list_actions(summary.run_id)
    assert len(actions) == 1
    assert actions[0].outcome == "declined"
    assert actions[0].executed is False


def test_non_tty_also_declines_intrusive_action_even_without_non_interactive_flag(tmp_path):
    # Simulates a piped/unattended run that forgot --non-interactive: the
    # tty check alone must still prevent auto-approval.
    eng_path = _write_engagement(tmp_path / "engagement.yaml", in_scope=["172.31.77.11"])
    out_dir = tmp_path / "out"

    def intrusive_planner(engagement):
        return [ToolAction("nmap", "172.31.77.11", {"profile": "aggressive"}, reason="test: intrusive")]

    summary = run_engagement(
        eng_path, out_dir, tools=[FakeNmapTool()], planner=intrusive_planner,
        non_interactive=False, stdin_isatty=False, stdout_isatty=False, run_now=True,
    )
    assert summary.declined == 1
    assert summary.executed == 0


# --- refused (out-of-scope) action recorded -------------------------------------

def test_out_of_scope_action_is_denied_and_recorded_in_store_and_audit(tmp_path):
    eng_path = _write_engagement(
        tmp_path / "engagement.yaml", in_scope=["172.31.77.11"], out_of_scope=["1.1.1.1"],
    )
    out_dir = tmp_path / "out"

    def mixed_planner(engagement):
        return [
            ToolAction("nmap", "172.31.77.11", {"profile": "service"}, reason="in scope"),
            ToolAction("nmap", "1.1.1.1", {"profile": "service"}, reason="test: out of scope"),
        ]

    summary = run_engagement(
        eng_path, out_dir, tools=[FakeNmapTool()], planner=mixed_planner, non_interactive=True, run_now=True,
    )

    assert summary.executed == 1
    assert summary.denied == 1

    store = EvidenceStore(summary.evidence_db_path)
    actions = {a.target: a for a in store.list_actions(summary.run_id)}
    assert actions["1.1.1.1"].outcome == "denied"
    assert actions["1.1.1.1"].executed is False
    assert "deny" in actions["1.1.1.1"].gate_reason.lower()

    entries = read_log(summary.audit_log_path)
    assert any("1.1.1.1" in (e.target or "") and e.allowed is False for e in entries)


# --- CLI exit codes --------------------------------------------------------------

def test_cli_exits_zero_on_success(tmp_path, monkeypatch, capsys):
    eng_path = _write_engagement(tmp_path / "engagement.yaml", in_scope=["172.31.77.11"])
    out_dir = tmp_path / "out"

    # route through run_engagement with injected fakes by monkeypatching the
    # module-level default_tools target is overkill here; instead call main()
    # against a non-interactive run with no --template-dir (nmap only, real
    # NmapTool) would need a real `nmap` binary, so this CLI-level test checks
    # argument wiring and exit codes using plan_recon's own CIDR/host rules
    # against a target that denies cleanly without needing any real binary:
    # an out-of-scope-only engagement still exits 0 (zero actions planned is
    # not an error).
    empty_scope_path = tmp_path / "engagement_minimal.yaml"
    _write_engagement(empty_scope_path, in_scope=["*.example.test"])  # wildcard only -> no actions planned

    rc = main(["run", "--run-now", "--engagement", str(empty_scope_path), "--out", str(out_dir), "--non-interactive"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "run_id:" in out
    assert "findings: none" in out


def test_cli_exits_nonzero_with_clear_message_on_bad_engagement_path(tmp_path, capsys):
    missing = tmp_path / "does-not-exist.yaml"
    rc = main(["run", "--run-now", "--engagement", str(missing), "--out", str(tmp_path / "out"), "--non-interactive"])
    assert rc != 0
    err = capsys.readouterr().err
    assert "error" in err.lower()


def test_build_parser_run_subcommand_defaults():
    parser = build_parser()
    args = parser.parse_args(["run", "--engagement", "e.yaml", "--out", "o"])
    assert args.format == "html"
    assert args.non_interactive is False
    assert args.approval_timeout == 120.0
