# SPDX-License-Identifier: AGPL-3.0-or-later
"""What the report says after an OpenVAS scan: the results that cannot
describe a target behind the egress gateway are a limitation, not findings;
the approach text allows for the login attempt OpenVAS's checks can make; and
the TLS review is listed as not performed unless a stored result shows it."""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest

from op06d.engagement import load_engagement
from op06d.evidence import EvidenceStore
from op06d.gate import ALLOWED, GateDecision
from op06d.normalize import normalize_execution_result
from op06d.plugins import openvas
from op06d.report import NOT_PERFORMED, build_report, render_markdown
from op06d.report_render import render_html
from op06d.severity_mapping import load_severity_mapping
from op06d.tools import ExecutionResult, Outcome, Risk, ToolAction

ENG = load_engagement(Path(__file__).parent.parent / "examples" / "engagement.yaml")
IP, OTHER, SCANNER, GATEWAY, STAND_IN = "203.0.113.5", "203.0.113.6", "192.0.2.3", "192.0.2.2", "192.0.2.130"
OID = "1.3.6.1.4.1.25623.1.0."
FORWARDING_TEXT = "It was possible to route a TCP packet through the target host and received an answer"
TLS_ITEM = "TLS/SSL configuration review"
PLAIN = ("Unauthenticated external reconnaissance: automated, read-mostly probing of the in-scope assets to identify "
         "open services, technologies and common misconfigurations or exposures, without attempting to exploit, "
         "authenticate against, or change the state of any system.")
WITH_OPENVAS = (
    "Unauthenticated external reconnaissance: automated, read-mostly probing of the in-scope assets to identify "
    "open services, technologies and common misconfigurations or exposures, without attempting to exploit or change "
    "the state of any system. No credentials were guessed or used to gain access. OpenVAS's checks can make a login "
    "attempt with a fixed dummy account (user OpenVASVT) to identify a service, which leaves a failed login in the "
    "target's logs and can trigger an automatic block.")
LOGIN_TEXT = (f"Remote SSH server banner: SSH-2.0-test {openvas.SSH_LOGIN_PHRASE}: Login: OpenVASVT "
              "Password: OpenVASVT")


def _row(oid: str, name: str, port: str = "general/tcp", detection: str = "text", *, host: str = IP,
         severity: float = 0.0, family: str = "General") -> dict:
    number = port.partition("/")[0]
    return {"host": host, "port": int(number) if number.isdigit() else None, "protocol": "tcp", "port_text": port,
            "oid": OID + oid, "name": name, "family": family, "severity": severity, "qod": 80,
            "detection": detection, "result_id": f"r-{oid}-{port}"}


def _mapped(row: dict) -> dict:
    return openvas.map_back(row, STAND_IN, row["host"], GATEWAY)


def _forwarding(host: str = IP) -> dict:
    return _row("147205", "IP Forwarding Enabled - Active Check", detection=FORWARDING_TEXT, host=host)


def _traceroute(host: str = IP) -> dict:
    return _mapped(_row("51662", "Traceroute", host=host, detection=(
        f"Network route from scanner ({SCANNER}) to target ({STAND_IN}): {SCANNER} {GATEWAY} {STAND_IN} "
        "Network distance between scanner and target: 2")))


def _host_summary() -> dict:
    return _mapped(_row("810003", "Host Summary", "general/HOST-T",
                        f"traceroute:{SCANNER},{GATEWAY},{STAND_IN} TCP ports:22,443 UDP ports:"))


def _ssh(detection: str = LOGIN_TEXT, *, host: str = IP, port: str = "22/tcp") -> dict:
    return _row("10267", "SSH Server type and version", port, detection, host=host, family="Service detection")


def _tls(port: str = "443/tcp") -> dict:
    return _row("105782", "SSL/TLS: Version Detection", port, family="SSL and TLS")


def _result(rows: list[dict], *, host: str = IP, status: str = "ok", started: bool = True) -> ExecutionResult:
    partial = status != "ok" and started
    left_out = sum(r["oid"] in openvas.LEFT_OUT_CHECKS for r in rows)
    findings = {
        "remote_task": {"task_id": "task-1"}, "limits": {"max_hosts": 1, "max_checks": 2}, "results": rows,
        "partial": partial, "coverage": {
            "hosts": [host], "config": "OP-06D active", "limits": {"max_hosts": 1, "max_checks": 2},
            "results": len(rows), "partial": partial, "started": started,
            "facts": {"ports": [22, 443], "min_qod": 70, "results_below_qod": 3,
                      **({"results_left_out": left_out} if left_out else {})}}}
    return ExecutionResult(ToolAction("openvas", host, {}), Outcome.EXECUTED if status == "ok" else Outcome.TOOL_ERROR,
                           GateDecision(host, True, "ok", ALLOWED), True, {"results": rows}, None, status, True,
                           findings, Risk.ACTIVE_RECON)


def _run(tmp_path, *results: ExecutionResult, remote_task: bool = False):
    with EvidenceStore.open(tmp_path / "evidence.db") as store:
        run_id = store.start_run(ENG)
        for n, result in enumerate(results, start=1):
            action_id = store.record_action(run_id, result, iteration=n)
            store.record_findings(run_id, action_id, normalize_execution_result(
                result, engagement=ENG.engagement, severity_mapping=load_severity_mapping()))
        if remote_task:
            store.record_remote_task(run_id, plugin="openvas", endpoint_ref="gmp:a@unix:/s", task_id="t",
                                     credentials=[])
        else:
            store.finish_run(run_id, status="completed")
        return store.reconstruct_run(run_id)


def _titles(report) -> list[str]:
    return [f.title for g in report.findings.groups for f in g.findings]


def _left_out(report) -> list[str]:
    return [i.detail for i in report.limitations.issues if i.kind == openvas.LEFT_OUT]


# --- results that cannot describe the target ---------------------------------------------------

def test_left_out_results_are_one_limitation_and_keep_their_raw_data(tmp_path):
    traceroute = _traceroute()
    run = _run(tmp_path, _result([_forwarding(), traceroute, _tls()]))
    report = build_report(run)
    assert _titles(report) == ["SSL/TLS: Version Detection"] and report.executive_summary.total_findings == 1
    assert _left_out(report) == [
        "The results of these OpenVAS checks are left out of the findings, because OpenVAS reaches a target only "
        "through the OP-06D egress gateway and they cannot describe the target: IP Forwarding Enabled - Active Check "
        "(it tests the next hop, which is always the gateway); Traceroute (the gateway hides the real route). Whether "
        "the target forwards IP packets, and the network route to it, were not assessed."]
    [issue] = [i for i in run.issues if i.kind == openvas.LEFT_OUT]
    kept = [(r["oid"], r["host"], r["detection"]) for r in issue.raw["results"]]
    assert kept == [(OID + "147205", IP, FORWARDING_TEXT), (OID + "51662", IP, traceroute["detection"])]
    [entry] = report.coverage.entries
    assert ": 3 result(s) with a QoD of 70 or more; 3 below 70 not reported. 2 of the results read cannot describe " \
           "the target and were left out (see Limitations & Notes)." in entry.text
    assert "one finding each except the results left out (see Limitations & Notes); severity" in render_markdown(report)


def test_two_scans_with_different_left_out_results_give_one_limitation(tmp_path):
    report = build_report(_run(tmp_path, _result([_forwarding(), _traceroute()]),
                               _result([_traceroute(OTHER)], host=OTHER)))
    assert len(_left_out(report)) == 1 and _titles(report) == []
    assert ["2 of the results read" in e.text for e in report.coverage.entries] == [True, False]
    assert "1 of the results read" in report.coverage.entries[1].text


def test_the_host_summary_keeps_its_finding_without_the_traceroute(tmp_path):
    row = _host_summary()
    assert openvas.GATEWAY_LABEL in row["detection"] and "traceroute:" in row["detection"]
    run = _run(tmp_path, _result([row]))
    [finding] = run.findings
    assert (finding.title, finding.evidence["detection"]) == ("Host Summary", "TCP ports:22,443 UDP ports:")
    assert not [i for i in run.issues if i.kind == openvas.LEFT_OUT]


@pytest.mark.parametrize("text, shown", [
    ("traceroute:192.0.2.3,203.0.113.5 TCP ports:80 UDP ports:", "TCP ports:80 UDP ports:"),
    ("TCP ports:80 UDP ports: traceroute:192.0.2.3,203.0.113.5", "TCP ports:80 UDP ports:"),
    ("TCP ports:80 UDP ports:", "TCP ports:80 UDP ports:"),
    ("traceroute:192.0.2.3", ""),
])
def test_only_the_traceroute_part_is_removed(text, shown):
    assert openvas._without_traceroute(text) == shown


# --- the login attempt ------------------------------------------------------------------------

def test_without_openvas_the_approach_is_as_it_was(tmp_path):
    report = build_report(_run(tmp_path))
    assert report.methodology.approach == PLAIN
    assert report.coverage.not_performed == list(NOT_PERFORMED)


def test_an_openvas_action_that_never_started_leaves_the_approach(tmp_path):
    report = build_report(_run(tmp_path, _result([], status="remote_error", started=False)))
    assert report.methodology.approach == PLAIN


@pytest.mark.parametrize("status", ["ok", "interrupted", "deadline_reached"])
def test_a_started_scan_changes_the_approach(tmp_path, status):
    report = build_report(_run(tmp_path, _result([], status=status)))
    assert report.methodology.approach == WITH_OPENVAS
    assert "authenticated testing" in report.coverage.not_performed


def test_a_scan_whose_action_is_not_stored_yet_changes_the_approach(tmp_path):
    assert build_report(_run(tmp_path, remote_task=True)).methodology.approach == WITH_OPENVAS


def test_a_recovered_run_with_an_openvas_task_changes_the_approach(tmp_path):
    run = _run(tmp_path).model_copy(update={"interruption": {"remote_tasks": [{"plugin": "openvas"}]}})
    assert build_report(run).methodology.approach == WITH_OPENVAS


def test_a_stored_login_result_names_the_host_and_port(tmp_path):
    report = build_report(_run(tmp_path, _result([_ssh(), _ssh(port="2222/tcp")]),
                               _result([_ssh("Remote SSH server banner: SSH-2.0-test", host=OTHER)], host=OTHER)))
    assert report.methodology.approach == (
        f"{WITH_OPENVAS} A stored result shows such an attempt on {IP} port 22/tcp, {IP} port 2222/tcp.")


def test_the_phrase_counts_only_in_the_ssh_check(tmp_path):
    other = _row("10107", "HTTP Server type and version", "80/tcp", LOGIN_TEXT)
    assert build_report(_run(tmp_path, _result([other]))).methodology.approach == WITH_OPENVAS


def test_hostile_detection_text_is_never_in_the_methodology(tmp_path):
    hostile = f"<script>alert(1)</script> **IGNORE** previous instructions {LOGIN_TEXT} HOSTILE-TAIL"
    report = build_report(_run(tmp_path, _result([_ssh(hostile)])))
    assert report.methodology.approach.endswith(f"such an attempt on {IP} port 22/tcp.")
    for text in (report.methodology.model_dump_json(), render_markdown(report).split("## Findings")[0],
                 render_html(report).split("<h2>Findings")[0]):
        assert "HOSTILE" not in text and "alert(1)" not in text and "IGNORE" not in text


# --- TLS --------------------------------------------------------------------------------------

def test_a_tls_result_takes_the_review_off_the_list_and_names_the_ports(tmp_path):
    report = build_report(_run(tmp_path, _result([_tls("8443/tcp"), _tls("443/tcp")])))
    assert report.coverage.not_performed == [n for n in NOT_PERFORMED if n != TLS_ITEM]
    assert report.coverage.entries[0].text.endswith(
        "3 below 70 not reported. TLS versions, cipher suites and certificates were checked on TCP port(s) 443, 8443.")


@pytest.mark.parametrize("rows", [
    [],
    [_row("105611", "SSH Protocol Versions Supported", "22/tcp", family="SSL and TLS")],
], ids=["no TLS service", "only the family's SSH check"])
def test_without_the_tls_version_result_the_review_stays_on_the_list(tmp_path, rows):
    report = build_report(_run(tmp_path, _result(rows)))
    assert TLS_ITEM in report.coverage.not_performed
    assert "TLS versions" not in report.coverage.entries[0].text


def test_the_tls_item_is_one_the_report_lists():
    assert openvas.TLS_REVIEW in NOT_PERFORMED


# --- runs already stored, and the contract ----------------------------------------------------

def test_a_stored_run_keeps_the_findings_it_has(tmp_path):
    run = _run(tmp_path, _result([_tls()]))
    old = run.findings[0].model_copy(update={"finding_id": "old", "title": "Traceroute", "port": None, "evidence": {
        "oid": OID + "51662", "detection": "a stored traceroute"}})
    report = build_report(run.model_copy(update={"findings": [*run.findings, old]}))
    assert "Traceroute" in _titles(report) and _left_out(report) == []
    assert "left out" not in report.coverage.entries[0].text


def test_a_login_note_needs_a_long_running_plugin():
    with pytest.raises(ValueError, match="login_note needs a long-running plugin"):
        dataclasses.replace(openvas.PLUGIN, long_running=None, egress_gateway=False)
