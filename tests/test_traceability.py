# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tracing a run's evidence to its audit log: every entry written during a run
carries ``parameters.run_id``; each action row holds the seq of its gate decision
and execution entries; ``finding_actions`` lists every action that recorded a
finding; ``finding_history`` keeps a finding as it was before a re-record or the
close-time rating, with the change's audit entry; and a store made before these
tables opens and reads. Fake tools; no subprocess, no network."""

from __future__ import annotations

import hashlib
import shutil
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from op06d.audit import AuditError, AuditLog, read_log, verify_log
from op06d.cli import run_engagement
from op06d.evidence import HISTORY_ADJUSTED, HISTORY_RERECORDED, EvidenceStore
from op06d.engagement import load_engagement
from op06d.nmap_tool import NmapTool
from op06d.normalize import Asset, Category, NormalizedResult, Provenance, Severity, tool_finding
from op06d.report import build_report, render_markdown
from op06d.toolchain import TOOLCHAIN_ENV
from op06d.tools import ExecutionResult, Outcome, Risk, ToolAction, ToolOutput
from op06d.gate import ALLOWED, GateDecision

ROOT = Path(__file__).resolve().parents[1]
IP = "203.0.113.5"
OUT = "198.51.100.7"


@pytest.fixture(autouse=True)
def _host_mode(monkeypatch):
    monkeypatch.delenv(TOOLCHAIN_ENV, raising=False)


def _engagement(tmp_path: Path) -> Path:
    now = datetime.now(timezone.utc)
    data = {
        "engagement": "trace-test",
        "authorization": {
            "client": "Test Client", "signed_scope_ref": "SOW-1", "authorized_by": "ops@example.com",
            "window": [(now - timedelta(hours=1)).isoformat(), (now + timedelta(hours=2)).isoformat()],
        },
        "scope": {"in_scope": [IP], "out_of_scope": [OUT]},
        "intensity": {"max_rps": 50, "destructive": False},
        "objective": "recon",
    }
    path = tmp_path / "engagement.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


class FakeNmap:
    """nmap-shaped output: one HTTP service on port 80, its banner from ``banners``
    by call (the last one repeats), which the close-time rules rate."""

    name, description, risk, destructive = "nmap", "fake nmap", Risk.ACTIVE_RECON, False
    allowed_parameters = frozenset({"ports", "profile"})
    open_tcp_ports = staticmethod(NmapTool.open_tcp_ports)

    def __init__(self, banners=("FakeHTTP",)):
        self.banners, self.calls = list(banners), 0

    def risk_for(self, parameters):
        return Risk.INTRUSIVE if parameters.get("profile") == "aggressive" else Risk.ACTIVE_RECON

    def run(self, target, parameters, *, hostname=None, deadline=None):
        banner = self.banners[min(self.calls, len(self.banners) - 1)]
        self.calls += 1
        findings = {
            "scanner": "nmap", "version": "7.93",
            "hosts": [{
                "status": "up", "addresses": [{"address": target, "type": "ipv4"}], "hostnames": [],
                "ports": [{"port": 80, "protocol": "tcp", "state": "open", "reason": "syn-ack",
                           "service": {"name": "http", "product": banner, "version": "1.0",
                                       "extrainfo": "", "tunnel": "", "cpe": []}}],
            }],
            "summary": {"hosts_up": 1, "hosts_down": 0, "hosts_total": 1, "elapsed_seconds": 0.1},
        }
        return ToolOutput(findings, raw=f"<raw {banner}/>", status="ok")


def _run(tmp_path, actions, tool=None):
    summary = run_engagement(_engagement(tmp_path), tmp_path / "out", tools=[tool or FakeNmap()],
                             non_interactive=True, resolver=lambda h: [IP], planner=lambda eng: actions,
                             run_now=True)
    return summary, EvidenceStore(summary.evidence_db_path), read_log(summary.audit_log_path)


ACTIONS = [ToolAction("nmap", IP, {"ports": "80"}),  # executed
           ToolAction("nmap", OUT, {"ports": "80"}),  # denied at the gate
           ToolAction("nmap", IP, {"profile": "aggressive"})]  # needs approval: declined (non-interactive)


# --- the run context ---------------------------------------------------------------------------

def test_every_audit_entry_of_a_run_carries_its_run_id(tmp_path):
    summary, _, entries = _run(tmp_path, ACTIONS)
    start = next(n for n, e in enumerate(entries) if e.event == "run_started")
    assert start > 0 and all("run_id" not in e.parameters for e in entries[:start])  # log_opened
    during = entries[start:]
    assert {e.event for e in during} >= {"run_started", "run_brief", "gate_decision", "approval",
                                         "action_executed", "finding_adjusted", "findings_merged"}
    assert all(e.parameters.get("run_id") == summary.run_id for e in during)


def test_a_mismatched_run_id_is_refused_and_writes_nothing(tmp_path):
    log = AuditLog(tmp_path / "e.audit.jsonl", "e")
    log.set_run("run-a")
    log.record("note", parameters={"run_id": "run-a"})
    with pytest.raises(AuditError, match="names run 'run-b'"):
        log.record("note", parameters={"run_id": "run-b"})
    log.record("note")  # the log is still usable
    log.clear_run()
    log.record("note")
    assert [e.parameters.get("run_id") for e in read_log(log.path)] == ["run-a", "run-a", None]


@pytest.mark.parametrize("name", ["lab/captures/audit/rc-lab-2026-11.audit.jsonl",
                                  "lab/captures/e2e-audit/rc-lab-2026-11.audit.jsonl"])
def test_logs_written_before_the_run_context_still_verify_and_extend(tmp_path, name):
    copy = tmp_path / Path(name).name
    shutil.copyfile(ROOT / name, copy)
    n = verify_log(copy)
    old = read_log(copy)
    log = AuditLog(copy, old[0].engagement)
    log.set_run("run-x")
    log.record("note")
    assert verify_log(copy) == n + 1 and read_log(copy)[:n] == old


# --- actions <-> audit entries -----------------------------------------------------------------

def test_each_action_row_points_at_its_gate_and_execution_entries(tmp_path):
    summary, store, entries = _run(tmp_path, ACTIONS)
    by_seq = {e.seq: e for e in entries}
    actions = store.list_actions(summary.run_id)
    assert [a.outcome for a in actions] == ["executed", "denied", "declined"]
    for a in actions:
        gate = by_seq[a.gate_seq]
        assert gate.event == "gate_decision" and gate.tool == a.tool and gate.target == repr(a.target)
        assert gate.parameters["iteration"] == a.iteration and gate.parameters["run_id"] == summary.run_id
        if a.executed:
            done = by_seq[a.executed_seq]
            assert done.event == "action_executed" and done.tool == a.tool and done.target == repr(a.target)
            assert done.parameters["iteration"] == a.iteration and gate.seq < done.seq
        else:
            assert a.executed_seq is None
    assert by_seq[actions[1].gate_seq].allowed is False
    # declined: the gate allowed it, the operator's answer is the approval entry after it
    assert by_seq[actions[2].gate_seq].allowed is True
    approval = by_seq[actions[2].gate_seq + 1]
    assert approval.event == "approval" and approval.allowed is False


def test_every_action_that_recorded_a_finding_is_listed(tmp_path):
    summary, store, _ = _run(tmp_path, [ToolAction("nmap", IP, {"ports": "80"}),
                                        ToolAction("nmap", IP, {"ports": "80,443"})])
    [finding] = store.list_findings(summary.run_id)
    executed = [a.action_id for a in store.list_actions(summary.run_id)]
    assert [r.action_id for r in store.list_finding_actions(summary.run_id, finding.finding_id)] == executed
    assert finding.action_id == executed[-1]
    # the same content twice: no re-record, only the close-time rating in the history
    assert [h.kind for h in store.list_finding_history(summary.run_id)] == [HISTORY_ADJUSTED]


# --- adjusted at close ---------------------------------------------------------------------------

def test_a_finding_the_close_rates_has_its_audit_entry_and_its_original_in_history(tmp_path):
    summary, store, entries = _run(tmp_path, ACTIONS[:1])
    [finding] = store.list_findings(summary.run_id)
    [adjusted] = [e for e in entries if e.event == "finding_adjusted"]
    p = adjusted.parameters
    assert p["finding_id"] == finding.finding_id and p["rule_id"] == "cleartext-http-unchecked-port-80"
    assert p["severity"] == ["info", "info"] and p["category"] == ["service", "misconfiguration"]
    assert p["description_sha256"][0] != p["description_sha256"][1]
    assert adjusted.seq < next(e.seq for e in entries if e.event == "findings_merged")
    [h] = store.list_finding_history(summary.run_id, finding.finding_id)
    assert (h.n, h.kind, h.rule_id, h.audit_seq, h.action_id) == (
        1, HISTORY_ADJUSTED, "cleartext-http-unchecked-port-80", adjusted.seq, finding.action_id)
    assert h.snapshot["category"] == "service" and finding.category == "misconfiguration"
    assert h.snapshot["description"] != finding.description and "severity_rule" not in h.snapshot["evidence"]
    old = h.snapshot["description"]
    assert p["description_sha256"] == [hashlib.sha256(old.encode()).hexdigest() if old is not None else None,
                                       hashlib.sha256(finding.description.encode()).hexdigest()]


def test_the_report_reads_none_of_the_trace(tmp_path):
    summary, store, _ = _run(tmp_path, ACTIONS)
    report = render_markdown(build_report(store.reconstruct_run(summary.run_id)))
    with closing(sqlite3.connect(summary.evidence_db_path)) as conn, conn:
        conn.execute("DELETE FROM finding_history")
        conn.execute("DELETE FROM finding_actions")
        conn.execute("UPDATE actions SET gate_seq=NULL, executed_seq=NULL")
    assert render_markdown(build_report(store.reconstruct_run(summary.run_id))) == report


# --- re-recorded -------------------------------------------------------------------------------

def test_a_later_action_with_different_content_keeps_the_previous_version(tmp_path):
    tool = FakeNmap(banners=("FakeHTTP", "OtherHTTP"))
    summary, store, entries = _run(tmp_path, [ToolAction("nmap", IP, {"ports": "80"}),
                                              ToolAction("nmap", IP, {"ports": "80,443"})], tool)
    first, second = store.list_actions(summary.run_id)
    [finding] = store.list_findings(summary.run_id)
    [rerecorded] = [e for e in entries if e.event == "finding_rerecorded"]
    p = rerecorded.parameters
    assert (p["finding_id"], p["previous_action_id"], p["action_id"]) == (
        finding.finding_id, first.action_id, second.action_id)
    assert "title" in p["changed"] and "evidence" in p["changed"] and p["run_id"] == summary.run_id
    assert first.executed_seq < rerecorded.seq < second.executed_seq + 2
    rerecord, adjusted = store.list_finding_history(summary.run_id, finding.finding_id)
    assert (rerecord.n, rerecord.kind, rerecord.action_id, rerecord.audit_seq) == (
        1, HISTORY_RERECORDED, first.action_id, rerecorded.seq)
    assert "FakeHTTP" in rerecord.snapshot["title"] and "OtherHTTP" in finding.title
    assert (adjusted.n, adjusted.kind, adjusted.action_id) == (2, HISTORY_ADJUSTED, second.action_id)
    assert "OtherHTTP" in adjusted.snapshot["title"]


def _finding(banner="A", severity=Severity.INFO):
    return tool_finding("nmap", Category.SERVICE, f"Open 80/tcp - {banner}", severity,
                        Asset(ip=IP, port=80, protocol="tcp"), None, {"banner": banner},
                        Provenance(engagement="e", scanner="nmap"), key="80/tcp")


def _nr(findings):
    return NormalizedResult(findings=findings, provenance=Provenance(engagement="e", scanner="nmap"))


def _store_with_actions(tmp_path, n):
    store = EvidenceStore(tmp_path / "evidence.db")
    run_id = store.start_run(load_engagement(ROOT / "examples" / "engagement.yaml"))
    action = ToolAction("nmap", IP, {})
    ids = [store.record_action(run_id, ExecutionResult(action, Outcome.EXECUTED,
                                                       GateDecision(IP, True, "ok", ALLOWED, ()), True),
                               iteration=i) for i in range(1, n + 1)]
    return store, run_id, ids


def test_an_identical_re_record_adds_only_a_finding_actions_row(tmp_path):
    store, run_id, (a1, a2) = _store_with_actions(tmp_path, 2)
    calls = []
    for action_id in (a1, a2):
        store.record_findings(run_id, action_id, _nr([_finding()]),
                              on_rerecorded=lambda change: calls.append(change) or 7)
    assert calls == [] and store.list_finding_history(run_id) == []
    assert [r.action_id for r in store.list_finding_actions(run_id)] == [a1, a2]


def test_a_failed_audit_write_records_nothing_of_the_re_record(tmp_path):
    store, run_id, (a1, a2) = _store_with_actions(tmp_path, 2)
    store.record_findings(run_id, a1, _nr([_finding("A")]))

    def refuse(change):
        raise AuditError("disk full")

    with pytest.raises(AuditError):
        store.record_findings(run_id, a2, _nr([_finding("B")]), on_rerecorded=refuse)
    [row] = store.list_findings(run_id)
    assert row.title.endswith("A") and row.action_id == a1 and store.list_finding_history(run_id) == []
    assert [r.action_id for r in store.list_finding_actions(run_id)] == [a1]


# --- the original of every finding ---------------------------------------------------------------

def test_every_findings_first_version_is_recovered_from_the_store_alone(tmp_path):
    store, run_id, (a1, a2, a3) = _store_with_actions(tmp_path, 3)
    first = {"A": _finding("A"), "B": tool_finding(
        "nuclei", Category.TECHNOLOGY, "php-detect", Severity.INFO, Asset(ip=IP), None, {"t": 1},
        Provenance(engagement="e", scanner="nuclei"), key="php")}
    store.record_findings(run_id, a1, _nr(list(first.values())))
    original = {r.finding_id: r for r in store.list_findings(run_id)}
    store.record_findings(run_id, a2, _nr([_finding("A2")]))
    store.record_findings(run_id, a3, _nr([_finding("A3", Severity.LOW)]))
    store.update_findings(run_id, [_finding("A3", Severity.MEDIUM)])
    assert [(h.n, h.kind) for h in store.list_finding_history(run_id, first["A"].finding_id)] == [
        (1, HISTORY_RERECORDED), (2, HISTORY_RERECORDED), (3, HISTORY_ADJUSTED)]
    recovered = {r.finding_id: r for r in store.original_findings(run_id)}
    assert recovered == original  # A from its n=1 snapshot, B unchanged


# --- an older store ------------------------------------------------------------------------------

def test_a_store_made_before_the_trace_opens_and_reads(tmp_path):
    summary, _, _ = _run(tmp_path, ACTIONS[:1])
    path = summary.evidence_db_path
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("DROP TABLE finding_history")
        conn.execute("DROP TABLE finding_actions")
        conn.execute("ALTER TABLE actions DROP COLUMN gate_seq")
        conn.execute("ALTER TABLE actions DROP COLUMN executed_seq")
    store = EvidenceStore(path)  # opening adds them back, NULL for the old rows
    [action] = store.list_actions(summary.run_id)
    assert (action.gate_seq, action.executed_seq) == (None, None)
    assert store.list_finding_actions(summary.run_id) == [] and store.list_finding_history(summary.run_id) == []
    assert store.original_findings(summary.run_id) == store.list_findings(summary.run_id)
    build_report(store.reconstruct_run(summary.run_id))
    EvidenceStore(path)  # and opening it again changes nothing
