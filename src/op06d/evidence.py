# SPDX-License-Identifier: AGPL-3.0-or-later
"""The evidence store - a queryable index for one or more runs.

**Role (read this first).** This is NOT a second source of truth. The
audit log (``op06d.audit.AuditLog``: append-only, hash-chained JSONL)
remains the tamper-evident liability record. This store only *references*
that log - ``runs.audit_log_path`` / ``runs.audit_log_sha256`` (and, for a
run whose entries span a recovery of the log, ``runs.audit_segments_json``:
every segment it spans, with its SHA-256) - and is
itself rebuildable from the audit log plus the normalized findings. Its
job is reporting-shaped queries: list a run's actions, filter findings by
severity/category, reconstruct a whole run as one nested object for the
report generator. Nothing here ever supersedes what the audit log
says happened.

Inputs, built elsewhere:

* ``op06d.tools.ExecutionResult`` - one action.
* ``op06d.normalize.NormalizedResult`` / ``Finding`` - the
  findings + issues produced from one action's output.
* ``op06d.engagement.Engagement`` - the run's authorization, scope
  and intensity.

The schema, the row models and the queries are in ``op06d.evidence_read``, which
loads no tool code; this module adds the writes.

Storage: SQLite (stdlib ``sqlite3``), WAL journal mode, ``foreign_keys=ON``,
every write inside a transaction (``BEGIN IMMEDIATE`` so a writer queues
rather than racing another writer). No external dependency.

Redaction: action parameters are stored through the same
``op06d.tools.redact_parameters`` the toolbox and the audit log use - a
secret must never reach this database, including for denied/declined
actions.

Traceability: each action row holds the ``seq`` of its ``gate_decision``
audit entry and, when it ran, of its ``action_executed`` entry
(``gate_seq``, ``executed_seq``). ``finding_actions`` lists every action that
recorded each finding. ``finding_history`` keeps a finding as it was before
each change: a later action recording it again with different content
(``rerecorded``) or the severity mapping's nmap rules at close (``adjusted``),
each with the seq of its audit entry. A finding's first-recorded version is the
current row when it has no history, else its ``n = 1`` snapshot
(``original_findings``).

Upgrades: opening a store made by an earlier version adds the newer tables and
columns (``op06d.evidence_read``); rows written before them hold NULL there.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

from op06d.engagement import Engagement
from op06d.evidence_read import (  # noqa: F401 - the store's read side, importable from here too
    HISTORY_ADJUSTED,
    HISTORY_RERECORDED,
    SCHEMA,
    STATUS_COMPLETED,
    STATUS_CRASHED,
    STATUS_EXITED,
    STATUS_FAILED,
    STATUS_INCOMPLETE,
    STATUS_INTERRUPTED,
    STATUS_REFUSED,
    STATUS_RUNNING,
    STATUS_TARGETS_DEGRADED,
    ActionRow,
    ChildRow,
    EvidenceError,
    EvidenceReader,
    FindingActionRow,
    FindingHistoryRow,
    FindingRow,
    IssueRow,
    ReconstructedRun,
    RemoteTaskRow,
    RunCounts,
    RunRow,
    _finding_row,
    verified_copy,
)
from op06d.normalize import Finding, NormalizedResult
from op06d.redaction import scrub
from op06d.sanitize import sha256_of
from op06d.tools import ExecutionResult, redact_parameters

# The findings columns a re-record compares (everything but the row key and the action).
_CONTENT_COLUMNS = ("source_tool", "category", "title", "severity", "hostname", "ip", "port", "protocol",
                    "scheme", "description", "evidence_json", "references_json", "cve_json", "cvss_score",
                    "tags_json", "raw_sha256")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def action_coverage_of(findings: object) -> dict[str, Any] | None:
    """What a tool reported assessing: its result's ``coverage`` dict (the nmap
    and nuclei wrappers set it). None when the result has none."""
    coverage = findings.get("coverage") if isinstance(findings, dict) else None
    return dict(coverage) if isinstance(coverage, dict) and coverage else None


def _snapshot(row: sqlite3.Row) -> dict[str, Any]:
    """A findings row as ``finding_history`` keeps it (the ``FindingRow`` fields)."""
    return _finding_row(row).model_dump(mode="json")


def _description_sha256(text: str | None) -> str | None:
    return hashlib.sha256(text.encode("utf-8")).hexdigest() if text is not None else None


class EvidenceStore(EvidenceReader):
    """One SQLite file: the writes, on top of ``EvidenceReader``'s queries.
    Every public method opens its own short-lived connection (WAL + a busy timeout), so concurrent callers - even from
    different threads - serialize safely on the one writer instead of
    sharing a single ``sqlite3.Connection`` across threads (which the
    ``sqlite3`` module does not make safe on its own)."""

    def __init__(self, path: str | Path) -> None:
        super().__init__(path)
        self._ensure_schema()

    @classmethod
    @contextmanager
    def open(cls, path: str | Path) -> Iterator["EvidenceStore"]:
        """Context manager; creates the schema if absent (idempotent)."""
        store = cls(path)
        yield store

    @classmethod
    @contextmanager
    def read_snapshot(cls, path: str | Path) -> Iterator["EvidenceStore"]:
        """Read a store without writing to it or to its directory, from a
        private copy (``op06d.evidence_read.verified_copy``).

        Every normal connection sets ``journal_mode=WAL`` and needs the
        ``-wal``/``-shm`` files beside the database, so it fails on a store
        the reader may not write (a lab capture the scanner wrote as root on
        a native Linux bind mount). Committed rows still in the ``-wal`` are
        read, never dropped, and a run may be writing the store: the copy is
        of one moment, or ``StoreBusy`` (an ``EvidenceError``) is raised."""
        with verified_copy(path) as copy:
            yield cls(copy)

    # -- connection management -------------------------------------------

    @contextmanager
    def _write(self) -> Iterator[sqlite3.Connection]:
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except Exception:
                conn.execute("ROLLBACK")
                raise
            else:
                conn.execute("COMMIT")

    # -- writes ------------------------------------------------------------

    def start_run(
        self,
        engagement: Engagement,
        *,
        audit_log_path: str | Path | None = None,
        tool_versions: dict[str, str] | None = None,
        clock: Any = None,
    ) -> str:
        """Write the run row from the engagement + a fresh uuid. Returns the
        new ``run_id`` (never the engagement id - one engagement may be run
        more than once)."""
        run_id = str(uuid.uuid4())
        started_at = _iso((clock or _utcnow)())
        auth = engagement.authorization
        window_start, window_end = auth.window
        with self._write() as conn:
            conn.execute(
                "INSERT INTO runs (run_id, engagement, client, signed_scope_ref, authorized_by, "
                "window_start, window_end, scope_json, intensity_json, objective, started_at, "
                "ended_at, status, tool_versions_json, audit_log_path, audit_log_sha256, console_providers_json) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                scrub((
                    run_id, engagement.engagement, auth.client, auth.signed_scope_ref,
                    auth.authorized_by, _iso(window_start), _iso(window_end),
                    json.dumps(engagement.scope.model_dump(mode="json")),
                    json.dumps(engagement.intensity.model_dump(mode="json")),
                    engagement.objective, started_at, None, "running",
                    json.dumps(tool_versions or {}), str(audit_log_path) if audit_log_path else None,
                    None, json.dumps(list(engagement.allowed_providers("console"))),
                )),
            )
        return run_id

    def record_action(
        self, run_id: str, result: ExecutionResult, *, iteration: int | None = None,
        observed_at: str | None = None,
    ) -> str:
        """One row per ``ExecutionResult``, allowed or not. Parameters are
        stored only through ``redact_parameters`` - never the raw value."""
        action = getattr(result, "action", None)
        tool = getattr(action, "tool", "") or ""
        target = getattr(action, "target", "") or ""
        parameters = getattr(action, "parameters", None) or {}
        decision = result.decision
        action_id = str(uuid.uuid4())
        observed = observed_at or _iso(_utcnow())
        raw_sha256 = sha256_of(result.raw_output) if result.raw_output is not None else None
        sanitized_sha256 = getattr(result.sanitized, "sha256", None) if result.sanitized is not None else None
        risk = result.risk.name if result.risk is not None else None
        with self._write() as conn:
            conn.execute(
                "INSERT INTO actions (action_id, run_id, iteration, tool, target, "
                "parameters_redacted_json, gate_stage, gate_allowed, gate_reason, risk, outcome, "
                "status, resolved_ips_json, scanned_ip, raw_sha256, sanitized_sha256, executed, "
                "observed_at, gate_seq, executed_seq) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                scrub((
                    action_id, run_id, iteration, str(tool), str(target),
                    json.dumps(redact_parameters(parameters), default=repr),
                    decision.stage, int(decision.allowed), decision.reason, risk,
                    result.outcome.value, result.status or None,
                    json.dumps(list(decision.resolved_ips)),
                    decision.resolved_ips[0] if decision.resolved_ips else None,
                    raw_sha256, sanitized_sha256, int(result.executed), observed,
                    getattr(result, "gate_seq", None), getattr(result, "executed_seq", None),
                )),
            )
            coverage = action_coverage_of(result.findings) if result.executed else None
            if coverage is not None:
                conn.execute(
                    "INSERT INTO action_coverage (action_id, coverage_json) VALUES (?, ?)",
                    (action_id, json.dumps(scrub(coverage), default=repr, sort_keys=True)),
                )
        return action_id

    def record_findings(
        self, run_id: str, action_id: str, normalized: NormalizedResult, *,
        on_rerecorded: Callable[[dict[str, Any]], int | None] | None = None,
    ) -> None:
        """Record an action's findings, keyed on ``(run_id, finding_id)``
        (deterministic finding ids: the same logical finding is one row), and
        append its issues as-is. Every finding gets a ``finding_actions`` row
        for this action. A finding_id the run already has is recorded again
        with this version (the row names the latest action); when its
        content differs, the previous version goes to ``finding_history``
        (kind ``rerecorded``) after ``on_rerecorded`` is called with
        ``finding_id``, ``previous_action_id``, ``action_id``, ``title`` and
        ``changed`` (the field names that differ). ``on_rerecorded`` writes the
        audit entry and returns its seq; if it raises, nothing is recorded.
        Returns the finding ids this action recorded first (new to the run)."""
        now = _iso(_utcnow())
        first: list[str] = []
        with self._write() as conn:
            for f in normalized.findings:
                values = scrub((
                    f.source_tool, f.category.value, f.title, f.severity.value, f.asset.hostname, f.asset.ip,
                    f.asset.port, f.asset.protocol, f.asset.scheme, f.description,
                    json.dumps(f.evidence, default=repr), json.dumps(f.references), json.dumps(f.cve),
                    f.cvss_score, json.dumps(f.tags), f.provenance.raw_sha256,
                ))
                finding_id = scrub(f.finding_id)
                old = conn.execute("SELECT * FROM findings WHERE run_id=? AND finding_id=?",
                                   (run_id, finding_id)).fetchone()
                if old is None:
                    first.append(finding_id)
                    conn.execute(
                        "INSERT INTO findings (run_id, action_id, finding_id, "
                        + ", ".join(_CONTENT_COLUMNS) + ") VALUES (?,?,?," + ",".join("?" * len(_CONTENT_COLUMNS))
                        + ")", (run_id, action_id, finding_id, *values))
                else:
                    changed = [c.removesuffix("_json") for c, v in zip(_CONTENT_COLUMNS, values) if old[c] != v]
                    if changed:
                        seq = on_rerecorded({"finding_id": finding_id, "previous_action_id": old["action_id"],
                                             "action_id": action_id, "title": old["title"],
                                             "changed": changed}) if on_rerecorded else None
                        self._history(conn, run_id, old, HISTORY_RERECORDED, None, seq, now)
                    conn.execute(
                        "UPDATE findings SET action_id=?, " + ", ".join(f"{c}=?" for c in _CONTENT_COLUMNS)
                        + " WHERE run_id=? AND finding_id=?", (action_id, *values, run_id, finding_id))
                conn.execute(
                    "INSERT OR IGNORE INTO finding_actions (run_id, finding_id, action_id, recorded_at) "
                    "VALUES (?,?,?,?)", (run_id, finding_id, action_id, now))
            for issue in normalized.issues:
                conn.execute(
                    "INSERT INTO issues (run_id, action_id, kind, detail, raw_json) "
                    "VALUES (?,?,?,?,?)",
                    scrub((
                        run_id, action_id, issue.kind, issue.detail,
                        json.dumps(issue.raw, default=repr) if issue.raw is not None else None,
                    )),
                )
        return first

    def record_health_event(self, run_id: str, action_id: str | None, event: dict[str, Any]) -> None:
        """Keep one target health event (``ExecutionResult.health``) of the run, after its action."""
        with self._write() as conn:
            n = conn.execute("SELECT COALESCE(MAX(n), 0) + 1 FROM target_health WHERE run_id=?",
                             (run_id,)).fetchone()[0]
            conn.execute(
                "INSERT INTO target_health (run_id, n, address, state, action_id, audit_seq, at, event_json) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (run_id, n, str(event.get("address") or ""), str(event.get("state") or ""), action_id,
                 event.get("audit_seq"), str(event.get("at") or _iso(_utcnow())),
                 json.dumps(scrub(event), default=repr, sort_keys=True)))

    def mark_degraded_findings(self, run_id: str, finding_ids: list[str], *, reason: str,
                               audit_seq: int | None) -> None:
        """Mark findings as collected while their target was degraded. The findings rows are not changed."""
        with self._write() as conn:
            for finding_id in finding_ids:
                conn.execute("INSERT OR IGNORE INTO degraded_findings (run_id, finding_id, reason, audit_seq) "
                             "VALUES (?,?,?,?)", (run_id, finding_id, scrub(reason), audit_seq))

    @staticmethod
    def _history(conn: sqlite3.Connection, run_id: str, old: sqlite3.Row, kind: str, rule_id: str | None,
                 audit_seq: int | None, now: str) -> None:
        n = conn.execute("SELECT COALESCE(MAX(n), 0) + 1 FROM finding_history WHERE run_id=? AND finding_id=?",
                         (run_id, old["finding_id"])).fetchone()[0]
        conn.execute(
            "INSERT INTO finding_history (run_id, finding_id, n, kind, action_id, rule_id, audit_seq, "
            "snapshot_json, recorded_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (run_id, old["finding_id"], n, kind, old["action_id"], rule_id, audit_seq,
             json.dumps(_snapshot(old), sort_keys=True), now))

    def update_findings(
        self, run_id: str, findings: list[Finding], *,
        on_adjusted: Callable[[dict[str, Any]], int | None] | None = None,
    ) -> None:
        """Replace the severity, category, description and evidence of findings
        already recorded in the run, matched on ``finding_id``; the action that
        recorded each finding and its other fields stay as they are. A finding
        not in the run is ignored. Before each change, ``on_adjusted`` is
        called with ``finding_id``, ``title``, ``rule_id`` (the new evidence's
        ``severity_rule.id``), ``severity``, ``category`` and
        ``description_sha256`` (each ``[old, new]``); it writes the audit entry
        and returns its seq, and the finding as it was goes to
        ``finding_history`` (kind ``adjusted``). If it raises, nothing changes."""
        now = _iso(_utcnow())
        with self._write() as conn:
            for f in findings:
                old = conn.execute("SELECT * FROM findings WHERE run_id=? AND finding_id=?",
                                   (run_id, f.finding_id)).fetchone()
                if old is None:
                    continue
                new_severity, new_category, new_description, new_evidence = scrub((
                    f.severity.value, f.category.value, f.description, json.dumps(f.evidence, default=repr)))
                rule = f.evidence.get("severity_rule") if isinstance(f.evidence, dict) else None
                rule_id = scrub(str(rule["id"])) if isinstance(rule, dict) and rule.get("id") else None
                seq = on_adjusted({
                    "finding_id": f.finding_id, "title": old["title"], "rule_id": rule_id,
                    "severity": [old["severity"], new_severity], "category": [old["category"], new_category],
                    "description_sha256": [_description_sha256(old["description"]),
                                           _description_sha256(new_description)],
                }) if on_adjusted else None
                self._history(conn, run_id, old, HISTORY_ADJUSTED, rule_id, seq, now)
                conn.execute(
                    "UPDATE findings SET severity=?, category=?, description=?, evidence_json=? "
                    "WHERE run_id=? AND finding_id=?",
                    (new_severity, new_category, new_description, new_evidence, run_id, f.finding_id),
                )

    def record_merges(self, run_id: str, rules: dict[str, Any], groups: list[dict[str, Any]]) -> None:
        """Store (or replace) the run's merge groups and the rule file that made
        them (``rules``: file, version, sha256). The findings stay as they are."""
        with self._write() as conn:
            conn.execute("DELETE FROM finding_merges WHERE run_id=?", (run_id,))
            for g in groups:
                conn.execute(
                    "INSERT INTO finding_merges (run_id, merged_id, rule_id, rules_version, member_ids_json, "
                    "group_json) VALUES (?,?,?,?,?,?)",
                    scrub((run_id, g["merged_id"], g["rule_id"], g["rules_version"],
                           json.dumps(list(g["member_ids"])), json.dumps(g, default=repr, sort_keys=True))),
                )
            conn.execute(
                "INSERT INTO run_merge_rules (run_id, rules_json) VALUES (?, ?) "
                "ON CONFLICT(run_id) DO UPDATE SET rules_json=excluded.rules_json",
                (run_id, json.dumps(scrub(rules), sort_keys=True)),
            )

    def record_planner(self, run_id: str, planner: dict[str, Any]) -> None:
        """Store (or replace) the planner metadata for a run. A row without a
        ``termination`` holds the settings only: the planner has not ended, or
        the run ended without an outcome from it."""
        payload = json.dumps(scrub(planner), default=repr, sort_keys=True)
        with self._write() as conn:
            conn.execute(
                "INSERT INTO run_planner (run_id, planner_json) VALUES (?, ?) "
                "ON CONFLICT(run_id) DO UPDATE SET planner_json=excluded.planner_json",
                (run_id, payload),
            )

    def record_address_plan(self, run_id: str, plan: dict[str, Any]) -> None:
        """Store (or replace) the fixed planner's address groups for a run."""
        payload = json.dumps(scrub(plan), default=repr, sort_keys=True)
        with self._write() as conn:
            conn.execute(
                "INSERT INTO run_address_plan (run_id, plan_json) VALUES (?, ?) "
                "ON CONFLICT(run_id) DO UPDATE SET plan_json=excluded.plan_json",
                (run_id, payload),
            )

    def record_egress(self, run_id: str, egress: dict[str, Any]) -> None:
        """Store (or replace) the run's use of the OpenVAS egress gateway."""
        payload = json.dumps(scrub(egress), default=repr, sort_keys=True)
        with self._write() as conn:
            conn.execute(
                "INSERT INTO run_egress (run_id, egress_json) VALUES (?, ?) "
                "ON CONFLICT(run_id) DO UPDATE SET egress_json=excluded.egress_json",
                (run_id, payload),
            )

    def record_interruption(self, run_id: str, interruption: dict[str, Any]) -> None:
        """Store (or replace) how a run ended other than by finishing: an operator
        stop (SIGINT or SIGTERM, status ``interrupted``), EXIT at the run brief
        (``exited``), an internal error (``failed``) or the recovery command
        closing a run whose process died (``crashed``)."""
        payload = json.dumps(scrub(interruption), default=repr, sort_keys=True)
        with self._write() as conn:
            conn.execute(
                "INSERT INTO run_interruption (run_id, interruption_json) VALUES (?, ?) "
                "ON CONFLICT(run_id) DO UPDATE SET interruption_json=excluded.interruption_json",
                (run_id, payload),
            )

    def record_child(self, run_id: str, *, tool: str, pid: int, pgid: int | None = None,
                     proc_starttime: int | None = None) -> int:
        """Record a tool process the run started; returns the row's key for ``clear_child``."""
        with self._write() as conn:
            cur = conn.execute(
                "INSERT INTO run_children (run_id, tool, pid, pgid, started_at, proc_starttime) "
                "VALUES (?,?,?,?,?,?)",
                (run_id, str(tool), int(pid), pgid, _iso(_utcnow()), proc_starttime),
            )
            return int(cur.lastrowid)

    def clear_child(self, child_pk: int) -> None:
        """The tool process exited: forget it."""
        with self._write() as conn:
            conn.execute("DELETE FROM run_children WHERE child_pk=?", (child_pk,))

    def clear_children(self, run_id: str) -> None:
        with self._write() as conn:
            conn.execute("DELETE FROM run_children WHERE run_id=?", (run_id,))

    def record_remote_task(self, run_id: str, *, plugin: str, endpoint_ref: str, task_id: str,
                           credentials: list[dict[str, str]]) -> int:
        """Record a remote task the run created, before it starts; returns the
        row's key for ``clear_remote_task``. ``credentials`` hold names,
        references and sources only."""
        safe = [{k: str(c.get(k, "")) for k in ("name", "ref", "source")} for c in credentials]
        with self._write() as conn:
            cur = conn.execute(
                "INSERT INTO run_remote_tasks (run_id, plugin, endpoint_ref, task_id, credentials_json, "
                "started_at) VALUES (?,?,?,?,?,?)",
                (run_id, str(plugin), scrub(str(endpoint_ref)), scrub(str(task_id)),
                 json.dumps(scrub(safe), sort_keys=True), _iso(_utcnow())),
            )
            return int(cur.lastrowid)

    def clear_remote_task(self, remote_pk: int) -> None:
        """The remote task's scan ended: forget it."""
        with self._write() as conn:
            conn.execute("DELETE FROM run_remote_tasks WHERE remote_pk=?", (remote_pk,))

    def clear_remote_tasks(self, run_id: str) -> None:
        with self._write() as conn:
            conn.execute("DELETE FROM run_remote_tasks WHERE run_id=?", (run_id,))

    def finish_run(self, run_id: str, *, status: str, audit_log_sha256: str | None = None,
                   audit_segments: list[dict[str, Any]] | None = None) -> None:
        """Close a run. ``audit_segments`` (a run spanning a recovery of the log):
        every segment it spans, as ``{"path", "sha256"}``."""
        ended_at = _iso(_utcnow())
        segments = json.dumps(audit_segments) if audit_segments else None
        with self._write() as conn:
            cur = conn.execute(
                "UPDATE runs SET ended_at=?, status=?, "
                "audit_log_sha256=COALESCE(?, audit_log_sha256), "
                "audit_segments_json=COALESCE(?, audit_segments_json) WHERE run_id=?",
                (ended_at, status, audit_log_sha256, segments, run_id),
            )
            if cur.rowcount == 0:
                raise EvidenceError(f"no such run {run_id!r}")
