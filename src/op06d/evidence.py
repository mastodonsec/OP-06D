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
columns (``_UPGRADE_COLUMNS``); rows written before them hold NULL there.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
import tempfile
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

from pydantic import BaseModel, ConfigDict, Field

from op06d.engagement import Engagement
from op06d.normalize import Finding, NormalizedResult
from op06d.redaction import scrub
from op06d.sanitize import sha256_of
from op06d.tools import ExecutionResult, redact_parameters

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id              TEXT PRIMARY KEY,
    engagement          TEXT NOT NULL,
    client              TEXT NOT NULL,
    signed_scope_ref    TEXT NOT NULL,
    authorized_by       TEXT NOT NULL,
    window_start        TEXT NOT NULL,
    window_end          TEXT NOT NULL,
    scope_json          TEXT NOT NULL,
    intensity_json      TEXT NOT NULL,
    objective           TEXT NOT NULL,
    started_at          TEXT NOT NULL,
    ended_at            TEXT,
    status              TEXT NOT NULL,
    tool_versions_json  TEXT NOT NULL,
    audit_log_path      TEXT,
    audit_log_sha256    TEXT,
    audit_segments_json TEXT
);

CREATE TABLE IF NOT EXISTS actions (
    action_id                  TEXT PRIMARY KEY,
    run_id                     TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    iteration                  INTEGER,
    tool                       TEXT NOT NULL,
    target                     TEXT NOT NULL,
    parameters_redacted_json   TEXT NOT NULL,
    gate_stage                 TEXT NOT NULL,
    gate_allowed               INTEGER NOT NULL,
    gate_reason                TEXT NOT NULL,
    risk                       TEXT,
    outcome                    TEXT NOT NULL,
    status                     TEXT,
    resolved_ips_json          TEXT NOT NULL,
    scanned_ip                 TEXT,
    raw_sha256                 TEXT,
    sanitized_sha256           TEXT,
    executed                   INTEGER NOT NULL,
    observed_at                TEXT NOT NULL,
    gate_seq                   INTEGER,
    executed_seq               INTEGER
);
CREATE INDEX IF NOT EXISTS idx_actions_run ON actions(run_id);

CREATE TABLE IF NOT EXISTS findings (
    finding_pk      INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id          TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    action_id       TEXT NOT NULL REFERENCES actions(action_id) ON DELETE CASCADE,
    finding_id      TEXT NOT NULL,
    source_tool     TEXT NOT NULL,
    category        TEXT NOT NULL,
    title           TEXT NOT NULL,
    severity        TEXT NOT NULL,
    hostname        TEXT,
    ip              TEXT,
    port            INTEGER,
    protocol        TEXT,
    scheme          TEXT,
    description     TEXT,
    evidence_json   TEXT NOT NULL,
    references_json TEXT NOT NULL,
    cve_json        TEXT NOT NULL,
    cvss_score      REAL,
    tags_json       TEXT NOT NULL,
    raw_sha256      TEXT,
    UNIQUE(run_id, finding_id)
);
CREATE INDEX IF NOT EXISTS idx_findings_run_severity ON findings(run_id, severity);
CREATE INDEX IF NOT EXISTS idx_findings_run_category ON findings(run_id, category);

CREATE TABLE IF NOT EXISTS issues (
    issue_pk    INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id      TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    action_id   TEXT REFERENCES actions(action_id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,
    detail      TEXT NOT NULL,
    raw_json    TEXT
);
CREATE INDEX IF NOT EXISTS idx_issues_run ON issues(run_id);

CREATE TABLE IF NOT EXISTS run_planner (
    run_id        TEXT PRIMARY KEY REFERENCES runs(run_id) ON DELETE CASCADE,
    planner_json  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS run_address_plan (
    run_id     TEXT PRIMARY KEY REFERENCES runs(run_id) ON DELETE CASCADE,
    plan_json  TEXT NOT NULL
);

-- What an executed action assessed, as its tool reported it (the result's
-- coverage dict); read by the report's Assessment coverage section. Absent
-- for actions recorded before it existed.
CREATE TABLE IF NOT EXISTS action_coverage (
    action_id      TEXT PRIMARY KEY REFERENCES actions(action_id) ON DELETE CASCADE,
    coverage_json  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS run_interruption (
    run_id             TEXT PRIMARY KEY REFERENCES runs(run_id) ON DELETE CASCADE,
    interruption_json  TEXT NOT NULL
);

-- The tool processes a run started and that have not exited yet (one row per
-- process, removed when it exits). ``op06d runs --close`` stops the ones still
-- alive. pgid: the process group (POSIX); proc_starttime: /proc/<pid>/stat
-- field 22 (Linux), so a reused pid is never taken for the tool.
CREATE TABLE IF NOT EXISTS run_children (
    child_pk        INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id          TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    tool            TEXT NOT NULL,
    pid             INTEGER NOT NULL,
    pgid            INTEGER,
    started_at      TEXT NOT NULL,
    proc_starttime  INTEGER
);
CREATE INDEX IF NOT EXISTS idx_run_children_run ON run_children(run_id);

-- The remote tasks of long-running tools (op06d.remote) a run started and that
-- have not ended yet (one row per task, removed when its scan ends).
-- ``op06d runs --close`` asks each one left to stop. endpoint_ref says where the
-- service is and credentials_json which credentials reach it (name, reference
-- and source, never a value).
CREATE TABLE IF NOT EXISTS run_remote_tasks (
    remote_pk         INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id            TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    plugin            TEXT NOT NULL,
    endpoint_ref      TEXT NOT NULL,
    task_id           TEXT NOT NULL,
    credentials_json  TEXT NOT NULL,
    started_at        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_run_remote_tasks_run ON run_remote_tasks(run_id);

-- Duplicate findings merged for the report (op06d.finding_merge), written when
-- the run is closed. The findings table keeps every tool finding unchanged;
-- each row here is one merged finding: its id (derived from its rule and
-- members), the rule and rule file version that made it, its member finding
-- ids and what the report shows. run_merge_rules names the rule file used.
CREATE TABLE IF NOT EXISTS finding_merges (
    run_id           TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    merged_id        TEXT NOT NULL,
    rule_id          TEXT NOT NULL,
    rules_version    TEXT NOT NULL,
    member_ids_json  TEXT NOT NULL,
    group_json       TEXT NOT NULL,
    PRIMARY KEY (run_id, merged_id)
);

-- The run's use of the OpenVAS egress gateway (op06d.egress.EgressGuard.as_record):
-- the sockets, the allowlist (addresses, SHA-256, expiry), whether it was loaded
-- and cleared, and every egress check probe. op06d runs --close reads it to clear
-- a crashed run's list on the gateway.
CREATE TABLE IF NOT EXISTS run_egress (
    run_id       TEXT PRIMARY KEY REFERENCES runs(run_id) ON DELETE CASCADE,
    egress_json  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS run_merge_rules (
    run_id      TEXT PRIMARY KEY REFERENCES runs(run_id) ON DELETE CASCADE,
    rules_json  TEXT NOT NULL
);

-- Every action that recorded a finding (the findings row names the latest).
CREATE TABLE IF NOT EXISTS finding_actions (
    run_id       TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    finding_id   TEXT NOT NULL,
    action_id    TEXT NOT NULL REFERENCES actions(action_id) ON DELETE CASCADE,
    recorded_at  TEXT NOT NULL,
    PRIMARY KEY (run_id, finding_id, action_id)
);

-- A finding as it was before each change, numbered from 1 per finding:
-- kind 'rerecorded' (a later action recorded it with different content) or
-- 'adjusted' (the severity mapping's nmap rules at close, rule_id the rule).
-- action_id: the action the snapshot came from; audit_seq: the change's audit entry.
CREATE TABLE IF NOT EXISTS finding_history (
    run_id         TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    finding_id     TEXT NOT NULL,
    n              INTEGER NOT NULL,
    kind           TEXT NOT NULL,
    action_id      TEXT,
    rule_id        TEXT,
    audit_seq      INTEGER,
    snapshot_json  TEXT NOT NULL,
    recorded_at    TEXT NOT NULL,
    PRIMARY KEY (run_id, finding_id, n)
);

-- Target health (op06d.target_health): each change of an address's state in the
-- run, as it happened (state suspect or degraded), numbered from 1: the action that
-- showed it, its target_degraded/target_suspect audit entry, and the event as the
-- toolbox recorded it (signals, probe, thresholds).
CREATE TABLE IF NOT EXISTS target_health (
    run_id      TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    n           INTEGER NOT NULL,
    address     TEXT NOT NULL,
    state       TEXT NOT NULL,
    action_id   TEXT REFERENCES actions(action_id) ON DELETE CASCADE,
    audit_seq   INTEGER,
    at          TEXT NOT NULL,
    event_json  TEXT NOT NULL,
    PRIMARY KEY (run_id, n)
);

-- Findings first recorded by the action that showed their address degraded. The
-- findings rows are unchanged; the report leaves these out of its findings, counts
-- and merges and lists them in an appendix. audit_seq: the target_degraded entry.
CREATE TABLE IF NOT EXISTS degraded_findings (
    run_id      TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    finding_id  TEXT NOT NULL,
    reason      TEXT NOT NULL,
    audit_seq   INTEGER,
    PRIMARY KEY (run_id, finding_id)
);
"""

# Columns added to existing tables after their first release: (table, column, type).
# A store made before them gets them on open, NULL in its earlier rows.
_UPGRADE_COLUMNS = (
    ("actions", "gate_seq", "INTEGER"),
    ("actions", "executed_seq", "INTEGER"),
    ("runs", "audit_segments_json", "TEXT"),
)

# finding_history.kind values.
HISTORY_RERECORDED = "rerecorded"
HISTORY_ADJUSTED = "adjusted"

# The findings columns a re-record compares (everything but the row key and the action).
_CONTENT_COLUMNS = ("source_tool", "category", "title", "severity", "hostname", "ip", "port", "protocol",
                    "scheme", "description", "evidence_json", "references_json", "cve_json", "cvss_score",
                    "tags_json", "raw_sha256")

# runs.status values written by op06d run (and op06d runs --close).
STATUS_RUNNING = "running"  # still going, or its process died before closing it
STATUS_COMPLETED = "completed"
STATUS_INTERRUPTED = "interrupted"
STATUS_REFUSED = "refused"
STATUS_EXITED = "exited"  # the operator chose EXIT at the run brief; no action ran
# An LLM run the planner ended before its objective for a reason other than a
# configured limit or an operator stop (the window, the model, the gate, the audit log).
STATUS_INCOMPLETE = "incomplete"
STATUS_FAILED = "failed"  # OP-06D hit an internal error during the run and closed it itself
STATUS_CRASHED = "crashed"  # the process died without closing the run; closed by op06d runs --close
# Every in-scope address was quarantined as degraded (op06d.target_health); the run ended.
STATUS_TARGETS_DEGRADED = "targets_degraded"


class EvidenceError(Exception):
    """The evidence store could not be read or written as requested."""


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def _loads(text: str | None, default: object) -> object:
    if text is None:
        return default
    try:
        return json.loads(text)
    except ValueError:
        return default


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class RunRow(_Frozen):
    run_id: str
    engagement: str
    client: str
    signed_scope_ref: str
    authorized_by: str
    window_start: str
    window_end: str
    scope: dict[str, Any]
    intensity: dict[str, Any]
    objective: str
    started_at: str
    ended_at: str | None = None
    status: str
    tool_versions: dict[str, Any]
    audit_log_path: str | None = None
    audit_log_sha256: str | None = None
    # A run whose entries span a recovery of the log: every segment it spans, in
    # order, as {"path", "sha256"}; empty for a run that stayed in one segment.
    audit_segments: list[dict[str, Any]] = []


class ActionRow(_Frozen):
    action_id: str
    run_id: str
    iteration: int | None = None
    tool: str
    target: str
    parameters_redacted: dict[str, Any]
    gate_stage: str
    gate_allowed: bool
    gate_reason: str
    risk: str | None = None
    outcome: str
    status: str | None = None
    resolved_ips: list[str]
    scanned_ip: str | None = None
    raw_sha256: str | None = None
    sanitized_sha256: str | None = None
    executed: bool
    observed_at: str
    # What the tool reported covering (see ``action_coverage_of``); None when not recorded.
    coverage: dict[str, Any] | None = None
    # The audit seq of the action's gate_decision and action_executed entries.
    gate_seq: int | None = None
    executed_seq: int | None = None


class FindingRow(_Frozen):
    finding_pk: int
    run_id: str
    action_id: str
    finding_id: str
    source_tool: str
    category: str
    title: str
    severity: str
    hostname: str | None = None
    ip: str | None = None
    port: int | None = None
    protocol: str | None = None
    scheme: str | None = None
    description: str | None = None
    evidence: dict[str, Any]
    references: list[str]
    cve: list[str]
    cvss_score: float | None = None
    tags: list[str]
    raw_sha256: str | None = None


class FindingActionRow(_Frozen):
    run_id: str
    finding_id: str
    action_id: str
    recorded_at: str


class FindingHistoryRow(_Frozen):
    run_id: str
    finding_id: str
    n: int
    kind: str
    action_id: str | None = None
    rule_id: str | None = None
    audit_seq: int | None = None
    snapshot: dict[str, Any]
    recorded_at: str


class IssueRow(_Frozen):
    issue_pk: int
    run_id: str
    action_id: str | None = None
    kind: str
    detail: str
    raw: Any = None


class ReconstructedRun(_Frozen):
    run: RunRow
    actions: list[ActionRow]
    findings: list[FindingRow]
    issues: list[IssueRow]
    planner: dict[str, Any] | None = None
    # The fixed planner's address groups (op06d.targets.TargetPlan.as_dict()).
    address_plan: dict[str, Any] | None = None
    # How an operator stop ended the run (signal, time, action in flight,
    # planned actions that did not run); None unless the run was interrupted.
    interruption: dict[str, Any] | None = None
    # The duplicate findings merged when the run was closed: {"rules": {file,
    # version, sha256}, "groups": [MergeGroup.as_dict(), ...]}; None for a run
    # closed before merging existed, or not closed yet.
    merges: dict[str, Any] | None = None
    # The run's use of the OpenVAS egress gateway (op06d.egress); None when it had none.
    egress: dict[str, Any] | None = None
    # Target health events, in order (EvidenceStore.list_health_events), and the
    # findings collected while their target was degraded: finding_id -> {reason, audit_seq}.
    health_events: list[dict[str, Any]] = Field(default_factory=list)
    degraded_findings: dict[str, dict[str, Any]] = Field(default_factory=dict)


class ChildRow(_Frozen):
    child_pk: int
    run_id: str
    tool: str
    pid: int
    pgid: int | None = None
    started_at: str
    proc_starttime: int | None = None


class RemoteTaskRow(_Frozen):
    remote_pk: int
    run_id: str
    plugin: str
    endpoint_ref: str
    task_id: str
    credentials: list[dict[str, str]]  # [{"name", "ref", "source"}]
    started_at: str


class RunCounts(_Frozen):
    executed: int = 0
    denied: int = 0  # denied by the gate or rate limited
    declined: int = 0
    tool_errors: int = 0
    findings: int = 0


def _run_row(row: sqlite3.Row) -> RunRow:
    return RunRow(
        run_id=row["run_id"], engagement=row["engagement"], client=row["client"],
        signed_scope_ref=row["signed_scope_ref"], authorized_by=row["authorized_by"],
        window_start=row["window_start"], window_end=row["window_end"],
        scope=_loads(row["scope_json"], {}), intensity=_loads(row["intensity_json"], {}),
        objective=row["objective"], started_at=row["started_at"], ended_at=row["ended_at"],
        status=row["status"], tool_versions=_loads(row["tool_versions_json"], {}),
        audit_log_path=row["audit_log_path"], audit_log_sha256=row["audit_log_sha256"],
        audit_segments=[x for x in _loads(row["audit_segments_json"], []) if isinstance(x, dict)]
        if "audit_segments_json" in row.keys() else [],
    )


def _action_row(row: sqlite3.Row) -> ActionRow:
    return ActionRow(
        action_id=row["action_id"], run_id=row["run_id"], iteration=row["iteration"],
        tool=row["tool"], target=row["target"],
        parameters_redacted=_loads(row["parameters_redacted_json"], {}),
        gate_stage=row["gate_stage"], gate_allowed=bool(row["gate_allowed"]),
        gate_reason=row["gate_reason"], risk=row["risk"], outcome=row["outcome"],
        status=row["status"], resolved_ips=_loads(row["resolved_ips_json"], []),
        scanned_ip=row["scanned_ip"], raw_sha256=row["raw_sha256"],
        sanitized_sha256=row["sanitized_sha256"], executed=bool(row["executed"]),
        observed_at=row["observed_at"], coverage=_loads(row["coverage_json"], None),
        gate_seq=row["gate_seq"], executed_seq=row["executed_seq"],
    )


def action_coverage_of(findings: object) -> dict[str, Any] | None:
    """What a tool reported assessing: its result's ``coverage`` dict (the nmap
    and nuclei wrappers set it). None when the result has none."""
    coverage = findings.get("coverage") if isinstance(findings, dict) else None
    return dict(coverage) if isinstance(coverage, dict) and coverage else None


def _finding_row(row: sqlite3.Row) -> FindingRow:
    return FindingRow(
        finding_pk=row["finding_pk"], run_id=row["run_id"], action_id=row["action_id"],
        finding_id=row["finding_id"], source_tool=row["source_tool"], category=row["category"],
        title=row["title"], severity=row["severity"], hostname=row["hostname"], ip=row["ip"],
        port=row["port"], protocol=row["protocol"], scheme=row["scheme"],
        description=row["description"], evidence=_loads(row["evidence_json"], {}),
        references=_loads(row["references_json"], []), cve=_loads(row["cve_json"], []),
        cvss_score=row["cvss_score"], tags=_loads(row["tags_json"], []),
        raw_sha256=row["raw_sha256"],
    )


def _snapshot(row: sqlite3.Row) -> dict[str, Any]:
    """A findings row as ``finding_history`` keeps it (the ``FindingRow`` fields)."""
    return _finding_row(row).model_dump(mode="json")


def _description_sha256(text: str | None) -> str | None:
    return hashlib.sha256(text.encode("utf-8")).hexdigest() if text is not None else None


def _issue_row(row: sqlite3.Row) -> IssueRow:
    return IssueRow(
        issue_pk=row["issue_pk"], run_id=row["run_id"], action_id=row["action_id"],
        kind=row["kind"], detail=row["detail"], raw=_loads(row["raw_json"], None),
    )


class EvidenceStore:
    """One SQLite file. Every public method opens its own short-lived
    connection (WAL + a busy timeout), so concurrent callers - even from
    different threads - serialize safely on the one writer instead of
    sharing a single ``sqlite3.Connection`` across threads (which the
    ``sqlite3`` module does not make safe on its own)."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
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
        """Read a finished store without writing to it or to its directory.

        Every normal connection sets ``journal_mode=WAL`` and needs the
        ``-wal``/``-shm`` files beside the database, so it fails on a store
        the reader may not write (a lab capture the scanner wrote as root on
        a native Linux bind mount). This copies ``evidence.db`` and its
        ``-wal`` into a private temporary directory and opens the copy
        normally, so committed rows still in the ``-wal`` are read, never
        dropped. ``-shm`` is not copied: it is an index SQLite rebuilds from
        the ``-wal``. The original is only read; the copy is removed on exit.
        Meant for a store no process is still writing."""
        src = Path(path)
        if not src.is_file():
            raise EvidenceError(f"no evidence store at {src}")
        wal = src.with_name(src.name + "-wal")
        with tempfile.TemporaryDirectory(prefix="op06d-evidence-") as tmp:
            copy = Path(tmp) / src.name
            try:
                # The -wal first: a checkpoint between the two copies then leaves
                # its pages in both, never in neither.
                if wal.is_file():
                    shutil.copyfile(wal, copy.with_name(copy.name + "-wal"))
                shutil.copyfile(src, copy)
            except OSError as exc:
                raise EvidenceError(f"cannot read the evidence store {src}: {exc}") from None
            yield cls(copy)

    # -- connection management -------------------------------------------

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.path), timeout=30.0, isolation_level=None)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.row_factory = sqlite3.Row
            yield conn
        finally:
            conn.close()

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

    def _ensure_schema(self) -> None:
        # executescript() manages its own transaction (and commits any
        # pending one first), so it runs on a plain connection, not inside
        # our explicit BEGIN IMMEDIATE/COMMIT wrapper in ``_write``.
        with self._connect() as conn:
            conn.executescript(SCHEMA)
            for table, column, kind in _UPGRADE_COLUMNS:
                if column in {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}:
                    continue
                try:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")
                except sqlite3.OperationalError:
                    # Another process added it first; anything else is still an error.
                    if column not in {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}:
                        raise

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
                "ended_at, status, tool_versions_json, audit_log_path, audit_log_sha256) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                scrub((
                    run_id, engagement.engagement, auth.client, auth.signed_scope_ref,
                    auth.authorized_by, _iso(window_start), _iso(window_end),
                    json.dumps(engagement.scope.model_dump(mode="json")),
                    json.dumps(engagement.intensity.model_dump(mode="json")),
                    engagement.objective, started_at, None, "running",
                    json.dumps(tool_versions or {}), str(audit_log_path) if audit_log_path else None,
                    None,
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

    def list_health_events(self, run_id: str) -> list[dict[str, Any]]:
        """The run's target health events, oldest first, each with its ``action_id``."""
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM target_health WHERE run_id=? ORDER BY n", (run_id,)).fetchall()
        out = []
        for r in rows:
            event = _loads(r["event_json"], {})
            event = dict(event) if isinstance(event, dict) else {}
            event.update(action_id=r["action_id"], audit_seq=r["audit_seq"], address=r["address"],
                         state=r["state"], at=r["at"])
            out.append(event)
        return out

    def degraded_findings(self, run_id: str) -> dict[str, dict[str, Any]]:
        """finding_id -> {reason, audit_seq} for the findings collected while their target was degraded."""
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM degraded_findings WHERE run_id=? ORDER BY rowid",
                                (run_id,)).fetchall()
        return {r["finding_id"]: {"reason": r["reason"], "audit_seq": r["audit_seq"]} for r in rows}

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

    def get_merges(self, run_id: str) -> dict[str, Any] | None:
        """``{"rules": ..., "groups": [...]}`` as ``record_merges`` stored them,
        groups in the order they were stored; None when the run has none recorded."""
        with self._connect() as conn:
            rules = conn.execute("SELECT rules_json FROM run_merge_rules WHERE run_id=?", (run_id,)).fetchone()
            if rules is None:
                return None
            rows = conn.execute("SELECT group_json FROM finding_merges WHERE run_id=? ORDER BY rowid",
                                (run_id,)).fetchall()
        groups = [g for g in (_loads(r["group_json"], None) for r in rows) if isinstance(g, dict)]
        value = _loads(rules["rules_json"], None)
        return {"rules": value if isinstance(value, dict) else {}, "groups": groups}

    def record_planner(self, run_id: str, planner: dict[str, Any]) -> None:
        """Store (or replace) the planner metadata for a run."""
        payload = json.dumps(scrub(planner), default=repr, sort_keys=True)
        with self._write() as conn:
            conn.execute(
                "INSERT INTO run_planner (run_id, planner_json) VALUES (?, ?) "
                "ON CONFLICT(run_id) DO UPDATE SET planner_json=excluded.planner_json",
                (run_id, payload),
            )

    def get_planner(self, run_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT planner_json FROM run_planner WHERE run_id=?", (run_id,)
            ).fetchone()
        if row is None:
            return None
        value = _loads(row["planner_json"], None)
        return value if isinstance(value, dict) else None

    def record_address_plan(self, run_id: str, plan: dict[str, Any]) -> None:
        """Store (or replace) the fixed planner's address groups for a run."""
        payload = json.dumps(scrub(plan), default=repr, sort_keys=True)
        with self._write() as conn:
            conn.execute(
                "INSERT INTO run_address_plan (run_id, plan_json) VALUES (?, ?) "
                "ON CONFLICT(run_id) DO UPDATE SET plan_json=excluded.plan_json",
                (run_id, payload),
            )

    def get_address_plan(self, run_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT plan_json FROM run_address_plan WHERE run_id=?", (run_id,)
            ).fetchone()
        if row is None:
            return None
        value = _loads(row["plan_json"], None)
        return value if isinstance(value, dict) else None

    def record_egress(self, run_id: str, egress: dict[str, Any]) -> None:
        """Store (or replace) the run's use of the OpenVAS egress gateway."""
        payload = json.dumps(scrub(egress), default=repr, sort_keys=True)
        with self._write() as conn:
            conn.execute(
                "INSERT INTO run_egress (run_id, egress_json) VALUES (?, ?) "
                "ON CONFLICT(run_id) DO UPDATE SET egress_json=excluded.egress_json",
                (run_id, payload),
            )

    def get_egress(self, run_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT egress_json FROM run_egress WHERE run_id=?", (run_id,)).fetchone()
        if row is None:
            return None
        value = _loads(row["egress_json"], None)
        return value if isinstance(value, dict) else None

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

    def get_interruption(self, run_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT interruption_json FROM run_interruption WHERE run_id=?", (run_id,)
            ).fetchone()
        if row is None:
            return None
        value = _loads(row["interruption_json"], None)
        return value if isinstance(value, dict) else None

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

    def list_children(self, run_id: str) -> list[ChildRow]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM run_children WHERE run_id=? ORDER BY child_pk",
                                (run_id,)).fetchall()
        return [ChildRow(**{k: r[k] for k in r.keys()}) for r in rows]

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

    def list_remote_tasks(self, run_id: str) -> list[RemoteTaskRow]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM run_remote_tasks WHERE run_id=? ORDER BY remote_pk",
                                (run_id,)).fetchall()
        out = []
        for r in rows:
            creds = _loads(r["credentials_json"], [])
            out.append(RemoteTaskRow(
                remote_pk=r["remote_pk"], run_id=r["run_id"], plugin=r["plugin"], endpoint_ref=r["endpoint_ref"],
                task_id=r["task_id"], started_at=r["started_at"],
                credentials=[c for c in creds if isinstance(c, dict)] if isinstance(creds, list) else []))
        return out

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

    # -- queries -------------------------------------------------------------

    def get_run(self, run_id: str) -> RunRow | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
        return _run_row(row) if row is not None else None

    def list_runs(self) -> list[RunRow]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM runs ORDER BY started_at").fetchall()
        return [_run_row(r) for r in rows]

    def list_actions(self, run_id: str) -> list[ActionRow]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT a.*, c.coverage_json FROM actions a LEFT JOIN action_coverage c "
                "ON c.action_id = a.action_id WHERE a.run_id=? ORDER BY a.observed_at, a.action_id",
                (run_id,)
            ).fetchall()
        return [_action_row(r) for r in rows]

    def list_findings(
        self, run_id: str, *, severity: str | None = None, category: str | None = None,
    ) -> list[FindingRow]:
        query = "SELECT * FROM findings WHERE run_id=?"
        params: list[Any] = [run_id]
        if severity is not None:
            query += " AND severity=?"
            params.append(severity)
        if category is not None:
            query += " AND category=?"
            params.append(category)
        query += " ORDER BY finding_pk"
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [_finding_row(r) for r in rows]

    def list_finding_actions(self, run_id: str, finding_id: str | None = None) -> list[FindingActionRow]:
        """Every action that recorded a finding of the run (or of ``finding_id``), oldest first."""
        query, params = "SELECT * FROM finding_actions WHERE run_id=?", [run_id]
        if finding_id is not None:
            query, params = query + " AND finding_id=?", params + [finding_id]
        with self._connect() as conn:
            rows = conn.execute(query + " ORDER BY recorded_at, rowid", params).fetchall()
        return [FindingActionRow(**{k: r[k] for k in r.keys()}) for r in rows]

    def list_finding_history(self, run_id: str, finding_id: str | None = None) -> list[FindingHistoryRow]:
        """The earlier versions of a run's findings (or of ``finding_id``), by finding and ``n``."""
        query, params = "SELECT * FROM finding_history WHERE run_id=?", [run_id]
        if finding_id is not None:
            query, params = query + " AND finding_id=?", params + [finding_id]
        with self._connect() as conn:
            rows = conn.execute(query + " ORDER BY finding_id, n", params).fetchall()
        return [FindingHistoryRow(
            run_id=r["run_id"], finding_id=r["finding_id"], n=r["n"], kind=r["kind"], action_id=r["action_id"],
            rule_id=r["rule_id"], audit_seq=r["audit_seq"], snapshot=_loads(r["snapshot_json"], {}),
            recorded_at=r["recorded_at"]) for r in rows]

    def original_findings(self, run_id: str) -> list[FindingRow]:
        """Every finding of the run as first recorded: its ``n = 1`` history
        snapshot when it changed later, else its current row."""
        first = {h.finding_id: h for h in self.list_finding_history(run_id) if h.n == 1}
        out = []
        for row in self.list_findings(run_id):
            h = first.get(row.finding_id)
            out.append(FindingRow(**h.snapshot) if h is not None else row)
        return out

    def list_issues(self, run_id: str) -> list[IssueRow]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM issues WHERE run_id=? ORDER BY issue_pk", (run_id,)).fetchall()
        return [_issue_row(r) for r in rows]

    def run_counts(self) -> dict[str, RunCounts]:
        """Per run: actions by outcome (the run summary's counts) and stored findings, without those
        collected while their target was degraded."""
        counts: dict[str, dict[str, int]] = {}
        field_of = {"executed": "executed", "denied": "denied", "rate_limited": "denied",
                    "declined": "declined", "tool_error": "tool_errors"}
        with self._connect() as conn:
            for row in conn.execute("SELECT run_id, outcome, count(*) AS n FROM actions "
                                    "GROUP BY run_id, outcome"):
                name = field_of.get(row["outcome"])
                if name:
                    c = counts.setdefault(row["run_id"], {})
                    c[name] = c.get(name, 0) + row["n"]
            for row in conn.execute("SELECT run_id, count(*) AS n FROM findings f WHERE NOT EXISTS ("
                                    "SELECT 1 FROM degraded_findings d WHERE d.run_id = f.run_id AND "
                                    "d.finding_id = f.finding_id) GROUP BY run_id"):
                counts.setdefault(row["run_id"], {})["findings"] = row["n"]
        return {run_id: RunCounts(**c) for run_id, c in counts.items()}

    def reconstruct_run(self, run_id: str) -> ReconstructedRun:
        """The whole run as one nested object: run + every action, finding
        and issue it produced - what the report generator reads."""
        run = self.get_run(run_id)
        if run is None:
            raise EvidenceError(f"no such run {run_id!r}")
        return ReconstructedRun(
            run=run, actions=self.list_actions(run_id), findings=self.list_findings(run_id),
            issues=self.list_issues(run_id), planner=self.get_planner(run_id),
            address_plan=self.get_address_plan(run_id), interruption=self.get_interruption(run_id),
            merges=self.get_merges(run_id), egress=self.get_egress(run_id),
            health_events=self.list_health_events(run_id), degraded_findings=self.degraded_findings(run_id),
        )
