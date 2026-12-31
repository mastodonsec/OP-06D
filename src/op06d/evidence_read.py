# SPDX-License-Identifier: AGPL-3.0-or-later
"""The read side of the evidence store: its schema, row models and queries,
and the verified private copy a store is read from while a run may be writing it.

``op06d.evidence.EvidenceStore`` adds the writes. This module imports nothing
that runs tools (``op06d.tools``, ``op06d.plugins``, ``op06d.orchestrator``),
so a program that only reads never loads them. ``op06d.reader`` is the API for
frontends.

A store is never opened with SQLite where it lies: a WAL database needs its
``-shm`` file written even to be read. ``verified_copy`` copies the files and
proves that they did not change meanwhile."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import stat
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from pydantic import BaseModel, ConfigDict, Field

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
    audit_segments_json TEXT,
    console_providers_json TEXT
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
    ("runs", "console_providers_json", "TEXT"),
)

# finding_history.kind values.
HISTORY_RERECORDED = "rerecorded"
HISTORY_ADJUSTED = "adjusted"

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


class ReadError(Exception):
    """A read (``op06d.reader``) could not be answered; the subclasses say why."""


class NotFound(ReadError, EvidenceError):
    """No such evidence store, run or audit log."""


class StoreBusy(ReadError, EvidenceError):
    """The store kept changing while it was copied. Try again."""


class Unreadable(ReadError, EvidenceError):
    """The store or the log cannot be read (permissions, an I/O error), or the store is damaged."""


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
    # The engagement's allowed_providers for the console role when the run started;
    # None for a run that recorded none.
    console_providers: list[str] | None = None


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
    # The plugins of the remote tasks still recorded for the run: a scan whose action is not stored
    # (the run is still going, or its process died), or one whose stop was not confirmed.
    remote_plugins: list[str] = Field(default_factory=list)
    # finding_id -> the actions that recorded it, oldest first (EvidenceStore.list_finding_actions).
    finding_actions: dict[str, list[str]] = Field(default_factory=dict)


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


def _names(text: str | None) -> list[str] | None:
    """A stored list of names; None when there is none or it is not one."""
    value = _loads(text, None)
    return value if isinstance(value, list) and all(isinstance(v, str) for v in value) else None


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
        console_providers=_names(row["console_providers_json"]) if "console_providers_json" in row.keys() else None,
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


def _issue_row(row: sqlite3.Row) -> IssueRow:
    return IssueRow(
        issue_pk=row["issue_pk"], run_id=row["run_id"], action_id=row["action_id"],
        kind=row["kind"], detail=row["detail"], raw=_loads(row["raw_json"], None),
    )


# --- the verified copy ---------------------------------------------------------------

# How often a copy is tried, and the wait after a discarded one (doubled each time, to a maximum).
COPY_ATTEMPTS = 12
COPY_WAIT_S = 0.02
COPY_MAX_WAIT_S = 0.25

_CHUNK = 1024 * 1024


class _Discard(Exception):
    """This copy cannot be used; the next one may."""

    def __init__(self, why: str, *, damaged: bool = False) -> None:
        self.why, self.damaged = why, damaged
        super().__init__(why)


def _signature(path: Path) -> tuple[int, int, int] | None:
    """The file's inode, size and mtime_ns; None when there is no such file."""
    try:
        st = os.stat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None
    return (st.st_ino, st.st_size, st.st_mtime_ns) if stat.S_ISREG(st.st_mode) else None


def _same_content(a: Path, b: Path) -> bool:
    with open(a, "rb") as fa, open(b, "rb") as fb:
        while True:
            x, y = fa.read(_CHUNK), fb.read(_CHUNK)
            if x != y:
                return False
            if not x:
                return True


def _quick_check(copy: Path) -> None:
    try:
        conn = sqlite3.connect(str(copy), isolation_level=None)
        try:
            found = conn.execute("PRAGMA quick_check(1)").fetchone()
        finally:
            conn.close()
    except sqlite3.DatabaseError as exc:
        raise _Discard(str(exc), damaged=True) from None
    if found is None or found[0] != "ok":
        raise _Discard(f"quick_check: {found[0] if found else 'no answer'}", damaged=True)


def _copy_once(src: Path, copy: Path) -> None:
    """Copy ``src`` and its ``-wal`` to ``copy``, or raise ``_Discard``.

    The files are read twice, the second time after both were copied. A byte
    that is the same both times was so at the moment between the two, so what
    is kept is both files at one moment, as a killed process would have left
    them. The inode, size and mtime alone can miss a write: mtime moves in
    steps of the kernel's clock tick, or of seconds on some file systems."""
    wal, wal_copy = src.with_name(src.name + "-wal"), copy.with_name(copy.name + "-wal")
    before = (_signature(src), _signature(wal))
    if before[0] is None:
        raise _Discard("the store vanished")
    if _signature(src.with_name(src.name + "-journal")) is not None:
        raise _Discard("it is being created")  # a new store has a rollback journal until it is in WAL mode
    # The -wal first: a checkpoint between the two copies then leaves its pages in both, never in neither.
    if before[1] is not None:
        shutil.copyfile(wal, wal_copy)
    shutil.copyfile(src, copy)
    if (_signature(src), _signature(wal)) != before:
        raise _Discard("it changed while it was copied")
    if (before[1] is not None and not _same_content(wal, wal_copy)) or not _same_content(src, copy):
        raise _Discard("it changed while it was copied")
    if (_signature(src), _signature(wal)) != before:
        raise _Discard("it changed while it was copied")
    _quick_check(copy)


@contextmanager
def verified_copy(path: str | Path) -> Iterator[Path]:
    """A private copy of the store at ``path`` and its ``-wal``, as they were at
    one moment, checked with ``PRAGMA quick_check``; removed on exit. The
    original and its folder are only read, and no lock is taken. ``-shm`` is
    not copied: it is an index SQLite rebuilds from the ``-wal``.

    A copy during which a file changed or vanished is discarded and made
    again, ``COPY_ATTEMPTS`` times at most; then ``StoreBusy`` is raised.
    Raises ``NotFound`` when there is no store and ``Unreadable`` when it
    cannot be read or is damaged.

    Not for use inside the process that writes the store: on POSIX, closing any
    descriptor of a file drops the locks the process's SQLite holds on it."""
    src = Path(path)
    try:
        there = _signature(src)
    except OSError as exc:
        raise Unreadable(f"cannot read the evidence store {src}: {exc}") from None
    if there is None:
        raise NotFound(f"no evidence store at {src}")
    wait = COPY_WAIT_S
    for attempt in range(1, COPY_ATTEMPTS + 1):
        with tempfile.TemporaryDirectory(prefix="op06d-evidence-") as tmp:
            copy = Path(tmp) / src.name
            error: EvidenceError
            try:
                _copy_once(src, copy)
            except _Discard as exc:
                error = Unreadable(f"the evidence store {src} is damaged: {exc.why}") if exc.damaged else \
                    StoreBusy(f"the evidence store {src} is busy: {exc.why} ({attempt} attempts)")
            except FileNotFoundError:  # a -wal removed by the checkpoint of the last connection to close
                error = StoreBusy(f"the evidence store {src} is busy: a file vanished while it was copied "
                                  f"({attempt} attempts)")
            except OSError as exc:
                error = Unreadable(f"cannot read the evidence store {src}: {exc}")
                # Windows refuses to open a file that is being deleted, as a -wal is.
                if not (os.name == "nt" and isinstance(exc, PermissionError)):
                    raise error from None
            else:
                yield copy
                return
        if attempt < COPY_ATTEMPTS:
            time.sleep(wait)
            wait = min(wait * 2, COPY_MAX_WAIT_S)
    raise error


@contextmanager
def open_snapshot(path: str | Path) -> Iterator["EvidenceReader"]:
    """Read the store at ``path`` from one ``verified_copy``: everything read
    through the ``EvidenceReader`` is from the same moment."""
    with verified_copy(path) as copy:
        reader = EvidenceReader(copy)
        reader._ensure_schema()  # the copy of a store an earlier version made gets the newer tables
        yield reader


class EvidenceReader:
    """The queries on one store. Every method opens its own short-lived
    connection, which writes to the store's folder (WAL): open a store another
    process may be writing with ``open_snapshot``, never directly."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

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

    def finding_severities(self) -> dict[str, dict[str, int]]:
        """Per run: the findings ``run_counts`` counts, by severity."""
        out: dict[str, dict[str, int]] = {}
        with self._connect() as conn:
            for row in conn.execute("SELECT run_id, severity, count(*) AS n FROM findings f WHERE NOT EXISTS ("
                                    "SELECT 1 FROM degraded_findings d WHERE d.run_id = f.run_id AND "
                                    "d.finding_id = f.finding_id) GROUP BY run_id, severity"):
                out.setdefault(row["run_id"], {})[row["severity"]] = row["n"]
        return out

    def reconstruct_run(self, run_id: str) -> ReconstructedRun:
        """The whole run as one nested object: run + every action, finding
        and issue it produced - what the report generator reads."""
        run = self.get_run(run_id)
        if run is None:
            raise NotFound(f"no such run {run_id!r}")
        recorded: dict[str, list[str]] = {}
        for link in self.list_finding_actions(run_id):
            recorded.setdefault(link.finding_id, []).append(link.action_id)
        return ReconstructedRun(
            run=run, actions=self.list_actions(run_id), findings=self.list_findings(run_id),
            issues=self.list_issues(run_id), planner=self.get_planner(run_id),
            address_plan=self.get_address_plan(run_id), interruption=self.get_interruption(run_id),
            merges=self.get_merges(run_id), egress=self.get_egress(run_id),
            health_events=self.list_health_events(run_id), degraded_findings=self.degraded_findings(run_id),
            remote_plugins=[t.plugin for t in self.list_remote_tasks(run_id)], finding_actions=recorded,
        )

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

    def get_planner(self, run_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT planner_json FROM run_planner WHERE run_id=?", (run_id,)
            ).fetchone()
        if row is None:
            return None
        value = _loads(row["planner_json"], None)
        return value if isinstance(value, dict) else None

    def get_address_plan(self, run_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT plan_json FROM run_address_plan WHERE run_id=?", (run_id,)
            ).fetchone()
        if row is None:
            return None
        value = _loads(row["plan_json"], None)
        return value if isinstance(value, dict) else None

    def get_egress(self, run_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT egress_json FROM run_egress WHERE run_id=?", (run_id,)).fetchone()
        if row is None:
            return None
        value = _loads(row["egress_json"], None)
        return value if isinstance(value, dict) else None

    def get_interruption(self, run_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT interruption_json FROM run_interruption WHERE run_id=?", (run_id,)
            ).fetchone()
        if row is None:
            return None
        value = _loads(row["interruption_json"], None)
        return value if isinstance(value, dict) else None

    def list_children(self, run_id: str) -> list[ChildRow]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM run_children WHERE run_id=? ORDER BY child_pk",
                                (run_id,)).fetchall()
        return [ChildRow(**{k: r[k] for k in r.keys()}) for r in rows]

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
