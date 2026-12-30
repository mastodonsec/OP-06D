# SPDX-License-Identifier: AGPL-3.0-or-later
"""The read API for frontends: runs, findings and the audit log of an output
folder, safe to use while a run is writing there.

* ``list_runs``: the runs of one or more output folders.
* ``get_run``: one run with its actions, gate decisions, findings, issues, target health
  events and how it was stopped, and the providers its console role may use.
* ``events``: the audit entries after a cursor, for following a log.
* ``list_runs`` and ``get_run`` with ``check_active``: also whether a run the
  store records as running still has its process.
* ``verify_audit``: the full check of a log, as ``op06d audit verify`` does it.

Reports are in ``op06d.run_report``, apart from this module because their
wording comes from the tool plugins. This module loads no tool code.

Nothing here writes to an output folder or takes its writer lock. The evidence
store is read from a private copy (``op06d.evidence_read.verified_copy``), one
copy per call and folder, so what a call returns about a store is from one
moment. The audit log is read where it is; it is only ever appended to. Call
this from a process other than the one that writes the store
(``verified_copy`` says why).

Every failure is a ``ReadError``: ``NotFound`` (folder, run or log),
``StoreBusy`` (try again), ``Unreadable``, ``LogDamaged``, ``LogChanged`` and
``InvalidCursor``.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Iterable

from pydantic import BaseModel, ConfigDict

from op06d import writer_lock
from op06d.audit import (
    DAMAGE_MISSING,
    DAMAGE_SEGMENT,
    DAMAGE_TORN,
    EVENT_LOG_RECOVERED,
    GENESIS_HASH,
    AuditEntry,
    AuditError,
    AuditLogDamaged,
    Segment,
    inspect_log,
    link_problem,
    scan_entries,
    segment_name,
    segment_paths,
)
from op06d.engagement import is_valid_engagement_id
from op06d.evidence_read import (
    STATUS_RUNNING,
    ActionRow,
    EvidenceReader,
    FindingRow,
    IssueRow,
    NotFound,
    ReadError,
    RunCounts,
    RunRow,
    StoreBusy,
    Unreadable,
    open_snapshot,
)

__all__ = [
    "ACTIVE", "NOT_ACTIVE", "UNCONFIRMED", "AuditVerdict", "EventPage", "FolderError", "GateDecision", "InvalidCursor", "LogChanged", "LogDamaged",
    "NotFound", "ReadError", "RunDetail", "RunList", "RunSummary", "SegmentInfo", "StoreBusy", "Unreadable",
    "events", "get_run", "list_runs", "runs_in", "store_path", "verify_audit",
]

DB_NAME = "evidence.db"

# Whether a run recorded as running still has its process (``check_active``).
ACTIVE = "active"
NOT_ACTIVE = "not_active"  # its process is gone: op06d runs --close closes it
UNCONFIRMED = "unconfirmed"  # cannot be told from here
_RUN_COMMAND = "op06d run"  # the command in the lock record of a run's process


class LogDamaged(ReadError, AuditError):
    """The audit log does not verify. ``damage`` says where and how."""

    def __init__(self, damage: AuditLogDamaged) -> None:
        self.damage = damage
        super().__init__(str(damage))


class LogChanged(ReadError, AuditError):
    """What the cursor points at is not there: the log was cut, replaced or
    changed behind it. Read again without a cursor."""


class InvalidCursor(ReadError, ValueError):
    """Not a cursor ``events`` returned for this engagement."""


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class RunSummary(_Frozen):
    out: str
    run_id: str
    engagement: str
    started_at: str
    ended_at: str | None = None
    status: str
    # "fixed" or "llm"; None while the store does not say. The provider, the model and
    # the termination are the LLM planner's: the store has the first two before the first
    # model request, and the termination once the planner ended. Without a termination
    # the planner has not ended, or the run ended without an outcome from it.
    planner: str | None = None
    provider: str | None = None
    model: str | None = None
    termination: str | None = None
    # ACTIVE, NOT_ACTIVE or UNCONFIRMED for a run recorded as running, when asked for; None otherwise.
    active: str | None = None
    # Actions by outcome, and the findings, without those collected while
    # their target was degraded; findings_by_severity counts the same findings.
    counts: RunCounts
    findings_by_severity: dict[str, int]


class FolderError(_Frozen):
    out: str
    kind: str  # the error's class: NotFound, StoreBusy, Unreadable, or an unexpected one
    message: str


class RunList(_Frozen):
    runs: list[RunSummary]
    errors: list[FolderError]


class GateDecision(_Frozen):
    """The gate's answer for one action, as the evidence store keeps it."""

    action_id: str
    iteration: int | None = None
    tool: str
    target: str
    stage: str
    allowed: bool
    reason: str
    risk: str | None = None
    resolved_ips: list[str]
    seq: int | None = None  # its gate_decision audit entry


class RunDetail(_Frozen):
    out: str
    run: RunRow
    summary: RunSummary
    actions: list[ActionRow]
    gate_decisions: list[GateDecision]
    findings: list[FindingRow]
    issues: list[IssueRow]
    # finding_id -> {reason, audit_seq}: the findings the counts and the report leave out.
    degraded_findings: dict[str, dict[str, Any]]
    # Target health events, oldest first, each with its address, state, reason and audit_seq.
    health_events: list[dict[str, Any]] = []
    # How the run ended when it did not finish: the stop, the failure or the recovery, the
    # action in flight and the actions that did not run (``not_run``). None otherwise.
    interruption: dict[str, Any] | None = None
    # The providers the console role may use with this run's data, fixed when it started;
    # None for a run that recorded none.
    console_providers: list[str] | None = None


class EventPage(_Frozen):
    entries: list[AuditEntry]
    cursor: str
    partial: bool = False  # an unfinished last line follows the cursor


class SegmentInfo(_Frozen):
    number: int
    name: str
    size: int
    sha256: str
    entries: int
    # Where and how the segment stops verifying. In a segment a recovery sealed, not a problem of the log.
    damage: dict[str, Any] | None = None


class AuditVerdict(_Frozen):
    verified: bool
    entries: int
    segments: list[SegmentInfo]
    problem: str | None = None
    damage: dict[str, Any] | None = None


# --- the evidence store ---------------------------------------------------------------

def store_path(out: str | Path) -> Path:
    return Path(out) / DB_NAME


def _summary(store: EvidenceReader, out: str, run: RunRow, counts: RunCounts,
             severities: dict[str, int]) -> RunSummary:
    planner = store.get_planner(run.run_id) or {}
    name = planner.get("planner") or ("fixed" if store.get_address_plan(run.run_id) is not None else None)

    def text(value: object) -> str | None:
        return None if value is None else str(value)

    return RunSummary(
        out=out, run_id=run.run_id, engagement=run.engagement, started_at=run.started_at, ended_at=run.ended_at,
        status=run.status, planner=text(name), provider=text(planner.get("provider")),
        model=text(planner.get("model")),
        termination=text(planner.get("termination")), counts=counts, findings_by_severity=severities)


def runs_in(db: str | Path) -> list[RunSummary]:
    """The runs of the evidence store file ``db``, oldest first."""
    out = str(Path(db).parent)
    with open_snapshot(db) as store:
        counts, severities = store.run_counts(), store.finding_severities()
        return [_summary(store, out, r, counts.get(r.run_id) or RunCounts(), severities.get(r.run_id, {}))
                for r in store.list_runs()]


def _verdict(run_id: str, lock: writer_lock.LockState) -> str:
    """Whether the process of a run recorded as running is alive, from the
    folder's writer lock, which that process holds until the run is closed."""
    holder = lock.holder or {}
    if lock.state == writer_lock.FREE:
        return NOT_ACTIVE
    if lock.state != writer_lock.HELD or holder.get("released_at") or not holder.get("command"):
        return UNCONFIRMED  # cannot tell, or the holder has not recorded itself yet
    if holder["command"] != _RUN_COMMAND:
        return NOT_ACTIVE  # another command has the lock, so the run's process does not
    if holder.get("run_id") is None:
        return UNCONFIRMED  # a run that is starting
    return ACTIVE if holder["run_id"] == run_id else NOT_ACTIVE


def _with_active(out: str | Path, runs: list[RunSummary], read_again: Callable[[], list[RunSummary]]
                 ) -> list[RunSummary]:
    """``runs`` with ``active`` set. The store is read before the lock is
    looked at, so a run may have ended in between: before one is called not
    active, ``read_again`` must still find it running."""
    running = [r.run_id for r in runs if r.status == STATUS_RUNNING]
    if not running:
        return runs
    lock = writer_lock.probe(out)
    verdicts = {run_id: _verdict(run_id, lock) for run_id in running}
    if NOT_ACTIVE in verdicts.values():
        runs = read_again()
    return [r.model_copy(update={"active": verdicts.get(r.run_id, UNCONFIRMED)})
            if r.status == STATUS_RUNNING else r for r in runs]


def list_runs(out_dirs: Iterable[str | Path], *, check_active: bool = False) -> RunList:
    """The runs of every output folder in ``out_dirs``, in that order, oldest
    first within a folder. With ``check_active``, each run recorded as running
    also says whether its process is alive (``RunSummary.active``). A folder that cannot be read is an entry in
    ``errors``; the others are listed all the same."""
    if isinstance(out_dirs, (str, Path)):
        out_dirs = [out_dirs]
    runs: list[RunSummary] = []
    errors: list[FolderError] = []
    for out in out_dirs:
        try:
            found = runs_in(store_path(out))
            if check_active:
                found = _with_active(out, found, lambda: runs_in(store_path(out)))
            runs.extend(r.model_copy(update={"out": str(out)}) for r in found)
        except Exception as exc:  # whatever is wrong with one folder must not hide the others
            errors.append(FolderError(out=str(out), kind=type(exc).__name__, message=str(exc)))
    return RunList(runs=runs, errors=errors)


def get_run(out: str | Path, run_id: str, *, check_active: bool = False) -> RunDetail:
    """One run of ``out``, all of it from one copy of the store.
    ``check_active`` is as in ``list_runs``, for ``RunDetail.summary``."""
    detail = _get_run(out, run_id)
    if check_active:
        latest = [detail]

        def read_again() -> list[RunSummary]:
            latest.append(_get_run(out, run_id))
            return [latest[-1].summary]

        [summary] = _with_active(out, [detail.summary], read_again)
        detail = latest[-1].model_copy(update={"summary": summary})
    return detail


def _get_run(out: str | Path, run_id: str) -> RunDetail:
    with open_snapshot(store_path(out)) as store:
        run = store.get_run(run_id)
        if run is None:
            raise NotFound(f"no such run {run_id!r}")
        actions = store.list_actions(run_id)
        return RunDetail(
            out=str(out), run=run, actions=actions,
            summary=_summary(store, str(out), run, store.run_counts().get(run_id) or RunCounts(),
                             store.finding_severities().get(run_id, {})),
            gate_decisions=[GateDecision(
                action_id=a.action_id, iteration=a.iteration, tool=a.tool, target=a.target, stage=a.gate_stage,
                allowed=a.gate_allowed, reason=a.gate_reason, risk=a.risk, resolved_ips=a.resolved_ips,
                seq=a.gate_seq) for a in actions],
            findings=store.list_findings(run_id), issues=store.list_issues(run_id),
            degraded_findings=store.degraded_findings(run_id), health_events=store.list_health_events(run_id),
            interruption=store.get_interruption(run_id), console_providers=run.console_providers)


# --- the audit log --------------------------------------------------------------------

@dataclass(frozen=True)
class _Position:
    """Where a read of the log stopped: after ``offset`` bytes and ``lines``
    lines of ``segment``. ``last`` is where the last entry read starts in that
    segment (None when none was), ``seq`` and ``hash`` are that entry's, and
    ``prev`` its ``prev_hash``."""

    engagement: str
    segment: int = 1
    offset: int = 0
    lines: int = 0
    last: int | None = None
    seq: int = 0
    hash: str = GENESIS_HASH
    prev: str = GENESIS_HASH

    def encode(self) -> str:
        return base64.urlsafe_b64encode(json.dumps(asdict(self), separators=(",", ":")).encode()).decode()

    @classmethod
    def decode(cls, cursor: str, engagement: str) -> _Position:
        try:
            value = json.loads(base64.b64decode(cursor.encode("ascii"), altchars=b"-_", validate=True))
            at = cls(**value)
            numbers = (at.segment, at.offset, at.lines, at.seq, 0 if at.last is None else at.last)
            ok = (all(type(n) is int and n >= 0 for n in numbers) and at.segment >= 1
                  and all(isinstance(t, str) for t in (at.engagement, at.hash, at.prev))
                  and (at.offset == 0 if at.last is None else at.last < at.offset))
        except (AttributeError, TypeError, ValueError):
            ok = False
        if not ok:
            raise InvalidCursor("not an audit log cursor")
        if at.engagement != engagement:
            raise InvalidCursor(f"the cursor is for engagement {at.engagement!r}, not {engagement!r}")
        return at


def _log_path(out: str | Path, engagement: str) -> Path:
    if not is_valid_engagement_id(engagement):
        raise NotFound(f"{engagement!r} is not an engagement id")
    return Path(out) / "audit" / segment_name(engagement, 1)


def _read(path: Path, start: int = 0) -> bytes:
    """The file from byte ``start`` on. Raises ``FileNotFoundError`` when it is not there."""
    try:
        with open(path, "rb") as f:
            f.seek(start)
            return f.read()
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise Unreadable(f"cannot read audit log {path}: {exc}") from None


def _after_cursor(path: Path, at: _Position) -> tuple[AuditEntry | None, bytes]:
    """The entry the cursor was taken at, once found in its segment as it was,
    and what follows it."""
    if at.last is None:
        return None, _read(path)
    raw = _read(path, at.last)
    size = at.offset - at.last
    if len(raw) < size:
        raise LogChanged(f"{path} is shorter than when the cursor was taken (at byte {at.offset}, seq {at.seq})")
    seen = scan_entries(path, raw[:size], at.seq - 1, at.prev, at.engagement, start=at.last)
    if seen.damage is not None or len(seen.entries) != 1 or seen.entries[0].hash != at.hash:
        raise LogChanged(f"{path}: the entry at the cursor (seq {at.seq}, byte {at.last}) is not the one read before")
    return seen.entries[0], raw[size:]


def _check_link(number: int, path: Path, last: AuditEntry | None, damage: AuditLogDamaged | None, after: Path,
                at: _Position, cursor_seq: int) -> None:
    """Raise unless segment ``after`` starts with the ``log_recovered`` that
    continues ``path`` from ``last`` and seals its damaged rest."""
    try:
        raw, following = _read(path), _read(after)
    except FileNotFoundError as exc:
        raise LogChanged(f"{exc.filename} vanished while the log was read") from None
    line = following[:following.find(b"\n") + 1]
    try:
        first = AuditEntry.model_validate_json(line)
    except ValueError:
        first = None
    if first is not None and first.event == EVENT_LOG_RECOVERED:
        resumed = first.parameters.get("last_valid_seq")
        if isinstance(resumed, int) and resumed < cursor_seq:
            raise LogChanged(f"{after.name} continues the log from seq {resumed}, before the cursor (seq {cursor_seq})")
    scan = scan_entries(after, line, at.seq, at.hash, at.engagement)
    why = link_problem(
        Segment(number, path, len(raw), hashlib.sha256(raw).hexdigest(), (last,) if last else (), damage),
        Segment(number + 1, after, len(following), hashlib.sha256(following).hexdigest(), scan.entries, scan.damage))
    if why is not None:
        raise LogDamaged(AuditLogDamaged(after, 1, DAMAGE_SEGMENT, f"{after.name} does not continue {path.name}: {why}",
                                         recoverable=False))


def events(out: str | Path, engagement: str, cursor: str | None = None, run_id: str | None = None) -> EventPage:
    """The entries of ``engagement``'s log after ``cursor`` (from the start
    without one), and the cursor to continue from. The cursor is opaque: pass
    it back as it is.

    The new entries are verified (hash, chain, seq, engagement), and so is the
    one the cursor was taken at; earlier ones are not (``verify_audit`` checks
    everything). When the log was recovered, the read goes on in the next
    segment once its link to the damaged one is verified.

    ``partial``: the active segment ends in an unfinished line, as it does
    while a run writes an entry. The cursor stays before that line. Any other
    damage raises ``LogDamaged``; a log cut or changed at or behind the cursor
    raises ``LogChanged``.

    ``run_id`` keeps the entries that carry that id in ``parameters.run_id``.
    Entries written outside a run (``log_opened``, ``log_recovered``) carry
    none and are left out, as are those of a log an earlier version wrote,
    where only some events name the run. The entries left out are verified
    too, and the cursor moves past them."""
    first = _log_path(out, engagement)
    at = _Position(engagement) if cursor is None else _Position.decode(cursor, engagement)
    cursor_seq = at.seq
    segments = dict(segment_paths(first))
    found: list[AuditEntry] = []
    partial = False
    while True:
        path = segments.get(at.segment, first.parent / segment_name(engagement, at.segment))
        try:
            last, raw = _after_cursor(path, at)
        except FileNotFoundError:
            if cursor is None:
                raise NotFound(f"no audit log at {path}") from None
            raise LogChanged(f"{path} does not exist, but the cursor was taken in it") from None
        scan = scan_entries(path, raw, at.seq, at.hash, engagement, start=at.offset, lines=at.lines)
        if scan.entries:
            last = scan.entries[-1]
            found.extend(scan.entries)
            end = scan.damage.offset if scan.damage is not None else at.offset + len(raw)
            at = _Position(engagement, at.segment, end, at.lines + len(scan.entries), scan.offsets[-1],
                           last.seq, last.hash, last.prev_hash)
        later = min((n for n in segments if n > at.segment), default=None)
        if later is None:
            if scan.damage is not None and scan.damage.kind != DAMAGE_TORN:
                raise LogDamaged(scan.damage)
            partial = scan.damage is not None
            break
        if later != at.segment + 1:
            missing = first.parent / segment_name(engagement, at.segment + 1)
            raise LogDamaged(AuditLogDamaged(missing, 0, DAMAGE_MISSING, f"{missing.name} does not exist, but "
                                             f"{segments[later].name} does", recoverable=False))
        _check_link(at.segment, path, last, scan.damage, segments[later], at, cursor_seq)
        at = _Position(engagement, later, seq=at.seq, hash=at.hash, prev=at.prev)
    if run_id is not None:
        found = [e for e in found if e.parameters.get("run_id") == run_id]
    return EventPage(entries=found, cursor=at.encode(), partial=partial)


def verify_audit(out: str | Path, engagement: str) -> AuditVerdict:
    """Verify every segment of ``engagement``'s log and the links between them,
    with the verdict of ``op06d audit verify``. An unfinished last line is
    damage here."""
    path = _log_path(out, engagement)
    if not path.is_file():
        raise NotFound(f"no audit log at {path}")
    try:
        state = inspect_log(path)
    except AuditError as exc:
        raise Unreadable(str(exc)) from None
    return AuditVerdict(
        verified=state.problem is None, entries=len(state.entries),
        segments=[SegmentInfo(number=s.number, name=s.path.name, size=s.size, sha256=s.sha256,
                              entries=len(s.entries), damage=s.damage.as_dict() if s.damage else None)
                  for s in state.segments],
        problem=str(state.problem) if state.problem else None,
        damage=state.problem.as_dict() if state.problem else None)
