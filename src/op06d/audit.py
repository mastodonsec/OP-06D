"""Audit log: the liability record.

One append-only JSONL log per engagement, keyed to the engagement ID from the
engagement model, so a client's trail is self-contained and handoverable as evidence.
What reads it: ``op06d`` verifies the chain with ``read_log`` / ``verify_log``
before it extends a log and on request, ``op06d.reader`` reads new entries while
a run writes them, and the live activity stream (``op06d.activity``) observes
each entry as it is written. The report does not
read its content: closing a run records the SHA-256 of the log file it wrote to
in the evidence store (``runs.audit_log_sha256``) and the report shows that hash.

Segments: the log is ``<engagement>.audit.jsonl`` and, after a recovery,
``<engagement>.audit.2.jsonl``, ``.3`` and so on, side by side. Only the
highest-numbered segment (the active one) is written to. A log whose active
segment is damaged (a torn last line, a malformed entry, a changed entry, a
broken chain or sequence, an entry of another engagement) is refused for
writing (``AuditLogDamaged``). ``recover_log`` (``op06d audit recover``)
starts the next segment and never changes the damaged one: its first entry,
``log_recovered``, records the previous segment's name, SHA-256 and size, the
last valid entry's seq and hash, and where the unreadable part starts and how
long it is; it continues the chain from that last valid entry. ``inspect_log``
reads every segment, verifies each and the links between them, and reports a
recovered segment's damaged tail as sealed, with its offset and length.

Run context: while a run is open (``set_run``, from ``op06d run`` once the run
exists and from ``op06d runs --close``; ``clear_run`` once it is closed) every
entry carries the run's id as ``parameters.run_id``. A caller that passes its
own ``run_id`` must pass the same one, or the write is refused. Entries written
outside a run (``log_opened``) carry none. The entry schema is unchanged.

Each line is one ``AuditEntry``. Entries form a hash chain (``prev_hash`` ->
``hash``), so edits, deletions, reordering or truncation of earlier entries are
detectable with ``read_log`` / ``verify_log``. This is tamper-*evidence*, not
tamper-proofing: someone with write access can still rewrite the whole file.
Copy the log off-host or sign it at handover if that matters.

Fail-closed: any write failure raises ``AuditError`` and poisons the log
object so later writes also fail. The scope gate turns an audit error into a
deny, so an action that cannot be recorded cannot proceed.

Single writer: one writer per output folder, enforced with an OS file lock
(``op06d.writer_lock``) by every command and lab step that writes a log. Within
one process, one ``AuditLog`` per engagement log.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from pydantic import BaseModel, ConfigDict, ValidationError

from op06d.engagement import Engagement, is_valid_engagement_id
from op06d.redaction import scrub, scrub_text

# (target, allowed, reason) -> None. The scope gate depends only on this.
AuditSink = Callable[[str, bool, str], None]

SCHEMA_VERSION = 1
GENESIS_HASH = "0" * 64
MAX_TARGET_CHARS = 1024

EVENT_LOG_OPENED = "log_opened"
EVENT_GATE_DECISION = "gate_decision"
EVENT_INJECTION_FLAG = "injection_flag"
EVENT_ITERATION = "iteration"  # the planner's proposal for one loop iteration
EVENT_APPROVAL = "approval"  # operator approved/declined a higher-risk action
EVENT_LOOP_END = "loop_terminated"  # why and when the loop stopped
# A hostname's first (and only) resolution for this engagement - the
# resolve-once pin. Written once per hostname, never again, even if DNS for
# that name changes later in the same engagement.
EVENT_DNS_PINNED = "dns_pinned"
# The LLM planner's configuration for this run (provider, model, limits).
EVENT_PLANNER_CONFIG = "planner_config"
# The fixed planner's decision for scope entries that share one address: which
# entry nmap scans, which entries httpx, ffuf and nuclei scan, and the name_and_ip mode.
EVENT_ADDRESS_GROUP = "address_group"
# A tool without a packets-per-second cap ran without asking the operator for that
# reason, because the engagement lists it in intensity.allow_uncapped: who authorized
# it (authorized_by, signed_scope_ref) and the limits its max_rps maps to.
EVENT_PRE_APPROVED = "pre_approved"
# Events whose ``allowed`` flag is meaningful (an allow/deny or approve/decline).
_ALLOWED_EVENTS = frozenset({EVENT_GATE_DECISION, EVENT_APPROVAL, EVENT_PRE_APPROVED})
EVENT_ACTION_EXECUTED = "action_executed"
# The run's evidence-store id, written once the run exists and before any action.
EVENT_RUN_STARTED = "run_started"
# The action that was running (or waiting for approval) when the operator
# stopped the run: it did not finish and its partial output was discarded.
EVENT_ACTION_INTERRUPTED = "action_interrupted"
# The operator stopped the run (a signal, or an outside request); the run is closed as interrupted.
EVENT_RUN_INTERRUPTED = "run_interrupted"
# An action was stopped at its deadline (the authorization window end, or the
# LLM planner's wall-clock end); its action_executed entry follows.
EVENT_DEADLINE_REACHED = "deadline_reached"
# The operator's answer at the run brief, before any action: RUN NOW (allowed)
# or EXIT (not allowed), where it came from, and the plan it covered.
EVENT_RUN_BRIEF = "run_brief"
# A request another process left in the run's control folder (op06d.control), accepted or
# refused: the command, its outcome, and who the request claims to come from.
EVENT_OPERATOR_COMMAND = "operator_command"
# OP-06D hit an internal error during the run; the run is closed as failed.
EVENT_RUN_FAILED = "run_failed"
# ``op06d runs --close``: a run whose process died without closing it is closed
# as crashed, after the tool processes and remote tasks it left behind were stopped.
EVENT_RUN_RECOVERED = "run_recovered"
# ``op06d runs --close`` on a closed run: the remote tasks it still has recorded (a stop
# the service did not confirm) were asked to stop again; the run's status is unchanged.
EVENT_REMOTE_TASKS_RECOVERED = "remote_tasks_recovered"
# A long-running remote tool's scan (op06d.remote), all before its action_executed:
# the remote task was created and is being started (task id, scan configuration,
# the limits the engagement's rate maps to, the deadline);
EVENT_SCAN_STARTED = "scan_started"
# its progress, every 60 s and on every status change (percent when the tool reports it);
EVENT_SCAN_PROGRESS = "scan_progress"
# who or what stopped it before it finished (operator, deadline, error), with partial results kept;
EVENT_SCAN_STOPPED = "scan_stopped"
# or that it finished on its own.
EVENT_SCAN_FINISHED = "scan_finished"
# After the action and its findings are stored: what the plugin removed from the service
# (the task, target and port list it created), or why it could not.
EVENT_SCAN_CLEANUP = "scan_cleanup"
# Closing a run: the duplicate findings merged for its report (op06d.finding_merge), once per
# close: the rule file (name, version, SHA-256), the counts, and every merge group with its
# rule and member finding ids. Written before the audit log hash is taken.
EVENT_FINDINGS_MERGED = "findings_merged"
# Closing a run: a recorded finding the severity mapping's nmap rules changed (the HTTP
# without TLS rating), one entry per finding, written before the evidence store changes it:
# the rule, severity and category old -> new, and the description's SHA-256 old -> new.
# The finding as it was is kept in the store's finding_history.
EVENT_FINDING_ADJUSTED = "finding_adjusted"
# A later action recorded a finding_id the run already has, with different content: the
# previous and new action, and the fields that differ. The store keeps the latest version
# in findings and the previous one in finding_history.
EVENT_FINDING_RERECORDED = "finding_rerecorded"
# ``op06d audit recover``: the first entry of a new segment, started beside a damaged one.
EVENT_LOG_RECOVERED = "log_recovered"
# Target health (op06d.target_health), after the action whose results showed it: an
# address quarantined as degraded for the rest of the run, or suspect after a soft signal
# a confirmation probe found answered. The address, the signals, the thresholds file
# (name, version, SHA-256, values), the probe and its results, and the action (tool,
# target, iteration, action_executed seq).
EVENT_TARGET_DEGRADED = "target_degraded"
EVENT_TARGET_SUSPECT = "target_suspect"
# The watchdog (op06d.watchdog), while an action runs: one round of probes of its
# pinned address (after the round's gate_decision), with each result and the
# round's verdict; and, when its rounds called for it, the stop of the action
# (before its action_executed), with the rounds that led to it.
EVENT_WATCHDOG_ROUND = "watchdog_round"
EVENT_WATCHDOG_STOP = "watchdog_stop"

# What stopped a run that no signal stopped: a request through the control folder.
OUTSIDE_STOP = "an outside request"


def stopped_by(record: Mapping[str, Any]) -> str | None:
    """What stopped the run, from an operator stop's stored record or audit
    parameters, as it reads after "stopped by": the signal's name or
    ``OUTSIDE_STOP``. None when the record is not one of an operator stop."""
    if record.get("signal"):
        return str(record["signal"])
    return OUTSIDE_STOP if record.get("channel") in ("control", "web") else None


# Kinds of damage, as a refusal and log_recovered name them.
DAMAGE_TORN = "torn_last_line"
DAMAGE_MALFORMED = "malformed_entry"
DAMAGE_HASH = "hash_mismatch"
DAMAGE_CHAIN = "chain_break"
DAMAGE_SEQ = "seq_gap"
DAMAGE_ENGAGEMENT = "other_engagement"
DAMAGE_SEGMENT = "segment_link"
DAMAGE_MISSING = "missing_segment"
DAMAGE_DESCRIPTIONS = {
    DAMAGE_TORN: "torn last line (an unfinished write: no line end)",
    DAMAGE_MALFORMED: "malformed entry",
    DAMAGE_HASH: "hash mismatch (the entry was changed)",
    DAMAGE_CHAIN: "hash chain break (prev_hash is not the hash of the entry before)",
    DAMAGE_SEQ: "seq gap or reorder",
    DAMAGE_ENGAGEMENT: "entry of another engagement",
    DAMAGE_SEGMENT: "segment does not continue the one before",
    DAMAGE_MISSING: "missing segment",
}


class AuditError(Exception):
    """The audit log could not be written, read or verified."""


class AuditLogDamaged(AuditError):
    """The log does not verify: which file, which line, what kind of damage
    (``DAMAGE_*``) and where the unreadable part starts (byte offset) and how
    long it is. ``recoverable`` is True when ``recover_log`` can start a new
    segment past it (damage in the active segment's content)."""

    def __init__(self, path: Path, line: int, kind: str, detail: str, *, offset: int = 0, length: int = 0,
                 recoverable: bool = True) -> None:
        self.path, self.line, self.kind, self.detail = Path(path), line, kind, detail
        self.offset, self.length, self.recoverable = offset, length, recoverable
        super().__init__(f"{self.path}: line {line}: {DAMAGE_DESCRIPTIONS.get(kind, kind)}: {detail}")

    def as_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "line": self.line, "offset": self.offset, "length": self.length,
                "detail": self.detail}


class AuditEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    v: int
    seq: int
    ts: str  # UTC, ISO 8601, millisecond precision
    engagement: str
    event: str
    target: str | None  # repr() of the target, so hostile text cannot forge lines
    tool: str | None
    parameters: dict[str, Any]
    allowed: bool | None
    reason: str | None
    prev_hash: str
    hash: str


def _digest(body: dict[str, Any]) -> str:
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def _body(entry: AuditEntry) -> dict[str, Any]:
    d = entry.model_dump()
    del d["hash"]
    return d


# --- segments ---------------------------------------------------------------------------

_SEGMENT_RE = re.compile(r"(?P<eng>.+)\.audit(?:\.(?P<n>[1-9][0-9]*))?\.jsonl")


def segment_name(engagement_id: str, number: int) -> str:
    """``<engagement>.audit.jsonl`` for segment 1, ``<engagement>.audit.<n>.jsonl`` after."""
    return f"{engagement_id}.audit.jsonl" if number == 1 else f"{engagement_id}.audit.{number}.jsonl"


def parse_segment_name(name: str) -> tuple[str, int] | None:
    """``(engagement, segment number)`` for a segment's file name, else None."""
    m = _SEGMENT_RE.fullmatch(name)
    if m is None:
        return None
    n = int(m["n"]) if m["n"] else 1
    if m["n"] and n < 2:
        return None  # segment 1 has no number in its name
    return m["eng"], n


def segment_paths(path: str | Path) -> list[tuple[int, Path]]:
    """Every segment of the log ``path`` belongs to, in order, as
    ``(number, path)``; ``path`` may name any of its segments. A file whose name
    is not a segment's is a log of its own (one segment)."""
    p = Path(path)
    parsed = parse_segment_name(p.name)
    if parsed is None:
        return [(1, p)]
    stem, _ = parsed
    found: dict[int, Path] = {}
    try:
        names = os.listdir(p.parent)
    except OSError:
        names = []
    for name in names:
        other = parse_segment_name(name)
        if other is not None and other[0] == stem:
            found[other[1]] = p.parent / name
    if 1 not in found:
        found[1] = p.parent / segment_name(stem, 1)  # the log starts here, existing or not
    return sorted(found.items())


@dataclass(frozen=True)
class Segment:
    """One segment file as read: its valid entries, its size and SHA-256, and
    the damage from which on it could not be read (None when it all verifies).
    In a segment that a later one recovered, that damage is a sealed tail."""

    number: int
    path: Path
    size: int
    sha256: str
    entries: tuple[AuditEntry, ...]
    damage: AuditLogDamaged | None = None

    @property
    def sealed(self) -> bool:
        return self.damage is not None


@dataclass(frozen=True)
class LogState:
    """Every segment of a log, and the problem that stops it verifying, if any
    (damage in the active segment, a missing segment, or a broken link)."""

    segments: tuple[Segment, ...]
    problem: AuditLogDamaged | None = None
    entries: tuple[AuditEntry, ...] = field(default=())

    @property
    def active(self) -> Segment:
        return self.segments[-1]


@dataclass(frozen=True)
class Scan:
    """The entries read from a part of a segment, the byte offset in the file
    where each starts, and the damage that ended the read, if any."""

    entries: tuple[AuditEntry, ...]
    offsets: tuple[int, ...]
    damage: AuditLogDamaged | None = None


def scan_entries(path: Path, raw: bytes, seq: int, prev: str, engagement: str | None, *, start: int = 0,
                 lines: int = 0) -> Scan:
    """Read the entries in ``raw``, which begins at byte ``start`` of ``path``
    after ``lines`` lines, continuing the chain at ``seq`` / ``prev``, up to the
    first line that does not verify."""
    entries: list[AuditEntry] = []
    offsets: list[int] = []
    offset = 0
    n = lines

    def damaged(kind: str, detail: str) -> Scan:
        hurt = AuditLogDamaged(path, n, kind, detail, offset=start + offset, length=len(raw) - offset)
        return Scan(tuple(entries), tuple(offsets), hurt)

    while offset < len(raw):
        n += 1
        end = raw.find(b"\n", offset)
        if end < 0:
            return damaged(DAMAGE_TORN, f"{len(raw) - offset} byte(s) at offset {start + offset} without a line end")
        line = raw[offset:end]
        try:
            entry = AuditEntry.model_validate_json(line)
        except ValidationError as exc:
            first = exc.errors()[0] if exc.errors() else {}
            return damaged(DAMAGE_MALFORMED, f"not a valid audit entry ({first.get('msg', 'invalid')})")
        if entry.v != SCHEMA_VERSION:
            return damaged(DAMAGE_MALFORMED, f"unsupported schema version {entry.v}")
        if entry.seq != seq + 1:
            return damaged(DAMAGE_SEQ, f"seq {entry.seq} where {seq + 1} was expected")
        if entry.prev_hash != prev:
            return damaged(DAMAGE_CHAIN, f"prev_hash {entry.prev_hash[:12]} is not {prev[:12]}")
        if _digest(_body(entry)) != entry.hash:
            return damaged(DAMAGE_HASH, f"seq {entry.seq}: its hash does not match its content")
        if engagement is not None and entry.engagement != engagement:
            return damaged(DAMAGE_ENGAGEMENT, f"engagement {entry.engagement!r}, not {engagement!r}")
        engagement = entry.engagement
        seq, prev = entry.seq, entry.hash
        entries.append(entry)
        offsets.append(start + offset)
        offset = end + 1
    return Scan(tuple(entries), tuple(offsets))


def _scan(number: int, path: Path, raw: bytes, seq: int, prev: str, engagement: str | None) -> Segment:
    """Read one whole segment, continuing the chain at ``seq`` / ``prev``."""
    scan = scan_entries(path, raw, seq, prev, engagement)
    return Segment(number, path, len(raw), hashlib.sha256(raw).hexdigest(), scan.entries, scan.damage)


def link_problem(before: Segment, after: Segment) -> str | None:
    """Why ``after`` does not continue ``before`` with a ``log_recovered`` that
    seals ``before``'s damaged tail; None when it does."""
    if not after.entries:
        return "it has no valid first entry"
    first = after.entries[0]
    if first.event != EVENT_LOG_RECOVERED:
        return f"its first entry is {first.event}, not {EVENT_LOG_RECOVERED}"
    if before.damage is None:
        return f"{before.path.name} verifies, so there was nothing to recover"
    p = first.parameters
    last = before.entries[-1] if before.entries else None
    expected = {
        "previous_segment": before.path.name, "previous_sha256": before.sha256, "previous_size": before.size,
        "last_valid_seq": last.seq if last else 0, "last_valid_hash": last.hash if last else None,
    }
    for key, value in expected.items():
        if key == "last_valid_hash" and last is None:
            continue
        if p.get(key) != value:
            return f"log_recovered records {key} {p.get(key)!r}, but {before.path.name} has {value!r}"
    damage = p.get("damage") or {}
    for key in ("kind", "offset", "length"):
        if damage.get(key) != getattr(before.damage, key):
            return (f"log_recovered records damage {key} {damage.get(key)!r}, but {before.path.name} has "
                    f"{getattr(before.damage, key)!r}")
    return None


def inspect_log(path: str | Path) -> LogState:
    """Read and verify every segment of the log ``path`` names. Never raises
    for damage: ``LogState.problem`` holds it, and each segment carries its
    own damaged tail. Raises ``AuditError`` only when a file cannot be read."""
    segments: list[Segment] = []
    entries: list[AuditEntry] = []
    seq, prev, engagement = 0, GENESIS_HASH, None
    numbered = segment_paths(path)
    problem: AuditLogDamaged | None = None
    for i, (number, p) in enumerate(numbered):
        if number != i + 1:
            missing = Path(p).parent / segment_name(parse_segment_name(Path(p).name)[0], i + 1)  # type: ignore[index]
            problem = AuditLogDamaged(missing, 0, DAMAGE_MISSING, f"{missing.name} does not exist, but "
                                      f"{Path(p).name} does", recoverable=False)
            break
        try:
            raw = p.read_bytes()
        except FileNotFoundError:
            if number == 1 and len(numbered) == 1:
                raw = b""  # no log yet
            else:
                raise AuditError(f"cannot read audit log {p}: it does not exist") from None
        except OSError as exc:
            raise AuditError(f"cannot read audit log {p}: {exc}") from None
        segment = _scan(number, p, raw, seq, prev, engagement)
        if segments:
            why = link_problem(segments[-1], segment)
            if why is not None:
                problem = AuditLogDamaged(p, 1, DAMAGE_SEGMENT, f"{p.name} does not continue "
                                          f"{segments[-1].path.name}: {why}", recoverable=False)
                segments.append(segment)
                break
        segments.append(segment)
        entries.extend(segment.entries)
        if segment.entries:
            seq, prev, engagement = segment.entries[-1].seq, segment.entries[-1].hash, segment.entries[-1].engagement
    if problem is None and segments and segments[-1].damage is not None:
        problem = segments[-1].damage
    return LogState(tuple(segments), problem, tuple(entries))


def read_log(path: str | Path) -> list[AuditEntry]:
    """Every entry of the log ``path`` names (any of its segments), in order,
    verified: each entry's hash, the chain, the sequence, and the links
    between segments. Raises ``AuditLogDamaged`` (an ``AuditError``) when it
    does not verify. A recovered segment's sealed tail is not an error; its
    entries are not part of the chain and are not returned
    (``inspect_log`` reports it)."""
    p = Path(path)
    if not p.exists() and len(segment_paths(p)) == 1:
        raise AuditError(f"cannot read audit log {p}: it does not exist")
    state = inspect_log(p)
    if state.problem is not None:
        raise state.problem
    return list(state.entries)


def verify_log(path: str | Path) -> int:
    """Verify a log's integrity (every segment); return the number of entries."""
    return len(read_log(path))


class AuditLog:
    """Append-only audit log for one engagement."""

    def __init__(
        self,
        path: str | Path,
        engagement_id: str,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        # Second line of defense: same shared engagement-id rule the schema
        # enforces at load, so a hand-built id can't escape the log directory.
        if not is_valid_engagement_id(engagement_id):
            raise AuditError(f"engagement id {engagement_id!r} is not safe to use in a log")
        self.engagement_id = engagement_id
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock = threading.Lock()
        self._failed = False
        self._seq = 0
        self._prev = GENESIS_HASH
        self._observers: list[Callable[[AuditEntry], None]] = []
        self._run_id: str | None = None
        # ``path`` may name any segment: entries go to the active (highest-numbered) one.
        given = Path(path)
        if not given.exists() and given != segment_paths(given)[0][1]:
            raise AuditError(f"no audit log segment {given}")
        state = inspect_log(given)
        if state.problem is not None:
            raise state.problem  # refuses to extend a damaged log
        if state.entries and state.entries[0].engagement != engagement_id:
            raise AuditError(f"{given} belongs to a different engagement")
        self.path = state.active.path
        if state.entries:
            self._seq, self._prev = state.entries[-1].seq, state.entries[-1].hash

    @classmethod
    def for_engagement(
        cls,
        engagement: Engagement,
        log_dir: str | Path,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> AuditLog:
        """Open (or resume) the log for an engagement and record that it was
        opened, with the authorization and scope in force. The file is
        ``<log_dir>/<engagement id>.audit.jsonl``."""
        directory = Path(log_dir)
        directory.mkdir(parents=True, exist_ok=True)
        log = cls(directory / f"{engagement.engagement}.audit.jsonl",
                  engagement.engagement, clock=clock)
        log.record(
            EVENT_LOG_OPENED,
            parameters={
                "authorization": engagement.authorization.model_dump(mode="json"),
                "scope": engagement.scope.model_dump(mode="json"),
                "intensity": engagement.intensity.model_dump(mode="json"),
                "objective": engagement.objective,
                # A tool credential's reference only, never its source's value.
                **({"tool_credentials": {name: {"ref": ref} for name, (ref, _) in
                                         sorted(engagement.credential_refs().items())}}
                   if engagement.tool_credentials else {}),
            },
        )
        return log

    @property
    def run_id(self) -> str | None:
        """The run every entry is written for, or None outside a run."""
        return self._run_id

    def set_run(self, run_id: str) -> None:
        """From now on every entry carries ``parameters.run_id = run_id``."""
        if not isinstance(run_id, str) or not run_id:
            raise AuditError("a run context needs a non-empty run id")
        with self._lock:
            self._run_id = run_id

    def clear_run(self) -> None:
        """The run is closed: entries carry no run id from now on."""
        with self._lock:
            self._run_id = None

    def record(
        self,
        event: str,
        *,
        target: object = None,
        tool: str | None = None,
        parameters: dict[str, Any] | None = None,
        allowed: bool | None = None,
        reason: str | None = None,
    ) -> AuditEntry:
        """Append one entry durably. Raises ``AuditError`` on any failure, and
        (without writing) when ``parameters.run_id`` differs from the run context."""
        with self._lock:
            if self._failed:
                raise AuditError("audit log is unusable after an earlier write failure")
            if self._run_id is not None:
                given = (parameters or {}).get("run_id", self._run_id)
                if given != self._run_id:
                    raise AuditError(f"{event} entry names run {given!r}, but the log is recording "
                                     f"run {self._run_id!r}")
                parameters = {**(parameters or {}), "run_id": self._run_id}
            try:
                entry = self._build(event, target, tool, parameters, allowed, reason)
                line = entry.model_dump_json().encode("utf-8") + b"\n"
                with open(self.path, "ab") as f:
                    f.write(line)
                    f.flush()
                    os.fsync(f.fileno())
            except Exception as exc:
                self._failed = True  # a partial line may exist; do not write past it
                raise AuditError(f"audit write failed: {type(exc).__name__}: {exc}") from None
            self._seq, self._prev = entry.seq, entry.hash
            observers = list(self._observers)
        # Outside the lock, after the entry is durable: an observer (the live
        # activity stream) sees only what is in the log, and cannot fail a write.
        for observer in observers:
            try:
                observer(entry)
            except Exception:
                pass
        return entry

    def add_observer(self, observer: Callable[[AuditEntry], None]) -> None:
        """Call ``observer(entry)`` after each entry from now on is written."""
        with self._lock:
            self._observers.append(observer)

    def remove_observer(self, observer: Callable[[AuditEntry], None]) -> None:
        with self._lock:
            if observer in self._observers:
                self._observers.remove(observer)

    def _build(self, event, target, tool, parameters, allowed, reason) -> AuditEntry:
        return _entry(self._seq + 1, self._prev, self.engagement_id, self._clock(), event, target, tool,
                      parameters, allowed, reason)

    def sink(
        self,
        *,
        tool: str,
        parameters: dict[str, Any] | None = None,
        event: str = EVENT_GATE_DECISION,
        on_entry: Callable[[AuditEntry], None] | None = None,
    ) -> AuditSink:
        """An ``AuditSink`` bound to the action being gated. Pass it as the
        ``audit=`` argument of the gate; the gate never needs to know about
        tools or parameters.

        ``event`` selects the entry type. For gate decisions and approvals the
        ``allowed`` flag is stored; for any other event (e.g. an injection
        flag) there is no allow/deny, so it is stored as null. ``on_entry``
        is called with each entry the sink writes (the toolbox keeps the
        ``seq`` of an action's gate decision)."""

        def write(target: str, allowed: bool, reason: str) -> None:
            entry = self.record(
                event,
                target=target,
                tool=tool,
                parameters=parameters,
                allowed=allowed if event in _ALLOWED_EVENTS else None,
                reason=reason,
            )
            if on_entry is not None:
                on_entry(entry)

        return write

    def record_dns_pin(self, hostname: str, resolved_ips: object) -> AuditEntry:
        """Record a hostname's resolve-once pin: the first, and only,
        resolution of ``hostname`` for this engagement. Matches the
        ``PinAuditor`` shape ``DnsPinner`` expects, so it can be passed
        straight through as ``Gate(..., audit_pin=log.record_dns_pin)``.
        Raises ``AuditError`` on failure, same as any other write - letting
        that propagate (rather than swallowing it) is what makes an
        unrecorded pin deny the action instead of silently proceeding."""
        ips = list(resolved_ips) if isinstance(resolved_ips, (list, tuple)) else [resolved_ips]
        return self.record(
            EVENT_DNS_PINNED, target=hostname, parameters={"resolved_ips": ips},
            reason=f"pinned {hostname!r} -> {ips}",
        )

    def record_address_group(self, group: dict[str, Any], *, mode: str, notice: str) -> AuditEntry:
        """Record one address group of the fixed plan (``op06d.targets``),
        before any action runs. Raises ``AuditError`` on failure."""
        return self.record(
            EVENT_ADDRESS_GROUP, target=group.get("address"), tool="planner",
            parameters={"name_and_ip": mode, **group}, reason=notice,
        )

    def record_execution(
        self,
        *,
        tool: str,
        target: object,
        parameters: dict[str, Any] | None = None,
        status: str,
        detail: str | None = None,
    ) -> AuditEntry:
        """Record that an allowed action actually ran, and how it ended
        (``status`` e.g. "ok", "error", "timeout")."""
        return self.record(
            EVENT_ACTION_EXECUTED,
            target=target,
            tool=tool,
            parameters=parameters,
            reason=f"{status}: {detail}" if detail else status,
        )


def _entry(seq: int, prev: str, engagement_id: str, when: datetime, event: str, target: object,
           tool: str | None, parameters: dict[str, Any] | None, allowed: bool | None,
           reason: str | None) -> AuditEntry:
    # Round-trip through JSON so what is hashed is exactly what is stored.
    params = scrub(json.loads(json.dumps(parameters or {}, default=repr, sort_keys=True)))
    ts = when.astimezone(timezone.utc).isoformat(timespec="milliseconds")
    fields: dict[str, Any] = {
        "v": SCHEMA_VERSION,
        "seq": seq,
        "ts": ts.replace("+00:00", "Z"),
        "engagement": engagement_id,
        "event": event,
        "target": None if target is None else scrub_text(_safe_repr(target)),
        "tool": scrub_text(tool) if isinstance(tool, str) else tool,
        "parameters": params,
        "allowed": allowed,
        "reason": scrub_text(reason) if isinstance(reason, str) else reason,
        "prev_hash": prev,
    }
    return AuditEntry(**fields, hash=_digest(fields))


# --- recovery ---------------------------------------------------------------------------

class NothingToRecover(AuditError):
    """``recover_log`` on a log that verifies."""


@dataclass(frozen=True)
class Recovery:
    """What ``recover_log`` did: the damaged segment it sealed and the new one."""

    previous: Segment
    damage: AuditLogDamaged
    path: Path
    entry: AuditEntry
    entries: int  # entries of the whole log that verify, the new one included


def recover_log(path: str | Path, engagement_id: str, *, reason: str, operator: dict[str, Any],
                clock: Callable[[], datetime] | None = None) -> Recovery:
    """Start the next segment of a log whose active segment is damaged. The
    damaged segment is not changed, truncated or renamed. The new segment's
    only entry, ``log_recovered``, continues the chain from the last valid
    entry and records the damaged segment's name, SHA-256 and size, the last
    valid seq and hash, the unreadable part's offset and length and kind of
    damage, ``reason`` and ``operator`` (who ran it). The caller holds the
    output folder's writer lock.

    Raises ``NothingToRecover`` when the log verifies, and ``AuditError``
    when the damage is not one recovery can seal (a missing segment or a
    segment that does not continue the one before it: those files were
    changed after they were written)."""
    if not is_valid_engagement_id(engagement_id):
        raise AuditError(f"engagement id {engagement_id!r} is not safe to use in a log")
    if not isinstance(reason, str) or not reason.strip():
        raise AuditError("a recovery needs a reason")
    state = inspect_log(path)
    if state.problem is None:
        raise NothingToRecover(f"{state.active.path} verifies ({len(state.entries)} entries): nothing to recover")
    damage = state.problem
    if not damage.recoverable or damage.path != state.active.path:
        raise AuditError(f"{damage}; a recovery cannot seal this: the segments were changed after they "
                         "were written")
    if state.entries and state.entries[0].engagement != engagement_id:
        raise AuditError(f"{state.segments[0].path} belongs to engagement {state.entries[0].engagement!r}, "
                         f"not {engagement_id!r}")
    previous = state.active
    stem = parse_segment_name(previous.path.name)
    if stem is None:
        raise AuditError(f"{previous.path.name} is not named as an audit log segment "
                         f"(<engagement>.audit.jsonl); it cannot be recovered")
    target = previous.path.parent / segment_name(stem[0], previous.number + 1)
    if target.exists():
        raise AuditError(f"{target} already exists")
    last = state.entries[-1] if state.entries else None
    entry = _entry(
        (last.seq if last else 0) + 1, last.hash if last else GENESIS_HASH, engagement_id,
        (clock or (lambda: datetime.now(timezone.utc)))(), EVENT_LOG_RECOVERED, None, "operator",
        {"previous_segment": previous.path.name, "previous_sha256": previous.sha256,
         "previous_size": previous.size, "last_valid_seq": last.seq if last else 0,
         "last_valid_hash": last.hash if last else GENESIS_HASH, "damage": damage.as_dict(),
         "segment": target.name, "reason": reason.strip(), "operator": operator},
        None,
        f"{previous.path.name} damaged at line {damage.line} ({damage.kind}, {damage.length} byte(s) at offset "
        f"{damage.offset}); the log continues in {target.name} from seq {last.seq if last else 0}",
    )
    # Written whole to a temporary file and moved into place, so the new
    # segment never holds a torn first entry.
    temporary = target.parent / f".{target.name}.{os.getpid()}.tmp"
    try:
        with open(temporary, "wb") as f:
            f.write(entry.model_dump_json().encode("utf-8") + b"\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, target)
    except OSError as exc:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise AuditError(f"cannot write {target}: {exc}") from None
    after = inspect_log(target)
    if after.problem is not None:
        raise AuditError(f"the new segment {target} does not verify: {after.problem}")
    return Recovery(previous, damage, target, entry, len(after.entries))


def _safe_repr(value: object) -> str:
    text = repr(value)
    if len(text) > MAX_TARGET_CHARS:
        text = text[:MAX_TARGET_CHARS] + f"...[truncated {len(text) - MAX_TARGET_CHARS} chars]"
    return text
