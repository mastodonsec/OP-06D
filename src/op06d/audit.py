"""Audit log: the liability record.

One append-only JSONL file per engagement, keyed to the engagement ID from the
engagement model, so a client's trail is self-contained and handoverable as evidence.
What reads it: ``op06d`` verifies the chain with ``read_log`` / ``verify_log``
before it extends a log and on request, and the live activity stream
(``op06d.activity``) observes each entry as it is written. The report does not
read its content: closing a run records the log's SHA-256 in the evidence store
(``runs.audit_log_sha256``) and the report shows that hash.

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

Single writer: one ``AuditLog`` per engagement file per process. Concurrent
writers would break the chain, which verification then reports.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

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
# entry nmap scans, which entries nuclei scans, and the name_and_ip mode.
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
# The operator stopped the run (SIGINT or SIGTERM); the run is closed as interrupted.
EVENT_RUN_INTERRUPTED = "run_interrupted"
# An action was stopped at its deadline (the authorization window end, or the
# LLM planner's wall-clock end); its action_executed entry follows.
EVENT_DEADLINE_REACHED = "deadline_reached"
# The operator's answer at the run brief, before any action: RUN NOW (allowed)
# or EXIT (not allowed), where it came from, and the plan it covered.
EVENT_RUN_BRIEF = "run_brief"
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


class AuditError(Exception):
    """The audit log could not be written, read or verified."""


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


def read_log(path: str | Path) -> list[AuditEntry]:
    """Parse and verify a log. Raises ``AuditError`` on any malformed line,
    broken hash chain, or sequence gap."""
    p = Path(path)
    try:
        raw = p.read_bytes()
    except OSError as exc:
        raise AuditError(f"cannot read audit log {p}: {exc}") from None
    entries: list[AuditEntry] = []
    prev = GENESIS_HASH
    lines = raw.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()  # file ends with the newline after the last entry
    for n, line in enumerate(lines, start=1):
        try:
            entry = AuditEntry.model_validate_json(line)
        except ValidationError as exc:
            raise AuditError(f"{p}: line {n} is not a valid audit entry: {exc}") from None
        if entry.v != SCHEMA_VERSION:
            raise AuditError(f"{p}: line {n} has unsupported schema version {entry.v}")
        if entry.seq != n:
            raise AuditError(f"{p}: line {n} has seq {entry.seq} (entry missing or reordered)")
        if entry.prev_hash != prev:
            raise AuditError(f"{p}: line {n} breaks the hash chain")
        if _digest(_body(entry)) != entry.hash:
            raise AuditError(f"{p}: line {n} was modified (hash mismatch)")
        prev = entry.hash
        entries.append(entry)
    return entries


def verify_log(path: str | Path) -> int:
    """Verify a log's integrity; return the number of entries."""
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
        self.path = Path(path)
        self.engagement_id = engagement_id
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock = threading.Lock()
        self._failed = False
        self._seq = 0
        self._prev = GENESIS_HASH
        self._observers: list[Callable[[AuditEntry], None]] = []
        self._run_id: str | None = None
        if self.path.exists():
            existing = read_log(self.path)  # refuses to extend a corrupt log
            if any(e.engagement != engagement_id for e in existing):
                raise AuditError(f"{self.path} belongs to a different engagement")
            if existing:
                self._seq, self._prev = existing[-1].seq, existing[-1].hash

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
        # Round-trip through JSON so what is hashed is exactly what is stored.
        params = scrub(json.loads(json.dumps(parameters or {}, default=repr, sort_keys=True)))
        ts = self._clock().astimezone(timezone.utc).isoformat(timespec="milliseconds")
        fields: dict[str, Any] = {
            "v": SCHEMA_VERSION,
            "seq": self._seq + 1,
            "ts": ts.replace("+00:00", "Z"),
            "engagement": self.engagement_id,
            "event": event,
            "target": None if target is None else scrub_text(_safe_repr(target)),
            "tool": scrub_text(tool) if isinstance(tool, str) else tool,
            "parameters": params,
            "allowed": allowed,
            "reason": scrub_text(reason) if isinstance(reason, str) else reason,
            "prev_hash": self._prev,
        }
        return AuditEntry(**fields, hash=_digest(fields))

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


def _safe_repr(value: object) -> str:
    text = repr(value)
    if len(text) > MAX_TARGET_CHARS:
        text = text[:MAX_TARGET_CHARS] + f"...[truncated {len(text) - MAX_TARGET_CHARS} chars]"
    return text
