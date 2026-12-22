# SPDX-License-Identifier: AGPL-3.0-or-later
"""Long-running remote tools: a scan on a separate service, driven over its API.

A plugin with a ``LongRunning`` declaration (``op06d.toolplugin``) is a remote
tool, such as a vulnerability manager whose scans take hours. Its action goes
through ``GatedToolbox.execute`` like any other (validation, refusals, the
gate, approval); at the run step the toolbox builds the plugin's
``RemoteHandle`` and ``drive`` runs the scan:

    the handle's exact target list == the gate's pinned address
        -> create the remote task -> record it for recovery -> scan_started
        -> start -> poll (scan_progress) -> finished or stopped
        -> results for the pinned address only -> action_executed

Stops. ``RemoteHandle`` implements ``op06d.interrupt.Process``, so an operator
stop (``StopController``) and the deadline guard stop it exactly as they stop
a tool process. ``terminate()`` and ``kill()`` only put a request on a
reentrant queue (``queue.SimpleQueue``, safe in a signal handler) for one of
the handle's two worker threads; the remote calls (``stop_remote``, and
``kill_remote`` once the terminate grace has passed without a confirmed stop)
run on those threads, never in the signal handler. ``poll()`` reads only
local state.

Watchdog. The scan is stopped once the deadline less the plugin's
``stop_lead_seconds`` is reached; the deadline guard stays the backstop. The
target health watchdog (``op06d.watchdog``, ``RemoteRun.watchdog``) is ticked
on every poll: when its rounds find the target no longer answering, the scan is
stopped the same way (``stopped_by`` ``watchdog``, status
``target_unresponsive``), with its partial results kept. The
stop lead is at least ``MIN_STOP_LEAD_S``, so the stop and its kill
escalation are asked for before the deadline guard fires. A remote tool keeps
the partial results it can read when it is stopped (at the deadline, by the
operator or after an error): they are stored, labelled partial in the
findings and in the coverage text. Results for any address other than the
pinned one are dropped and the status is ``off_target_activity``. At most
``MAX_RESULT_ROWS`` results and ``MAX_RESULT_BYTES`` of them are kept per
action (a plugin may set lower caps); past a cap the rest are not kept and
the status is ``results_truncated`` (``output_too_large`` for the byte cap).

Recovery. While its scan runs, a remote task is recorded in the evidence
store (``recording``, set up by ``op06d run``). The record is cleared when
the scan finished, when its stop was confirmed or when it never started; a
stop the service did not confirm keeps it, says so on the console and in the
report's Limitations. ``op06d runs --close`` asks the plugin's
``recovery_stop`` to stop every task still recorded (``recover``), for a
crashed run and for a closed one. docs/long-running-tools.md describes it for
tool authors.

Cleanup. Once the action and its findings are stored, the toolbox's
``after_store`` calls the handle's ``cleanup`` (``cleanup``): the plugin
removes what it created on the service. A task whose stop was not confirmed
is left for recovery.
"""

from __future__ import annotations

import ipaddress
import json
import math
import queue
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from types import MappingProxyType
from typing import Any, Callable, Iterator, Mapping, Sequence

from op06d import interrupt
from op06d.audit import (
    EVENT_SCAN_CLEANUP,
    EVENT_SCAN_FINISHED,
    EVENT_SCAN_PROGRESS,
    EVENT_SCAN_STARTED,
    EVENT_SCAN_STOPPED,
    AuditError,
)
from op06d.redaction import scrub, scrub_text

__all__ = [
    "RemoteHandle", "RemoteStatus", "RemoteRequest", "RemoteRun", "RemoteOutcome", "RecoveryRequest",
    "drive", "planned_targets", "canonical", "check_limits", "limits_text", "error_text", "recording", "recover",
    "check_facts", "cleanup", "NotReady", "READY", "NOT_READY", "CANNOT_ASK",
]

PROGRESS_EVERY_S = 60.0  # a scan_progress entry at least this often, and on every status change
STATUS_ERRORS_TO_STOP = 3  # consecutive failed status polls before the scan is stopped as an error
RECOVERY_TIMEOUT_S = 60.0  # how long op06d runs --close waits for one recovery stop
MAX_LIMITS = 16
MAX_FACTS_BYTES = 16_000  # a handle's facts, as JSON, at most this many bytes
CLEANUP_TIMEOUT_S = 60.0  # how long after_store waits for a handle's cleanup
MAX_RESULT_ROWS = 1_000  # results kept per action; a plugin may set a lower cap (LongRunning)
MAX_RESULT_BYTES = 5_000_000  # bytes of results kept per action (as JSON); a plugin may set a lower cap
# The least stop lead: the toolbox's deadline lead plus the terminate grace, so the
# stop and its kill escalation are both asked for before the deadline guard fires.
MIN_STOP_LEAD_S = math.ceil(interrupt.DEADLINE_STOP_LEAD_S + interrupt.TERMINATE_GRACE_S)

BY_OPERATOR = "operator"
BY_DEADLINE = "deadline"
BY_ERROR = "error"
BY_WATCHDOG = "watchdog"

STATUS_INTERRUPTED = "interrupted"  # stopped by the operator; partial results kept
STATUS_DEADLINE = "deadline_reached"  # stopped at its deadline; partial results kept
STATUS_REMOTE_ERROR = "remote_error"  # the service failed; partial results kept
STATUS_TARGET_UNRESPONSIVE = "target_unresponsive"  # the watchdog stopped it; partial results kept
STATUS_OFF_TARGET = "off_target_activity"  # results for other addresses were dropped
STATUS_RESULTS_TRUNCATED = "results_truncated"  # more results than MAX_RESULT_ROWS; the first ones kept
STATUS_OUTPUT_TOO_LARGE = "output_too_large"  # more than MAX_RESULT_BYTES of results; the first ones kept
REMOTE_TARGETS_MISMATCH = "remote_targets_mismatch"  # refusal: the list is not the pinned address
REMOTE_HANDLE_FAILED = "remote_handle_failed"  # refusal: the handle or its target list failed


@dataclass(frozen=True)
class RemoteStatus:
    """A remote task's state as the service reports it. ``state`` is the
    service's word ("Requested", "Running", "Done"); ``percent`` 0-100 when it
    reports one; ``done`` once the task has ended there (finished or stopped)."""

    state: str
    percent: int | None = None
    done: bool = False


@dataclass(frozen=True)
class EgressRoute:
    """How a tool whose packets leave through the OpenVAS egress gateway
    (``op06d.egress``) reaches its target: ``stand_in`` is the address it
    submits to its service in place of the target, which the gateway
    translates 1:1 to the target for this run; ``gateway`` is the gateway's
    own address on the scanner's network, a hop the results may show. The
    plugin maps every result back to the target."""

    stand_in: str
    gateway: str | None = None


@dataclass(frozen=True)
class RemoteRequest:
    """What ``LongRunning.handle_factory`` gets for one action: the address
    the gate pinned (the only one it may scan), the original hostname when the
    target was one (for display or SNI, never to connect to), the action's
    parameters, the limits the engagement's rate maps to, the deadline, for a
    tool with ``open_ports_from_run`` the open TCP ports this run's port
    scans found on the address (sorted), and for a tool whose plugin sets
    ``egress_gateway`` the route through the egress gateway."""

    target: str
    hostname: str | None
    parameters: Mapping[str, Any]
    limits: Mapping[str, Any]
    deadline: datetime
    open_ports: tuple[int, ...] = ()
    egress: EgressRoute | None = None


@dataclass(frozen=True)
class RecoveryRequest:
    """What ``LongRunning.recovery_stop`` gets for a remote task a crashed run
    left: its id, where the service is, and the credentials the plugin
    declares, read again from their sources (by name)."""

    task_id: str
    endpoint_ref: str
    credentials: Mapping[str, Any] = field(default_factory=dict)


class _StopState:
    """A handle's stop requests and their outcome. Two daemon workers wait on
    reentrant queues: one runs ``stop_remote``, the other ``kill_remote``."""

    def __init__(self, handle: "RemoteHandle") -> None:
        self.terminate_requested = False
        self.kill_requested = False
        self.stop_confirmed = False
        self.kill_confirmed = False
        self.finished = False
        self.stop_error: str | None = None
        self.stop_thread: str | None = None  # the worker's thread name, for the record
        self.confirmed = threading.Event()  # set by a worker; waited on by the driver, never in a handler
        self.settled = threading.Event()  # confirmed, or the kill escalation failed too: nothing left to wait for
        self._queues = {"stop": queue.SimpleQueue(), "kill": queue.SimpleQueue()}
        for kind in self._queues:
            threading.Thread(target=self._work, args=(handle, kind), name=f"op06d-remote-{kind}",
                             daemon=True).start()

    def request(self, kind: str) -> None:
        """Signal-handler safe: a flag and a reentrant queue put, nothing else."""
        if kind == "kill":
            self.kill_requested = True
        else:
            self.terminate_requested = True
        self._queues[kind].put(kind)

    def close(self) -> None:
        for q in self._queues.values():
            q.put(None)

    def _work(self, handle: "RemoteHandle", kind: str) -> None:
        q = self._queues[kind]
        while True:
            item = q.get()
            if item is None:
                return
            if (kind == "stop" and self.stop_confirmed) or (kind == "kill" and self.kill_confirmed):
                continue  # asked again: one remote stop is enough
            self.stop_thread = threading.current_thread().name
            try:
                (handle.stop_remote if kind == "stop" else handle.kill_remote)()
            except Exception as exc:
                self.stop_error = error_text(exc)
                if kind == "kill":
                    self.settled.set()
                continue
            if kind == "stop":
                self.stop_confirmed = True
            else:
                self.kill_confirmed = True
            self.confirmed.set()
            self.settled.set()

    def poll(self) -> int | None:
        if self.finished:
            return 0
        if self.stop_confirmed or self.kill_confirmed:
            return 1
        return None


_CORE_METHODS = ("poll", "terminate", "kill")


class RemoteHandle:
    """One remote scan, as the plugin drives its service. A plugin subclasses
    it and implements the remote calls; they, the class's other methods and
    the plugin's ``recovery_stop`` are the only places outside ``run`` where a
    plugin may use the network (docs/plugin-boundary.md).

    The plugin implements:

    * ``targets()``: the exact list of addresses it will submit. The toolbox
      refuses the action unless it equals the pinned address.
    * ``create(targets) -> task id``: create the remote task for those
      addresses, without starting it.
    * ``start()``: start it.
    * ``status() -> RemoteStatus``.
    * ``results() -> [mapping]``: the results it can read now, finished or
      not; each has ``"host"`` (an IP address).
    * ``stop_remote()``: ask the service to stop the task (on a stop worker).
    * ``kill_remote()``: the escalation after the terminate grace (default:
      ``stop_remote`` again).
    * ``close()``: release the connection (default: nothing).
    * ``cleanup()``: remove what the plugin created on the service, called
      after the action is stored, and only when the task finished, its stop
      was confirmed or it never started; returns a short text of what it
      removed (default: nothing).

    and sets ``endpoint_ref`` (where the service is, no secret),
    ``config_name`` (the scan configuration) and, optionally, ``facts``: a
    mapping of what the plugin wants recorded about the scan (its
    configuration's id and hash, the service's data versions), read after
    ``create`` for the ``scan_started`` entry and again after ``results``
    for the coverage (``check_facts``). ``poll``, ``terminate`` and ``kill``
    belong to OP-06D and cannot be overridden."""

    endpoint_ref: str = ""
    config_name: str = ""
    facts: Mapping[str, Any] = MappingProxyType({})

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        for name in _CORE_METHODS:
            if name in cls.__dict__:
                raise TypeError(f"{cls.__name__} may not override RemoteHandle.{name}")

    # -- the plugin's remote calls ------------------------------------------------
    def targets(self) -> Sequence[str]:
        raise NotImplementedError

    def create(self, targets: tuple[str, ...]) -> str:
        raise NotImplementedError

    def start(self) -> None:
        raise NotImplementedError

    def status(self) -> RemoteStatus:
        raise NotImplementedError

    def results(self) -> Sequence[Mapping[str, Any]]:
        raise NotImplementedError

    def stop_remote(self) -> None:
        raise NotImplementedError

    def kill_remote(self) -> None:
        self.stop_remote()

    def close(self) -> None:
        return None

    def cleanup(self) -> str:
        return ""

    # -- op06d.interrupt.Process: flags only, the workers make the calls ------------
    def poll(self) -> int | None:
        state = _state_of(self)
        return None if state is None else state.poll()

    def terminate(self) -> None:
        state = _state_of(self)
        if state is not None:
            state.request("stop")

    def kill(self) -> None:
        state = _state_of(self)
        if state is not None:
            state.request("kill")


_STATE_ATTR = "_op06d_stop_state"


def _state_of(handle: RemoteHandle) -> _StopState | None:
    return handle.__dict__.get(_STATE_ATTR)


def _attach(handle: RemoteHandle) -> _StopState:
    state = _StopState(handle)
    handle.__dict__[_STATE_ATTR] = state
    return state


class NotReady(RuntimeError):
    """Raised by ``RemoteHandle.create`` when the service cannot take a scan
    yet. Its message is recorded as it is, without the exception's type, so
    it can tell the operator what to wait for."""


# What a long-running plugin's readiness check (``LongRunning.readiness``) answers.
READY = "ready"  # the service can take a scan now
NOT_READY = "not_ready"  # it answers, but cannot take a scan yet (feeds or checks still loading)
CANNOT_ASK = "cannot_ask"  # it could not be asked (no session, an error)


def error_text(exc: BaseException) -> str:
    """An exception from the remote API as it may be recorded: scrubbed of every registered secret."""
    text = str(exc) if isinstance(exc, NotReady) else f"{type(exc).__name__}: {exc}"
    return scrub_text(" ".join(text.split()))[:300]


def _text(value: object, limit: int = 200) -> str:
    text = " ".join(str(value).split()) if value is not None else ""
    text = scrub_text(text)[:limit]
    return text if text.isprintable() else ""


def planned_targets(handle: RemoteHandle) -> tuple[str, ...]:
    """The handle's target list, canonical (``ipaddress`` form). Raises
    ``ValueError`` for anything that is not a non-empty list of addresses or
    networks."""
    listed = handle.targets()
    if isinstance(listed, (str, bytes)) or not listed:
        raise ValueError("the target list must be a non-empty list of addresses")
    return canonical(listed)


def canonical(listed: Sequence[object]) -> tuple[str, ...]:
    """Addresses and networks in their ``ipaddress`` form, in order. Raises ``ValueError``."""
    out = []
    for item in listed:
        if not isinstance(item, str):
            raise ValueError("every target must be a string")
        out.append(str(ipaddress.ip_network(item, strict=True)) if "/" in item
                   else str(ipaddress.ip_address(item)))
    return tuple(out)


def check_limits(value: object) -> dict[str, Any]:
    """A rate mapping's result, checked: at most ``MAX_LIMITS`` identifier keys
    with integer, string or boolean values. Raises ``ValueError``."""
    if not isinstance(value, Mapping) or not value or len(value) > MAX_LIMITS:
        raise ValueError("the rate mapping must return a non-empty mapping")
    out: dict[str, Any] = {}
    for key in sorted(value):
        v = value[key]
        if not isinstance(key, str) or not key.isidentifier():
            raise ValueError("limit names must be identifiers")
        if isinstance(v, str):
            if not v or len(v) > 64 or not v.isprintable():
                raise ValueError(f"limit {key} must be a short printable value")
        elif not isinstance(v, (int, bool)):
            raise ValueError(f"limit {key} must be an integer, a string or a boolean")
        out[key] = v
    return out


def _fact_value(value: object, depth: int) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return _text(value, 500)
    if depth >= 3:
        raise ValueError("facts nest too deep")
    if isinstance(value, Mapping):
        out = {}
        for k, v in value.items():
            if not isinstance(k, str) or not k or len(k) > 64 or not k.isprintable():
                raise ValueError("fact names must be short printable strings")
            out[k] = _fact_value(v, depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [_fact_value(v, depth + 1) for v in value]
    raise ValueError(f"a fact of type {type(value).__name__}")


def check_facts(value: object) -> dict[str, Any]:
    """A handle's ``facts`` as they may be recorded: identifier keys, values
    that are strings (scrubbed, printable), numbers, booleans, None, lists
    or mappings of those (three levels at most), and ``MAX_FACTS_BYTES`` as
    JSON at most. Anything else gives ``{}``."""
    try:
        if not isinstance(value, Mapping):
            return {}
        out = {}
        for key in sorted(value):
            if not isinstance(key, str) or not key.isidentifier():
                return {}
            out[key] = _fact_value(value[key], 0)
        return out if len(json.dumps(out, sort_keys=True)) <= MAX_FACTS_BYTES else {}
    except (ValueError, TypeError, RecursionError):
        return {}


def limits_text(limits: Mapping[str, Any]) -> str:
    """``max_checks=4,max_hosts=1``"""
    return ",".join(f"{k}={v}" for k, v in sorted(limits.items()))


# -- the record of a run's remote tasks ---------------------------------------------

_recorder: tuple[Callable[..., Any], Callable[[Any], None]] | None = None


@contextmanager
def recording(start: Callable[..., Any], end: Callable[[Any], None]) -> Iterator[None]:
    """While active, a remote task is recorded with ``start(plugin=,
    endpoint_ref=, task_id=, credentials=)`` before its scan starts, and
    ``end(token)`` clears it when the scan ends."""
    global _recorder
    previous, _recorder = _recorder, (start, end)
    try:
        yield
    finally:
        _recorder = previous


# -- the driver ------------------------------------------------------------------------

@dataclass
class RemoteRun:
    """What the toolbox gives ``drive`` for one action."""

    plugin: str
    handle: RemoteHandle
    pinned: tuple[str, ...]
    limits: Mapping[str, Any]
    deadline: datetime
    deadline_of: str
    stop_lead_seconds: int
    poll_interval_s: float
    credentials: list[dict[str, str]]  # name, ref, source: never a value
    clock: Callable[[], datetime]
    sleep: Callable[[float], None] = time.sleep
    record: Callable[[str, dict[str, Any], str], None] = lambda event, parameters, reason: None
    grace: float = interrupt.TERMINATE_GRACE_S
    max_result_rows: int = MAX_RESULT_ROWS
    max_result_bytes: int = MAX_RESULT_BYTES
    # A tool without a packets-per-second cap that the engagement pre-approved: who
    # authorized it and the sentence the plan showed; kept with the coverage.
    pre_approved: Mapping[str, Any] | None = None
    # The target health watchdog (op06d.watchdog.Watchdog), ticked on every poll with the
    # seconds since the scan started; True stops the scan.
    watchdog: Any = None


@dataclass(frozen=True)
class RemoteOutcome:
    """How the scan ended: the findings (with ``results``, ``partial`` and
    ``coverage``), the raw evidence and the action's status.
    ``stop_unconfirmed``: the scan was stopped and the service did not confirm
    it, so the remote task may still be running."""

    findings: dict[str, Any]
    raw: dict[str, Any]
    status: str
    task_id: str | None
    partial: bool
    stop_unconfirmed: bool = False


def _in_pinned(host: object, pinned: tuple[str, ...]) -> str | None:
    """The canonical address when ``host`` is (inside) a pinned address, else None."""
    try:
        address = ipaddress.ip_address(str(host).strip())
    except ValueError:
        return None
    for p in pinned:
        if address in ipaddress.ip_network(p, strict=False):
            return str(address)
    return None


def drive(run: RemoteRun, guard: interrupt.DeadlineGuard) -> RemoteOutcome:
    """Run one remote scan to its end and return what it found. Never raises
    for a remote failure (that is ``remote_error``) or an operator stop (that
    is ``interrupted``: the toolbox records the action and the run loop's
    next check stops the run); a second stop signal still exits the process."""
    handle = run.handle
    state = _attach(handle)
    task_id: str | None = None
    token: Any = None
    stopped_by: str | None = None
    error: str | None = None
    last: RemoteStatus | None = None
    states: list[dict[str, Any]] = []
    started = announced = False
    start_facts: dict[str, Any] = {}
    keep_record = True  # cleared only once the scan finished, its stop was confirmed or it never started

    def record(event: str, parameters: dict[str, Any], reason: str) -> None:
        try:
            run.record(event, {"task_id": task_id, **parameters}, reason)
        except AuditError:
            pass  # the log is unusable: the action_executed entry fails the same way

    def stop(by: str) -> None:
        nonlocal stopped_by
        if stopped_by is None:
            stopped_by = by
        interrupt.terminate_then_kill(handle, run.grace)

    try:
        with interrupt.tracking(handle):
            try:
                interrupt.checkpoint()
                try:
                    task_id = _text(handle.create(run.pinned), 128)
                    if not task_id:
                        raise ValueError("the service returned no task id")
                except Exception as exc:
                    error = f"the remote task could not be created: {error_text(exc)}"
                    raise _Failed() from None
                if _recorder is not None:
                    try:
                        token = _recorder[0](plugin=run.plugin, endpoint_ref=_text(handle.endpoint_ref),
                                             task_id=task_id, credentials=run.credentials)
                    except Exception as exc:
                        error = f"the remote task could not be recorded for recovery ({type(exc).__name__})"
                        raise _Failed() from None
                facts = start_facts = check_facts(getattr(handle, "facts", None))
                try:
                    run.record(EVENT_SCAN_STARTED, {
                        "task_id": task_id, "config": _text(handle.config_name),
                        "endpoint": _text(handle.endpoint_ref), "limits": dict(run.limits),
                        "deadline": run.deadline.isoformat(), "deadline_of": run.deadline_of,
                        "credentials": [c.get("ref") for c in run.credentials],
                        **({"facts": facts} if facts else {}),
                    }, f"remote task {task_id} created; starting it (limits {limits_text(run.limits)}, "
                       f"deadline {run.deadline.isoformat()})")
                except AuditError:
                    error = "the scan_started audit entry could not be written; the scan was not started"
                    raise _Failed() from None
                announced = True
                interrupt.checkpoint()
                try:
                    handle.start()
                    started = True
                except Exception as exc:
                    error = f"the remote task could not be started: {error_text(exc)}"
                    stop(BY_ERROR)
                    raise _Failed() from None
                last = _poll(run, handle, guard, state, stop, record, states)
                if last is not None and last.done and stopped_by is None:
                    state.finished = True
                elif stopped_by == BY_ERROR:
                    error = states[-1].get("error") if states and states[-1].get("error") else "status polls failed"
            except interrupt.RunInterrupted:
                # The stop controller has already asked the handle to terminate (it is tracked).
                stopped_by = stopped_by or BY_OPERATOR
            except _Failed:
                stopped_by = stopped_by or (BY_ERROR if started else None)

            if stopped_by is not None and started:
                # Wait for a worker to confirm the stop, at most the plugin's stop lead (real
                # time), and no longer once the kill escalation has failed as well.
                state.settled.wait(max(run.stop_lead_seconds, run.grace))
                try:
                    last = _clean_status(handle.status())
                except Exception:
                    pass
        # The results are read while the connection is still open; the record is cleared after.
        ended = _outcome(run, handle, state, task_id, started, announced, stopped_by, error, last, states, record,
                         start_facts)
        keep_record = ended.stop_unconfirmed
        return ended
    finally:
        state.close()
        try:
            handle.close()
        except Exception:
            pass
        if token is not None and _recorder is not None and not keep_record:
            try:
                _recorder[1](token)
            except Exception:
                pass


def _clean_status(current: object) -> RemoteStatus:
    if not isinstance(current, RemoteStatus):
        raise TypeError("status() must return a RemoteStatus")
    percent = current.percent if (isinstance(current.percent, int) and not isinstance(current.percent, bool)
                                  and 0 <= current.percent <= 100) else None
    return RemoteStatus(_text(current.state, 40) or "unknown", percent, bool(current.done))


class _Failed(Exception):
    """The scan could not be created, recorded or started."""


def _poll(run: RemoteRun, handle: RemoteHandle, guard: interrupt.DeadlineGuard, state: _StopState,
          stop: Callable[[str], None], record: Callable[[str, dict[str, Any], str], None],
          states: list[dict[str, Any]]) -> RemoteStatus | None:
    """Poll until the task is done or a stop is asked for (the watchdog, the
    deadline guard, failed polls). Interruptible sleeps: an operator stop
    raises ``RunInterrupted`` here."""
    stop_at = run.deadline - timedelta(seconds=run.stop_lead_seconds)
    began = run.clock()
    last: RemoteStatus | None = None
    reported_at: datetime | None = None
    failures = 0
    while True:
        interrupt.checkpoint()
        now = run.clock()
        if guard.fired or now >= stop_at:
            stop(BY_DEADLINE)
            return last
        try:
            current = _clean_status(handle.status())
            failures = 0
        except Exception as exc:
            failures += 1
            states.append({"at": now.isoformat(), "error": error_text(exc)})
            if failures >= STATUS_ERRORS_TO_STOP:
                stop(BY_ERROR)
                return last
            current = None
        if current is not None:
            changed = last is None or (current.state, current.percent) != (last.state, last.percent)
            if changed or reported_at is None or (now - reported_at).total_seconds() >= PROGRESS_EVERY_S:
                states.append({"at": now.isoformat(), "state": current.state, "percent": current.percent})
                record(EVENT_SCAN_PROGRESS, {"state": current.state, "percent": current.percent},
                       f"{current.state}" + (f" {current.percent}%" if current.percent is not None else ""))
                reported_at = now
            last = current
            if not current.done and run.watchdog is not None:
                try:
                    unresponsive = run.watchdog.tick(max(0.0, (run.clock() - began).total_seconds()))
                except Exception:
                    unresponsive = False  # a watchdog bug never stops a scan
                if unresponsive:
                    stop(BY_WATCHDOG)
                    return last
            if current.done:
                # Done on the service: finished, unless a stop asked for it meanwhile
                # (an operator stop or the deadline guard stopping it from another thread).
                interrupt.checkpoint()
                if guard.fired or state.terminate_requested or state.kill_requested:
                    stop(BY_DEADLINE)
                return current
        left = (stop_at - run.clock()).total_seconds()
        with interrupt.interruptible():
            run.sleep(max(0.0, min(run.poll_interval_s, left)))


def _size(row: object) -> int:
    return len(json.dumps(row, default=str, sort_keys=True).encode("utf-8"))


def _cap(rows: Sequence[Any], max_rows: int, max_bytes: int) -> tuple[list[Any], str | None]:
    """The first rows within both caps, and which cap stopped it (``rows``,
    ``bytes``) or None. Past a cap nothing more is kept."""
    kept: list[Any] = []
    size = 0
    for row in rows:
        if len(kept) >= max_rows:
            return kept, "rows"
        size += _size(row)
        if size > max_bytes:
            return kept, "bytes"
        kept.append(row)
    return kept, None


_UNSET = object()


def _outcome(run: RemoteRun, handle: RemoteHandle, state: _StopState, task_id: str | None, started: bool,
             announced: bool, stopped_by: str | None, error: str | None, last: RemoteStatus | None,
             states: list[dict[str, Any]], record: Callable[[str, dict[str, Any], str], None],
             start_facts: Mapping[str, Any] | None = None) -> RemoteOutcome:
    rows: list[Any] = []
    read_error: str | None = None
    if started:
        try:
            rows = list(handle.results())
        except Exception as exc:
            read_error = error_text(exc)
    on_target: list[dict[str, Any]] = []
    dropped: set[str] = set()
    for row in rows:
        host = row.get("host") if isinstance(row, Mapping) else None
        address = _in_pinned(host, run.pinned)
        if address is None:
            dropped.add(_text(host, 60) or "<no host>")
            continue
        on_target.append(scrub({**dict(row), "host": address}))
    kept, cap = _cap(on_target, run.max_result_rows, run.max_result_bytes)
    endpoint = _text(handle.endpoint_ref)
    stopped = stopped_by is not None
    partial = stopped or cap is not None
    percent = last.percent if last is not None else None
    remote_stop = None
    unconfirmed = False
    if stopped and started:
        unconfirmed = state.poll() is None
        remote_stop = ("not confirmed: " + state.stop_error if unconfirmed and state.stop_error
                       else "not confirmed" if unconfirmed else "confirmed")

    if not started:
        status = STATUS_INTERRUPTED if stopped_by == BY_OPERATOR else STATUS_REMOTE_ERROR
    elif stopped_by == BY_DEADLINE:
        status = STATUS_DEADLINE
    elif stopped_by == BY_OPERATOR:
        status = STATUS_INTERRUPTED
    elif stopped_by == BY_WATCHDOG:
        status = STATUS_TARGET_UNRESPONSIVE
    elif stopped_by == BY_ERROR:
        status = STATUS_REMOTE_ERROR
    elif cap == "bytes":
        status = STATUS_OUTPUT_TOO_LARGE
    elif cap == "rows":
        status = STATUS_RESULTS_TRUNCATED
    else:
        status = "ok"
    if dropped:
        status = STATUS_OFF_TARGET

    message = error or read_error
    coverage: dict[str, Any] = {
        "hosts": list(run.pinned), "config": _text(handle.config_name), "limits": dict(run.limits),
        "percent": percent, "results": len(kept), "partial": partial, "started": started,
    }
    if message:
        coverage["error"] = message  # kept with the action's coverage in the evidence store
    if run.pre_approved:
        coverage["pre_approved"] = dict(run.pre_approved)
    facts = check_facts(getattr(handle, "facts", None))
    if facts:
        coverage["facts"] = facts
    # What the handle learnt after scan_started (such as result counts), for scan_stopped / scan_finished.
    later = {k: v for k, v in facts.items() if (start_facts or {}).get(k, _UNSET) != v}
    if stopped:
        coverage["stopped_by"] = stopped_by
        if stopped_by == BY_DEADLINE:
            coverage["deadline_of"] = run.deadline_of
    limits_note = f"at most {run.max_result_rows} results and {run.max_result_bytes} bytes of them per action"
    if cap is not None:
        coverage["truncated"] = {"read": len(on_target), "kept": len(kept), "cap": cap,
                                 "max_rows": run.max_result_rows, "max_bytes": run.max_result_bytes}
    findings: dict[str, Any] = {
        "remote_task": {"task_id": task_id, "endpoint": endpoint, "config": _text(handle.config_name)},
        "limits": dict(run.limits), "results": kept, "partial": partial, "coverage": coverage,
    }
    if dropped:
        findings["off_target_results"] = len(rows) - len(on_target)
    limitations: list[dict[str, str]] = []
    if cap is not None:
        limitations.append({"kind": f"{run.plugin}_results_truncated", "detail": (
            f"{run.plugin} read {len(on_target)} result(s) for {', '.join(run.pinned)} from remote task "
            f"{task_id} and kept the first {len(kept)} ({limits_note}); the rest are not in this report.")})
    if unconfirmed:
        why = {BY_DEADLINE: f"before the {run.deadline_of}", BY_OPERATOR: "for the operator's stop",
               BY_ERROR: "after the service failed", BY_WATCHDOG: "when the target stopped answering"}.get(str(stopped_by), "")
        limitations.append({"kind": f"{run.plugin}_stop_not_confirmed", "detail": (
            f"{run.plugin} asked remote task {task_id} at {endpoint} to stop {why} and the service did not "
            f"confirm it ({remote_stop}). The remote scan may still be running; stop it on the service. "
            "op06d runs --close with this run's id asks it to stop again.")})
    if limitations:
        findings["limitations"] = limitations
    if status != "ok":
        findings["error"] = {"code": status, "message": message or {
            STATUS_DEADLINE: f"stopped before the {run.deadline_of} ({run.deadline.isoformat()}); partial results kept",
            STATUS_INTERRUPTED: "stopped by the operator; partial results kept",
            STATUS_TARGET_UNRESPONSIVE: ("stopped by the watchdog: the target stopped answering; partial results "
                                         "kept"),
            STATUS_OFF_TARGET: f"results for {len(dropped)} address(es) other than the target were dropped",
            STATUS_RESULTS_TRUNCATED: f"{len(on_target)} results read, the first {len(kept)} kept ({limits_note})",
            STATUS_OUTPUT_TOO_LARGE: f"{len(on_target)} results read, the first {len(kept)} kept ({limits_note})",
        }.get(status, "the remote scan failed")}
    raw_rows, raw_cap = _cap([scrub(r) if isinstance(r, Mapping) else repr(r) for r in rows],
                             run.max_result_rows, run.max_result_bytes)
    raw = scrub({"task_id": task_id, "states": states, "results": raw_rows,
                 **({"results_read": len(rows)} if raw_cap else {}),
                 **({"error": message} if message else {})})

    if task_id is not None and started:
        if stopped:
            record(EVENT_SCAN_STOPPED, {
                "by": stopped_by, "percent": percent, "results": len(kept), "partial": True,
                "remote_stop": remote_stop, "endpoint": endpoint, "deadline": run.deadline.isoformat(),
                "deadline_of": run.deadline_of, **({"error": message} if message else {}),
                **({"facts": later} if later else {}),
            }, f"stopped by {stopped_by}" + (f" at {percent}%" if percent is not None else "")
               + f"; remote stop {remote_stop}; {len(kept)} partial result(s) kept"
               + ("; the remote scan may still be running; stop it on the service" if unconfirmed else ""))
        else:
            record(EVENT_SCAN_FINISHED, {"percent": percent, "results": len(kept),
                                         **({"results_read": len(on_target)} if cap else {}),
                                         **({"facts": later} if later else {})},
                   f"finished; {len(kept)} result(s)"
                   + (f" kept of {len(on_target)} read ({limits_note})" if cap else ""))
    elif announced:
        record(EVENT_SCAN_STOPPED, {"by": stopped_by or BY_ERROR, "percent": None, "results": 0, "partial": False,
                                    "remote_stop": "not started", **({"error": message} if message else {})},
               f"not started: {message or 'stopped before it started'}")
    return RemoteOutcome(findings, raw, status, task_id, partial, unconfirmed)


# -- cleanup, after the action is stored -------------------------------------------------

def cleanup(run: RemoteRun, ended: RemoteOutcome, timeout: float = CLEANUP_TIMEOUT_S) -> None:
    """Ask the handle to remove what its plugin created on the service, and
    audit what it said (``scan_cleanup``). Not for a task whose stop was not
    confirmed: it may still be running, and recovery needs it. Never raises."""
    if ended.stop_unconfirmed:
        return
    box: dict[str, Any] = {}

    def call() -> None:
        try:
            box["answer"] = run.handle.cleanup()
        except Exception as exc:
            box["error"] = error_text(exc)

    worker = threading.Thread(target=call, name="op06d-remote-cleanup", daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        box = {"error": f"no answer from {_text(run.handle.endpoint_ref)} within {int(timeout)}s"}
    if "error" in box:
        parameters: dict[str, Any] = {"task_id": ended.task_id, "error": box["error"]}
        reason = f"cleanup failed: {box['error']}"
    else:
        removed = _text(box.get("answer"), 300)
        if not removed:
            return
        parameters, reason = {"task_id": ended.task_id, "removed": removed}, f"removed {removed}"
    try:
        run.record(EVENT_SCAN_CLEANUP, parameters, reason)
    except Exception:
        pass


# -- recovery: op06d runs --close ------------------------------------------------------

def recover(rows: Sequence[Any], *, read_credential: Callable[[str, str, str], Any],
            timeout: float = RECOVERY_TIMEOUT_S) -> list[dict[str, Any]]:
    """Ask each remote task still recorded for a run to stop, through its plugin's
    ``recovery_stop``. One entry per task: plugin, task id, endpoint, start
    time and ``stopped`` (the hook's answer, or ``no`` with ``why``). A task
    that cannot be reached is said so plainly; nothing here raises."""
    from op06d.toolplugin import active_registry

    out: list[dict[str, Any]] = []
    for row in rows:
        entry: dict[str, Any] = {"plugin": row.plugin, "task_id": row.task_id, "endpoint": row.endpoint_ref,
                                 "started_at": row.started_at}
        plugin = active_registry().get(row.plugin)
        hook = plugin.long_running.recovery_stop if plugin is not None and plugin.long_running else None
        if hook is None:
            entry.update(stopped="no", why=f"{row.plugin} is not a long-running tool in this build; the "
                                           f"remote task may still be running at {row.endpoint_ref}")
            out.append(entry)
            continue
        credentials: dict[str, Any] = {}
        try:
            for c in row.credentials:
                credentials[c["name"]] = read_credential(c["name"], c["ref"], c["source"])
        except Exception as exc:
            entry.update(stopped="no", why=f"its credential could not be read ({scrub_text(str(exc))}); the "
                                           f"remote task may still be running at {row.endpoint_ref}")
            out.append(entry)
            continue
        entry.update(_call_recovery(hook, RecoveryRequest(row.task_id, row.endpoint_ref, credentials),
                                    row.endpoint_ref, timeout))
        out.append(entry)
    return out


def _call_recovery(hook: Callable[[RecoveryRequest], str], request: RecoveryRequest, endpoint: str,
                   timeout: float) -> dict[str, Any]:
    box: dict[str, Any] = {}

    def call() -> None:
        try:
            box["answer"] = hook(request)
        except Exception as exc:
            box["error"] = error_text(exc)

    worker = threading.Thread(target=call, name="op06d-remote-recovery", daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        return {"stopped": "no", "why": f"the remote task could not be reached: no answer from {endpoint} "
                                        f"within {int(timeout)}s; it may still be running"}
    if "error" in box:
        return {"stopped": "no", "why": f"the remote task could not be reached ({box['error']}); it may "
                                        f"still be running at {endpoint}"}
    return {"stopped": _text(box.get("answer"), 120) or "stopped"}
