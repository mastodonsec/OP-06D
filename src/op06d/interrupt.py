# SPDX-License-Identifier: AGPL-3.0-or-later
"""Operator stop: SIGINT (Ctrl+C) and SIGTERM (``docker stop``) end a run cleanly.

``StopController`` owns both signal handlers while a run is in progress
(``op06d.cli.run_engagement`` installs it once the run exists). The first
signal:

* records the stop (signal and UTC time);
* terminates the tool process in flight, if any, and kills it if it is still
  running after ``grace`` seconds;
* raises ``RunInterrupted`` at once only when the main thread is inside an
  ``interruptible()`` region: a model call, an approval wait, a rate-limit
  sleep. Everywhere else it only sets the flag, and the next ``checkpoint()``
  raises. An audit entry or store write in progress is therefore never cut
  in half by the first signal. Inside ``polled()`` (a prompt changing or reading
  the terminal) it is raised by the next check instead, at most a fraction of a
  second later, so it cannot cut the terminal's clean-up short.

A second signal while the run is shutting down exits the process at once
(``os._exit``) with 130 (SIGINT) or 143 (SIGTERM), leaving the evidence
store and the audit log as they are.

``RunInterrupted`` derives from ``BaseException``, like ``KeyboardInterrupt``,
so the ``except Exception`` blocks that turn a tool or model failure into an
outcome do not swallow a stop.

Code that runs a tool or calls the model uses the module-level helpers
(``checkpoint``, ``interruptible``, ``tracking``); with no controller active
(a library caller, a test) they do nothing.

Deadline: ``deadline_guard(seconds)`` is the hard backstop for an action's
time limit (``op06d.tools.GatedToolbox``: the authorization window end, or the
LLM planner's wall-clock end). When the seconds run out it terminates every
process registered with ``tracking`` inside it, through the same
terminate-then-kill path as an operator stop, and a process started after that
is stopped at once. It works with or without a stop controller. Unlike a
stop, it raises nothing: ``fired`` tells the toolbox the action was cut off.
The toolbox's watchdog (``op06d.watchdog``) stops a local tool the same way,
through ``DeadlineGuard.stop("watchdog")``; ``cause`` says which stop came
first.
"""

from __future__ import annotations

import os
import signal
import threading
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, ContextManager, Iterator, Protocol

from op06d.activity import format_line, paint, use_colour

__all__ = [
    "DEADLINE_STOP_LEAD_S", "EXIT_CODES", "TERMINATE_GRACE_S", "Stop", "RunInterrupted", "StopController", "DeadlineGuard",
    "active", "checkpoint", "deadline_guard", "deadline_reached", "interruptible", "polled",
    "terminate_then_kill", "tracking",
]

EXIT_CODES = {signal.SIGINT: 130, signal.SIGTERM: 143}
TERMINATE_GRACE_S = 3.0
# A tool's time budget ends this long before its deadline, so the
# terminate-then-kill stop finishes by it (op06d.tools).
DEADLINE_STOP_LEAD_S = TERMINATE_GRACE_S
# DeadlineGuard.cause: the action's deadline, or the watchdog (op06d.watchdog).
DEADLINE = "deadline"
WATCHDOG = "watchdog"
_SIGNALS = (signal.SIGINT, signal.SIGTERM)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Process(Protocol):
    """The part of a ``subprocess.Popen`` a stop needs (this module starts nothing)."""

    def poll(self) -> int | None: ...
    def terminate(self) -> None: ...
    def kill(self) -> None: ...


@dataclass(frozen=True)
class Stop:
    signum: int
    at: datetime

    @property
    def name(self) -> str:
        try:
            return signal.Signals(self.signum).name
        except ValueError:
            return f"signal {self.signum}"

    @property
    def exit_code(self) -> int:
        return EXIT_CODES.get(self.signum, 128 + self.signum)

    def as_dict(self) -> dict[str, Any]:
        return {"signal": self.name, "at": self.at.astimezone(timezone.utc).isoformat()}


class RunInterrupted(BaseException):
    """The operator stopped the run. ``in_flight`` is the action that was
    running (set by the toolbox); ``planner_result`` the LLM planner's
    ``RunResult`` up to the stop (set by the orchestrator)."""

    def __init__(self, stop: Stop) -> None:
        super().__init__(f"run stopped by {stop.name}")
        self.stop = stop
        self.in_flight: dict[str, Any] | None = None
        self.planner_result: Any = None


def _say(at: datetime, text: str) -> None:
    """A stream-shaped line on stderr, written with os.write (safe in a signal
    handler). On a terminal it starts on a new line, after the echoed ^C, and
    its kind is coloured as the stream colours it (unless ``NO_COLOR`` is set)."""
    try:
        tty = os.isatty(2)
    except OSError:
        tty = False
    kind = paint("stop", "red") if use_colour(lambda: tty) else "stop"
    line = format_line(at, kind, text) + "\n"
    if tty:
        line = "\n" + line
    try:
        os.write(2, line.encode("utf-8", "replace"))
    except OSError:
        pass


_active: StopController | None = None
_deadline: DeadlineGuard | None = None


class StopController:
    def __init__(
        self, *, grace: float = TERMINATE_GRACE_S, force_exit: Callable[[int], None] = os._exit,
        clock: Callable[[], datetime] = _utcnow,
    ) -> None:
        self.grace = grace
        self.requested: Stop | None = None
        self._force_exit = force_exit
        self._clock = clock
        self._procs: set[Process] = set()
        self._depth = 0
        self._previous: dict[int, Any] = {}

    # -- lifecycle -------------------------------------------------------------
    @contextmanager
    def active(self) -> Iterator["StopController"]:
        """Make this the active controller and install its signal handlers
        (main thread only; elsewhere ``request`` still works). Restores the
        previous handlers on exit."""
        global _active
        previous_active, _active = _active, self
        if threading.current_thread() is threading.main_thread():
            for sig in _SIGNALS:
                self._previous[sig] = signal.signal(sig, self._handle)
        try:
            yield self
        finally:
            for sig, handler in self._previous.items():
                signal.signal(sig, handler)
            self._previous.clear()
            _active = previous_active

    def _handle(self, signum: int, frame: object) -> None:
        self.request(signum)

    # -- the stop --------------------------------------------------------------
    def request(self, signum: int) -> None:
        """What a signal does (tests call it directly)."""
        if self.requested is not None:
            second = Stop(signum, self._clock())
            _say(second.at, f"second {second.name}: exiting now, leaving the evidence store as it is")
            self._force_exit(EXIT_CODES.get(signum, 128 + signum))
            return
        self.requested = Stop(signum, self._clock())
        _say(self.requested.at, f"{self.requested.name} received: stopping the run "
                                "(press again to exit at once)")
        for proc in list(self._procs):
            self._stop_process(proc)
        if self._depth:
            raise RunInterrupted(self.requested)

    def check(self) -> None:
        if self.requested is not None:
            raise RunInterrupted(self.requested)

    @contextmanager
    def interruptible(self) -> Iterator[None]:
        # Raised before the check: a signal that lands between the two raises by itself.
        self._depth += 1
        try:
            self.check()
            yield
        finally:
            self._depth -= 1

    @contextmanager
    def polled(self) -> Iterator[None]:
        """Inside an ``interruptible()`` region: a signal only sets the flag, and
        the code inside calls ``check()`` often. Leaving it checks once more."""
        depth, self._depth = self._depth, 0
        try:
            yield
        finally:
            self._depth = depth
        self.check()

    @contextmanager
    def tracking(self, proc: Process) -> Iterator[None]:
        self._procs.add(proc)
        try:
            if self.requested is not None:
                self._stop_process(proc)
            yield
        finally:
            self._procs.discard(proc)

    def _stop_process(self, proc: Process) -> None:
        _terminate(proc, self.grace)


def _terminate(proc: Process, grace: float) -> None:
    """Terminate ``proc``, and kill it if it is still running after ``grace`` seconds."""
    try:
        proc.terminate()
    except OSError:
        return

    def kill() -> None:
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass

    timer = threading.Timer(grace, kill)
    timer.daemon = True
    timer.start()


def terminate_then_kill(proc: Process, grace: float = TERMINATE_GRACE_S) -> None:
    """The stop every stop path uses: terminate ``proc`` now, kill it if it is
    still running after ``grace`` seconds (a long-running tool's watchdog)."""
    _terminate(proc, grace)


class DeadlineGuard:
    """Stops the tool processes of one action when its time runs out."""

    def __init__(self, seconds: float, *, grace: float = TERMINATE_GRACE_S) -> None:
        self.grace = grace
        self.fired = False
        # What stopped the action: "deadline", or another cause ``stop`` named (the watchdog).
        self.cause: str | None = None
        self._lock = threading.Lock()
        self._procs: set[Process] = set()
        self._timer: threading.Timer | None = None
        if seconds <= 0:
            self.fired = True
            self.cause = DEADLINE
        else:
            self._timer = threading.Timer(seconds, self.fire)
            self._timer.daemon = True
            self._timer.start()

    def fire(self) -> None:
        """The time is up: stop every tracked process."""
        self.stop(DEADLINE)

    def stop(self, cause: str) -> None:
        """Stop every tracked process now, as the deadline does, for ``cause``
        (the first cause wins). A process started after it is stopped at once."""
        with self._lock:
            if self.cause is None:
                self.cause = cause
            self.fired = True
            procs = list(self._procs)
        for proc in procs:
            _terminate(proc, self.grace)

    def cancel(self) -> None:
        if self._timer is not None:
            self._timer.cancel()

    def add(self, proc: Process) -> None:
        with self._lock:
            self._procs.add(proc)
            fired = self.fired
        if fired:
            _terminate(proc, self.grace)

    def discard(self, proc: Process) -> None:
        with self._lock:
            self._procs.discard(proc)


# -- helpers for the code that runs tools and calls the model ---------------------

def active() -> StopController | None:
    return _active


def checkpoint() -> None:
    """Raise ``RunInterrupted`` if a stop was requested."""
    if _active is not None:
        _active.check()


def interruptible() -> ContextManager[None]:
    """A region a stop may cut short at once (nothing in it writes evidence)."""
    return _active.interruptible() if _active is not None else nullcontext()


def polled() -> ContextManager[None]:
    """A part of an ``interruptible()`` region where a stop is raised only by a
    ``checkpoint()``, or on leaving it."""
    return _active.polled() if _active is not None else nullcontext()


@contextmanager
def tracking(proc: Process) -> Iterator[None]:
    """Register a tool process, so a stop, or the action's deadline, terminates it."""
    guard = _deadline
    if guard is not None:
        guard.add(proc)
    try:
        with (_active.tracking(proc) if _active is not None else nullcontext()):
            yield
    finally:
        if guard is not None:
            guard.discard(proc)


@contextmanager
def deadline_guard(seconds: float, *, grace: float = TERMINATE_GRACE_S) -> Iterator[DeadlineGuard]:
    """The hard backstop for one action: after ``seconds``, every process it
    registered with ``tracking`` is terminated (and killed after ``grace``)."""
    global _deadline
    guard = DeadlineGuard(seconds, grace=grace)
    previous, _deadline = _deadline, guard
    try:
        yield guard
    finally:
        _deadline = previous
        guard.cancel()


def deadline_reached() -> bool:
    """True when the current action's deadline guard has fired."""
    return _deadline is not None and _deadline.fired
