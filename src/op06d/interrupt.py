# SPDX-License-Identifier: AGPL-3.0-or-later
"""Operator stop: SIGINT (Ctrl+C), SIGTERM (``docker stop``) and a stop another
thread asks for (the control folder, ``op06d.control``) end a run cleanly.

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

``request_outside`` is the entry point for another thread. It sets the same flag
and stops the same processes, and raises nothing in the calling thread: only the
main thread raises ``RunInterrupted``. No signal is sent to wake the main thread,
because none interrupts a blocking socket read on Windows. Instead no
``interruptible()`` region blocks for longer than ``WAKE_S`` without a check: the
prompts read in slices (``op06d.approval``), ``pause`` sleeps in slices, and
``blocking`` runs the model call on a thread of its own, waited for in slices
(only with ``outside`` set, that is in a run with a control folder). A later
outside stop is ignored. The first signal after an outside stop does not force an
exit; the next one does.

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

import functools
import os
import signal
import sys
import threading
import time
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, ContextManager, Iterator, Protocol

from op06d.activity import clean, format_line, paint, use_colour
from op06d.audit import OUTSIDE_STOP

__all__ = [
    "CHANNEL_CLI", "CHANNEL_CONTROL", "CHANNEL_SIGNAL", "CHANNEL_WEB", "DEADLINE_STOP_LEAD_S", "EXIT_CODES", "TERMINATE_GRACE_S", "Stop", "RunInterrupted", "StopController", "DeadlineGuard",
    "active", "blocking", "checkpoint", "deadline_guard", "deadline_reached", "interruptible", "os_user", "pause",
    "polled", "stop_requested", "terminate_then_kill", "tracking",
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
# Where an operator's decision came from, as the audit log records it ("channel").
CHANNEL_CLI = "cli"  # the run's own terminal or command line
CHANNEL_SIGNAL = "signal"
CHANNEL_CONTROL = "control"  # the control folder (op06d.control)
CHANNEL_WEB = "web"  # the web UI, in a run op06d worker started (op06d.control)
OUTSIDE_EXIT_CODE = 130
WAKE_S = 0.25  # the longest wait in an interruptible region between two checks for a stop


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


@functools.lru_cache(maxsize=1)
def os_user() -> str:
    """The OS user running this process, or ``uid <n>`` when it has no name.
    Read from the system, not from the environment, where it can be. Never raises."""
    name = ""
    try:
        if sys.platform == "win32":
            name = os.getlogin()
        else:
            import pwd

            name = pwd.getpwuid(os.getuid()).pw_name
    except Exception:
        pass
    return clean(name, 64) or ("unknown" if sys.platform == "win32" else f"uid {os.getuid()}")


class Process(Protocol):
    """The part of a ``subprocess.Popen`` a stop needs (this module starts nothing)."""

    def poll(self) -> int | None: ...
    def terminate(self) -> None: ...
    def kill(self) -> None: ...


@dataclass(frozen=True)
class Stop:
    """A stop and its origin. ``principal`` is the OS user for a signal, and None
    for an outside request: what a frontend says of itself is only its claim."""
    signum: int | None  # None: an outside request
    at: datetime
    channel: str = CHANNEL_SIGNAL
    principal: str | None = field(default_factory=os_user)
    claimed_channel: str | None = None
    claimed_principal: str | None = None

    @property
    def outside(self) -> bool:
        return self.signum is None

    @property
    def name(self) -> str:
        """What stopped the run, as it reads after "stopped by"."""
        if self.signum is None:
            return OUTSIDE_STOP
        try:
            return signal.Signals(self.signum).name
        except ValueError:
            return f"signal {self.signum}"

    @property
    def exit_code(self) -> int:
        if self.signum is None:
            return OUTSIDE_EXIT_CODE
        return EXIT_CODES.get(self.signum, 128 + self.signum)

    def as_dict(self) -> dict[str, Any]:
        out = {"signal": None if self.outside else self.name, "at": self.at.astimezone(timezone.utc).isoformat(),
               "channel": self.channel, "principal": self.principal}
        if self.outside:
            out.update(claimed_channel=self.claimed_channel, claimed_principal=self.claimed_principal)
        return out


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
        # Set for a run that another thread may stop: ``blocking`` then waits in slices.
        self.outside = False
        self._signalled = False  # a signal arrived after an outside stop: the next one forces the exit
        # Reentrant: a signal handler can run while the main thread holds it.
        self._lock = threading.RLock()
        self._force_exit = force_exit
        self._clock = clock
        self._procs: set[Process] = set()
        self._depth = 0
        self._previous: dict[int, Any] = {}
        os_user()  # looked up now, so the signal handler does not have to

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
        received = Stop(signum, self._clock())
        with self._lock:
            earlier = self.requested
            if earlier is None:
                self.requested = received
            force = earlier is not None and (not earlier.outside or self._signalled)
            self._signalled = True
            procs = list(self._procs) if earlier is None else []
        if force:
            _say(received.at, f"second {received.name}: exiting now, leaving the evidence store as it is")
            self._force_exit(received.exit_code)
            return
        _say(received.at, f"{received.name} received: "
                          + ("stopping the run" if earlier is None else "the run is already stopping")
                          + " (press again to exit at once)")
        for proc in procs:
            self._stop_process(proc)
        if self._depth:
            raise RunInterrupted(earlier or received)

    def request_outside(self, *, claimed_channel: str = "", claimed_principal: str = "",
                        channel: str = CHANNEL_CONTROL) -> bool:
        """A stop asked for by another thread. True when it stops the run, False
        when a stop was already requested (then it changes nothing). Raises
        nothing in the calling thread for the stop itself."""
        stop = Stop(None, self._clock(), channel, None, claimed_channel, claimed_principal)
        with self._lock:
            if self.requested is not None:
                return False
            self.requested = stop
            procs = list(self._procs)
        _say(stop.at, f"{stop.name} received: stopping the run")
        for proc in procs:
            self._stop_process(proc)
        return True

    @property
    def signalled(self) -> bool:
        """Whether a signal arrived, also one after an outside stop."""
        return self._signalled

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
        with self._lock:  # with the flag: a stop either sees this process or is seen here
            self._procs.add(proc)
            stopping = self.requested is not None
        try:
            if stopping:
                self._stop_process(proc)
            yield
        finally:
            with self._lock:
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


def stop_requested() -> bool:
    """Whether a stop was requested; raises nothing (for code off the main thread)."""
    return _active is not None and _active.requested is not None


def pause(seconds: float) -> None:
    """``time.sleep`` that an operator stop from any thread ends within ``WAKE_S``
    in an ``interruptible()`` region (elsewhere it sleeps the whole time)."""
    controller = _active
    if controller is None or not controller._depth:
        time.sleep(seconds)
        return
    left = seconds
    while True:
        controller.check()
        time.sleep(max(0.0, min(left, WAKE_S)))
        left -= WAKE_S
        if left <= 0:
            break
    controller.check()


def blocking(call: Callable[[], Any]) -> Any:
    """``call()``, in an ``interruptible()`` region, for a call that cannot check
    for a stop itself (a model request). In a run another thread may stop, it runs
    on a thread of its own and this waits for it in slices: a stop abandons it, and
    its result is dropped. Otherwise it runs here."""
    controller = _active
    if controller is None or not controller.outside:
        return call()
    done = threading.Event()
    out: dict[str, Any] = {}

    def work() -> None:
        try:
            out["value"] = call()
        except BaseException as exc:
            out["error"] = exc
        finally:
            done.set()

    threading.Thread(target=work, name="op06d-blocking-call", daemon=True).start()
    while not done.wait(WAKE_S):
        controller.check()
    controller.check()
    if "error" in out:
        raise out["error"]
    return out["value"]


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
