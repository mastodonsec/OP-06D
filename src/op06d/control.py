# SPDX-License-Identifier: AGPL-3.0-or-later
"""The control folder: how another process asks a running ``op06d run`` to stop.

``op06d run --control DIR`` creates ``DIR/<run_id>/`` and, from the run brief to
the closing of the run, looks there about twice a second, on one daemon thread::

    state.json              what the run is doing now (written by the run)
    requests/<uuid>.json    a request (written by a frontend)
    results/<uuid>.json     its answer (written by the run)

**What a request can do.** ``stop`` stops the run as Ctrl+C does. ``grant`` is
always refused: an approval is given only in the run's own terminal, with a
one-time code (``op06d.approval``). Anything else is refused as unknown. So an
outside request can only make a run do less.

**Requests are untrusted.** Only a regular file named ``<uuid>.json`` is read
(no symbolic link, nothing outside the folder), at most ``MAX_REQUEST_BYTES``,
strict JSON with exactly the fields of ``REQUEST_FIELDS``, for this run. Each uuid
is handled once. At most ``MAX_REQUESTS`` are handled per run; past that, only
a stop that still changes something is. What a frontend says of itself is stored
as a claim (``claimed_channel``, ``claimed_principal``), cleaned and clipped.

**Audit.** Every handled request writes an ``operator_command`` entry, refused
ones included. A stop takes effect first, so it does not depend on that entry.
The thread writes nothing to the audit log once ``end`` has returned, which the
run calls before it takes the log's hash.

**state.json is information only.** It never holds a one-time code, and it stays
as it was when the process is killed; the writer lock on the output folder
(``op06d.writer_lock``) decides whether a run is active.

A failure here never stops the run and never changes a decision of the gate: it is
said once in the console, and Ctrl+C keeps working. ``send_request`` is the other side,
for frontends. This module loads no tool code.
"""

from __future__ import annotations

import json
import os
import re
import stat
import sys
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

from op06d.activity import clean
from op06d.audit import EVENT_OPERATOR_COMMAND
from op06d.interrupt import CHANNEL_CONTROL, StopController
from op06d.redaction import scrub, scrub_text

__all__ = [
    "MAX_REQUESTS", "MAX_REQUEST_BYTES", "REQUEST_FIELDS", "SCHEMA_VERSION", "AnnouncingApprover", "ControlError",
    "ControlFolder", "prepare_control_dir", "send_request",
]

SCHEMA_VERSION = 1
POLL_S = 0.5
MAX_REQUEST_BYTES = 4096
MAX_REQUESTS = 100
CLAIM_CHARS = 64
REQUEST_FIELDS = frozenset({"v", "request_uuid", "run_id", "command", "claimed_channel", "claimed_principal"})

STATE_BRIEF, STATE_RUNNING, STATE_WAITING = "brief", "running", "waiting for approval"
STATE_STOPPING, STATE_CLOSED = "stopping", "closed"
ACCEPTED, REFUSED = "accepted", "refused"

_READ_TRIES = 4  # a file that cannot be read yet (Windows: still open elsewhere) is tried this often
_END_WAIT_S = 2.0
_NAME_RE = re.compile(r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.json")
_REPARSE = 0x400  # Windows: FILE_ATTRIBUTE_REPARSE_POINT (a symbolic link or a junction)
if sys.platform == "win32":
    _READ_FLAGS, _CREATE_FLAGS = os.O_RDONLY | os.O_BINARY, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_BINARY
else:
    _READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    _CREATE_FLAGS = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_CLOEXEC


class ControlError(Exception):
    """The control folder cannot be used for this run; nothing was run."""


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


# -- the folder ----------------------------------------------------------------------

def _same(a: Path, b: Path) -> bool:
    x, y = str(a), str(b)
    if sys.platform in ("win32", "darwin"):  # file systems that usually ignore case
        x, y = x.casefold(), y.casefold()
    if x == y:
        return True
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


def prepare_control_dir(control: str | Path, out_dir: str | Path) -> Path:
    """Create the control folder (owner only) and return its real path. Refuses
    one that is the output folder, inside it or around it: frontends mount the
    output folder read-only. Raises ``ControlError``."""
    try:
        folder, out = Path(control).resolve(), Path(out_dir).resolve()
        for inner, outer in ((folder, out), (out, folder)):
            if any(_same(p, outer) for p in (inner, *inner.parents)):
                raise ControlError(f"the control folder {control} must be outside the output folder {out_dir}: "
                                   "not the same, not inside it and not around it. Nothing was run")
        folder.parent.mkdir(parents=True, exist_ok=True)
        folder.mkdir(mode=0o700, exist_ok=True)
        probe = folder / f".op06d-write-test-{uuid.uuid4().hex}"
        os.close(os.open(probe, _CREATE_FLAGS, 0o600))
        probe.unlink()
    except (OSError, RuntimeError) as exc:  # RuntimeError: a loop of symbolic links
        why = exc.strerror if isinstance(exc, OSError) else None
        raise ControlError(f"the control folder {control} cannot be used ({why or type(exc).__name__}). "
                           "Nothing was run") from None
    return folder


def _write_json(path: Path, value: Mapping[str, Any]) -> None:
    """Write ``path`` whole: a temporary name beside it, then a rename."""
    temporary = path.parent / f".{uuid.uuid4().hex}.tmp"
    fd = os.open(temporary, _CREATE_FLAGS, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(json.dumps(value, sort_keys=True, ensure_ascii=True, default=str).encode("ascii"))
        for attempt in range(10):
            try:
                os.replace(temporary, path)
                return
            except PermissionError:  # Windows: a reader has the file open right now
                if attempt == 9:
                    raise
                time.sleep(0.02)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


class _NotReadable(Exception):
    """The file could not be read now; it may be in a moment."""


class _Invalid(Exception):
    """The request is refused; the message says why, without anything from the request."""


def _read_regular(path: Path, limit: int) -> bytes:
    """The content of a small regular file, never through a symbolic link."""
    try:
        before = os.lstat(path)
    except FileNotFoundError:
        raise
    except OSError:
        raise _NotReadable from None
    if not stat.S_ISREG(before.st_mode) or getattr(before, "st_file_attributes", 0) & _REPARSE:
        raise _Invalid("not a regular file")
    if before.st_size > limit:
        raise _Invalid(f"larger than {limit} bytes")
    try:
        fd = os.open(path, _READ_FLAGS)
    except FileNotFoundError:
        raise
    except OSError:
        raise _NotReadable from None
    with os.fdopen(fd, "rb") as f:
        now = os.fstat(f.fileno())
        if not stat.S_ISREG(now.st_mode) or (now.st_dev, now.st_ino) != (before.st_dev, before.st_ino):
            raise _Invalid("not a regular file")
        try:
            raw = f.read(limit + 1)
        except OSError:
            raise _NotReadable from None
    if len(raw) > limit:
        raise _Invalid(f"larger than {limit} bytes")
    return raw


def _strict_json(raw: bytes) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        out = dict(items)
        if len(out) != len(items):
            raise ValueError("a name is repeated")
        return out

    def constant(name: str) -> Any:
        raise ValueError(f"{name} is not JSON")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)


@dataclass(frozen=True)
class _Request:
    command: str
    claimed_channel: str
    claimed_principal: str


def _claim(value: str) -> str:
    return clean(scrub_text(value), CLAIM_CHARS)


def _parse(raw: bytes, request_uuid: str, run_id: str) -> _Request:
    try:
        body = _strict_json(raw)
    except (ValueError, RecursionError):
        raise _Invalid("not valid JSON") from None
    if not isinstance(body, dict):
        raise _Invalid("not a JSON object")
    if set(body) != REQUEST_FIELDS:
        raise _Invalid("unknown fields" if set(body) - REQUEST_FIELDS else "missing fields")
    if type(body["v"]) is not int or body["v"] != SCHEMA_VERSION:
        raise _Invalid("unsupported schema version")
    if not all(isinstance(body[k], str) for k in REQUEST_FIELDS - {"v"}):
        raise _Invalid("a field is not a string")
    if body["request_uuid"] != request_uuid:
        raise _Invalid("request_uuid is not the file's name")
    if body["run_id"] != run_id:
        raise _Invalid("run_id is not this run's")
    return _Request(body["command"], _claim(body["claimed_channel"]), _claim(body["claimed_principal"]))


class ControlFolder:
    """One run's side of the control folder.

    ``record`` is the run's ``AuditLog.record``; ``say`` shows one line in the
    console. The run sets what it is doing (``running``, ``waiting``); the thread
    writes it to ``state.json``, so a slow folder never holds up the run."""

    def __init__(self, root: Path, run_id: str, *, engagement: str, stop: StopController,
                 record: Callable[..., Any], say: Callable[[str], None], poll_s: float = POLL_S,
                 max_requests: int = MAX_REQUESTS) -> None:
        self.folder = Path(root) / run_id
        self.run_id = run_id
        self._engagement = engagement
        self._stop = stop
        self._record = record
        self._say_line = say
        self._poll_s = poll_s
        self._max = max_requests
        self._state = STATE_BRIEF
        self._pending: dict[str, Any] | None = None
        self._written: dict[str, Any] | None = None  # the state last written, without its time
        self._broken_said = False
        self._full_said = False
        self._handled: set[str] = set()
        self._tries: dict[str, int] = {}
        self._folders: dict[Path, tuple[int, int]] = {}  # what was created, to notice a replaced folder
        self._ended = False  # under _lock: nothing is recorded any more
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._finish = threading.Event()
        self._thread: threading.Thread | None = None

    # -- the run's side: never raises for the folder ---------------------------------
    def start(self) -> None:
        """Create the run's folder and start the thread."""
        try:
            for folder in (self.folder, self.folder / "requests", self.folder / "results"):
                folder.mkdir(mode=0o700)
                made = os.lstat(folder)
                self._folders[folder] = (made.st_dev, made.st_ino)
            self._write_state()
        except OSError as exc:
            self._broken(exc)
        self._thread = threading.Thread(target=self._work, name="op06d-control", daemon=True)
        self._thread.start()

    def running(self) -> None:
        self._set(STATE_RUNNING, None)

    @contextmanager
    def waiting(self, state: str, pending: Mapping[str, Any], timeout: float) -> Iterator[None]:
        """While the operator is asked: ``state`` and the pending request."""
        asked = _utcnow()
        self._set(state, {**scrub(dict(pending)), "asked_at": asked.isoformat(),
                          "expires_at": (asked + timedelta(seconds=timeout)).isoformat()})
        try:
            yield
        finally:
            self._set(STATE_RUNNING if state == STATE_WAITING else state, None)

    def end(self) -> None:
        """Stop taking requests. Once this returns, nothing more is recorded: a
        request being handled is finished first. Safe to call again."""
        self._finish.set()
        self._wake.set()
        with self._lock:
            self._ended = True
        if self._thread is not None:
            self._thread.join(_END_WAIT_S)

    def closed(self) -> None:
        """The run is closed: the last state."""
        self._set(STATE_CLOSED, None)
        try:
            self._write_state()
        except Exception as exc:
            self._broken(exc)

    def _set(self, state: str, pending: dict[str, Any] | None) -> None:
        with self._lock:
            self._state, self._pending = state, pending
        self._wake.set()

    # -- state.json ------------------------------------------------------------------
    def _write_state(self) -> None:
        with self._lock:
            state, pending = self._state, self._pending
        if state != STATE_CLOSED and self._stop.requested is not None:
            state, pending = STATE_STOPPING, None
        now = {"v": SCHEMA_VERSION, "run_id": self.run_id, "engagement": self._engagement, "state": state,
               "pending": pending}
        if now == self._written:
            return
        self._check_folders(self.folder)
        _write_json(self.folder / "state.json", {**now, "updated_at": _utcnow().isoformat()})
        self._written = now

    def _check_folders(self, *folders: Path) -> None:
        for folder in folders:
            found = os.lstat(folder)
            if (not stat.S_ISDIR(found.st_mode) or getattr(found, "st_file_attributes", 0) & _REPARSE
                    or (found.st_dev, found.st_ino) != self._folders.get(folder)):
                raise NotADirectoryError(f"{folder.name} was replaced")

    def _broken(self, exc: Exception) -> None:
        """Say once that the folder cannot be used; it is still tried again."""
        if self._broken_said:
            return
        self._broken_said = True
        why = exc.strerror if isinstance(exc, OSError) and exc.strerror else type(exc).__name__
        self._say(f"the control folder {self.folder} cannot be used ({why}): an outside stop may not arrive. "
                  "The run goes on, and Ctrl+C still stops it")

    def _say(self, text: str) -> None:
        try:
            self._say_line(text)
        except Exception:
            pass

    # -- the thread --------------------------------------------------------------------
    def _work(self) -> None:
        last_poll = float("-inf")
        while True:
            finishing = self._finish.is_set()
            self._wake.clear()
            steps: list[Callable[[], None]] = [self._write_state]
            if not finishing and time.monotonic() - last_poll >= self._poll_s * 0.9:
                last_poll = time.monotonic()
                steps.insert(0, self._poll)  # first: a stop does not wait for the state
            for step in steps:
                try:
                    step()
                except Exception as exc:
                    self._broken(exc)
            if finishing:
                return
            if not self._finish.is_set():
                self._wake.wait(max(0.0, self._poll_s - (time.monotonic() - last_poll)))

    def _poll(self) -> None:
        requests = self.folder / "requests"
        self._check_folders(requests)
        with os.scandir(requests) as found:
            for entry in found:
                if self._finish.is_set():
                    return
                name = _NAME_RE.fullmatch(entry.name)
                if name is not None:
                    try:
                        self._one(requests / entry.name, name[1])
                    except Exception as exc:  # the other requests are still read: one may be a stop
                        self._broken(exc)

    def _one(self, path: Path, request_uuid: str) -> None:
        if request_uuid in self._handled:
            self._remove(path)
            return
        request: _Request | None = None
        why = ""
        try:
            request = _parse(_read_regular(path, MAX_REQUEST_BYTES), request_uuid, self.run_id)
        except FileNotFoundError:
            return
        except _Invalid as exc:
            why = str(exc)
        except _NotReadable:
            tries = self._tries.get(request_uuid, 0) + 1
            if tries < _READ_TRIES and len(self._tries) < self._max:
                self._tries[request_uuid] = tries
                return
            why = "it cannot be read"
        self._tries.pop(request_uuid, None)
        stops = request is not None and request.command == "stop"
        if len(self._handled) >= self._max and not (stops and self._stop.requested is None):
            if not self._full_said:
                self._full_said = True
                self._say(f"{self._max} requests were handled in the control folder, the most for one run: later "
                          "ones are dropped without an answer, except a stop")
            self._remove(path)
            return
        self._handled.add(request_uuid)
        result = self._handle(request_uuid, request, why)
        if result is None:
            return  # the run has ended
        self._remove(path)
        self._check_folders(self.folder / "results")
        _write_json(self.folder / "results" / path.name, result)

    def _handle(self, request_uuid: str, request: _Request | None, why: str) -> dict[str, Any] | None:
        """Carry out one request, record it and return its result."""
        with self._lock:  # with end(): a stop that took effect is also recorded
            if self._ended:
                return None
            outcome = REFUSED
            command = clean(scrub_text(request.command), 40) if request is not None else None
            if request is None:
                reason = f"request refused: {why}"
            elif request.command == "stop":
                outcome = ACCEPTED
                stopped = self._stop.request_outside(claimed_channel=request.claimed_channel,
                                                     claimed_principal=request.claimed_principal)
                reason = "stop accepted" if stopped else "stop accepted: the run was already stopping"
            elif request.command == "grant":
                reason = ("grant refused: an approval is given only in the run's own terminal, with its one-time "
                          "code")
            else:
                reason = "request refused: unknown command"
            try:
                self._record(
                    EVENT_OPERATOR_COMMAND, tool="operator", allowed=outcome == ACCEPTED, reason=reason,
                    parameters={"request_uuid": request_uuid, "command": command, "outcome": outcome,
                                "channel": CHANNEL_CONTROL, "principal": None,
                                "claimed_channel": request.claimed_channel if request is not None else None,
                                "claimed_principal": request.claimed_principal if request is not None else None})
            except Exception:
                pass  # the log is unusable, which the gate sees for itself; the stop stands
        return {"v": SCHEMA_VERSION, "request_uuid": request_uuid, "run_id": self.run_id, "command": command,
                "outcome": outcome, "reason": reason, "at": _utcnow().isoformat()}

    @staticmethod
    def _remove(path: Path) -> None:
        try:
            os.unlink(path)  # a symbolic link is removed, never what it points to
        except OSError:
            pass


class AnnouncingApprover:
    """The run's approver, with each request shown in ``state.json`` while it
    waits. It decides nothing. ``control`` is set once the run has its folder."""

    def __init__(self, approver: Any, timeout: float) -> None:
        self._approver, self._timeout = approver, timeout
        self.control: ControlFolder | None = None

    def approve(self, request: Any) -> bool:
        if self.control is None:
            return False
        pending = {"kind": "approval", "request_id": request.request_id, "digest": request.request_digest,
                   "tool": request.tool, "target": request.target, "parameters": request.parameters,
                   "risk": request.risk.name, "reasons": list(request.approval_reasons)}
        with self.control.waiting(STATE_WAITING, pending, self._timeout):
            return self._approver.approve(request)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._approver, name)  # last_answer, last_asked


# -- the frontend's side -----------------------------------------------------------------

def _result(path: Path) -> dict[str, Any] | None:
    try:
        value = _strict_json(_read_regular(path, 2 * MAX_REQUEST_BYTES))
    except (OSError, ValueError, RecursionError, _Invalid, _NotReadable):
        return None
    return value if isinstance(value, dict) else None


def send_request(control: str | Path, run_id: str, command: str, *, claimed_channel: str, claimed_principal: str,
                 timeout: float = 5.0, poll_s: float = 0.1) -> dict[str, Any]:
    """Leave a request for run ``run_id`` in the control folder and return the
    run's answer (``outcome`` ``accepted`` or ``refused``, and ``reason``).
    Raises ``TimeoutError`` without an answer in ``timeout`` seconds, and
    ``OSError`` when the folder cannot be written."""
    if not run_id or Path(run_id).name != run_id or run_id in (".", ".."):
        raise ValueError("run_id is not a run's id")
    folder = Path(control) / run_id
    name = str(uuid.uuid4())
    _write_json(folder / "requests" / f"{name}.json", {
        "v": SCHEMA_VERSION, "request_uuid": name, "run_id": run_id, "command": command,
        "claimed_channel": claimed_channel, "claimed_principal": claimed_principal})
    deadline = time.monotonic() + timeout
    while True:
        answer = _result(folder / "results" / f"{name}.json")
        if answer is not None:
            return answer
        if time.monotonic() >= deadline:
            raise TimeoutError(f"run {run_id} did not answer within {timeout:.0f}s")
        time.sleep(poll_s)
