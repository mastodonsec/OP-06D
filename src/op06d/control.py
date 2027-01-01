# SPDX-License-Identifier: AGPL-3.0-or-later
"""The control folder: how another process asks a running ``op06d run`` to stop,
and how the web UI starts, answers and stops the runs of ``op06d worker``.

``op06d run --control DIR`` creates ``DIR/<run_id>/`` and, from the run brief to
the closing of the run, looks there about twice a second, on one daemon thread::

    state.json              what the run is doing now (written by the run)
    brief.json              the run brief as the run rendered it (a worker's run only)
    requests/<uuid>.json    a request (written by a frontend)
    results/<uuid>.json     its answer (written by the run)

``op06d worker`` keeps ``DIR/worker/`` in the same way: its ``state.json`` lists the
engagement files and names the active run, and its requests are addressed to that
start of the worker (``worker_id``), so none outlives it.

**What a request can do.** ``stop`` stops the run as Ctrl+C does. In a run of
``op06d run`` nothing else is accepted: an approval is given only in the run's own
terminal, with a one-time code (``op06d.approval``). In a run the worker started
(``WebRun``), ``run_now`` and ``exit`` answer the run brief, and ``approve`` and
``decline`` an approval. An answer names the ``request_id`` and the full digest it was
shown, and counts once, while that request waits. ``start`` is for the worker: a
listed file, its SHA-256 and the planner. Anything else is refused.

**Requests are untrusted.** Only a regular file named ``<uuid>.json`` is read
(no symbolic link, nothing outside the folder), at most ``MAX_REQUEST_BYTES``,
strict JSON with exactly the fields of its command, for this run. Each uuid
is handled once. At most ``MAX_REQUESTS`` are handled per run (for the worker, per
minute), not counting one that takes effect: a stop, or the answer that is awaited,
is always handled. What a frontend says of itself is stored
as a claim (``claimed_channel``, ``claimed_principal``), cleaned and clipped.

**Audit.** Every request a run handles writes an ``operator_command`` entry, refused
ones included. A stop takes effect first, so it does not depend on that entry.
The thread writes nothing to the audit log once ``end`` has returned, which the
run calls before it takes the log's hash.

**state.json is information only.** It never holds a one-time code, and it stays
as it was when the process is killed; the writer lock on the output folder
(``op06d.writer_lock``) decides whether a run is active.

A failure here never stops the run and never changes a decision of the gate: it is
said once in the console, and Ctrl+C keeps working. ``send_request`` and
``WorkerClient`` are the other side, for frontends. This module loads no tool code.
"""

from __future__ import annotations

import hmac
import json
import os
import queue
import re
import stat
import sys
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Sequence

from op06d import interrupt
from op06d.activity import clean
from op06d.audit import EVENT_OPERATOR_COMMAND
from op06d.interrupt import CHANNEL_CONTROL, CHANNEL_WEB, StopController, os_user
from op06d.redaction import scrub, scrub_text

__all__ = [
    "MAX_REQUESTS", "MAX_REQUEST_BYTES", "REQUEST_FIELDS", "SCHEMA_VERSION", "AnnouncingApprover", "ControlError",
    "ControlFolder", "Order", "WebAnswer", "WebApprover", "WebRun", "WorkerClient", "WorkerFolder", "apart",
    "prepare_control_dir", "read_regular", "send_request",
]

SCHEMA_VERSION = 1
POLL_S = 0.5
MAX_REQUEST_BYTES = 4096
MAX_REQUESTS = 100
CLAIM_CHARS = 64
REQUEST_FIELDS = frozenset({"v", "request_uuid", "run_id", "command", "claimed_channel", "claimed_principal"})
RUN_NOW, EXIT, APPROVE, DECLINE, STOP, START = "run_now", "exit", "approve", "decline", "stop", "start"
BRIEF_COMMANDS, APPROVAL_COMMANDS = (RUN_NOW, EXIT), (APPROVE, DECLINE)
ANSWER_COMMANDS = BRIEF_COMMANDS + APPROVAL_COMMANDS
ANSWER_FIELDS = frozenset({"request_id", "digest"})  # an answer has these too
START_FIELDS = frozenset({"file", "sha256", "planner"})  # and a start these
TIMEOUT = "timeout"

WORKER = "worker"  # the worker's folder; a run's is named by its uuid
HEARTBEAT_S = 2.0  # how often the worker rewrites its state
FRESH_S = 10.0  # a worker whose state is older does not answer
LISTING_S = 3.0  # how often the worker looks at the engagement files
WORKER_CAP_S = 60.0
MAX_STATE_BYTES = 8 * 1024 * 1024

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


def apart(a: str | Path, b: str | Path) -> bool:
    """Whether two folders are apart: not the same, and neither inside the other."""
    x, y = Path(a).resolve(), Path(b).resolve()
    return not any(_same(p, outer) for inner, outer in ((x, y), (y, x)) for p in (inner, *inner.parents))


def prepare_control_dir(control: str | Path, out_dir: str | Path) -> Path:
    """Create the control folder (owner only) and return its real path. Refuses
    one that is the output folder, inside it or around it: frontends mount the
    output folder read-only. Raises ``ControlError``."""
    try:
        folder = Path(control).resolve()
        if not apart(folder, out_dir):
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


def read_regular(path: Path, limit: int) -> bytes:
    """``_read_regular`` for a file that is not a request: any failure is an ``OSError``."""
    try:
        return _read_regular(path, limit)
    except (_Invalid, _NotReadable) as exc:
        raise OSError(str(exc) or "it cannot be read") from None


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
    more: dict[str, str] = field(default_factory=dict)  # the fields of this command only


def _claim(value: str) -> str:
    return clean(scrub_text(value), CLAIM_CHARS)


def _parse(raw: bytes, request_uuid: str, run_id: str, more: Mapping[str, frozenset[str]]) -> _Request:
    """``more``: the fields a command has beside ``REQUEST_FIELDS``."""
    try:
        body = _strict_json(raw)
    except (ValueError, RecursionError):
        raise _Invalid("not valid JSON") from None
    if not isinstance(body, dict):
        raise _Invalid("not a JSON object")
    command = body.get("command")
    extra = more.get(command, frozenset()) if isinstance(command, str) else frozenset()
    fields = REQUEST_FIELDS | extra
    if set(body) != fields:
        raise _Invalid("unknown fields" if set(body) - fields else "missing fields")
    if type(body["v"]) is not int or body["v"] != SCHEMA_VERSION:
        raise _Invalid("unsupported schema version")
    if not all(isinstance(body[k], str) for k in fields - {"v"}):
        raise _Invalid("a field is not a string")
    if body["request_uuid"] != request_uuid:
        raise _Invalid("request_uuid is not the file's name")
    if body["run_id"] != run_id:
        raise _Invalid("run_id is not this run's")
    return _Request(body["command"], _claim(body["claimed_channel"]), _claim(body["claimed_principal"]),
                    {k: body[k] for k in extra})


class _Mailbox:
    """A folder with ``state.json``, requests and results, and the thread that
    answers them. ``address`` is the ``run_id`` a request must carry. A subclass
    says what a request does (``_handle``) and what the state is (``_write_state``)."""

    _more: Mapping[str, frozenset[str]] = {}  # the fields a command has beside REQUEST_FIELDS
    _cap_s: float | None = None  # the time MAX_REQUESTS is for; None: as long as the folder is used

    def __init__(self, folder: Path, address: str, *, say: Callable[[str], None], poll_s: float,
                 max_requests: int) -> None:
        self.folder = folder
        self._address = address
        self._say_line = say
        self._poll_s = poll_s
        self._max = max_requests
        self._broken_said = False
        self._full_said = False
        self._handled: set[str] = set()
        self._spent = 0  # requests handled that changed nothing: what the cap counts
        self._spent_since = time.monotonic()
        self._tries: dict[str, int] = {}
        self._folders: dict[Path, tuple[int, int]] = {}  # what was created, to notice a replaced folder
        self._ended = False  # under _lock: nothing is recorded any more
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._finish = threading.Event()
        self._thread: threading.Thread | None = None

    # -- what a subclass says --------------------------------------------------------
    def _write_state(self) -> None:
        raise NotImplementedError

    def _handle(self, request_uuid: str, request: _Request | None, why: str) -> dict[str, Any] | None:
        raise NotImplementedError

    def _takes_effect(self, request: _Request) -> bool:
        """Whether the request would change something now, so that the cap does not hold it."""
        raise NotImplementedError

    def _full(self) -> str:
        raise NotImplementedError

    def _unusable(self, why: str) -> str:
        raise NotImplementedError

    # -- the folder --------------------------------------------------------------------
    def _own(self, folder: Path) -> None:
        made = os.lstat(folder)
        if not stat.S_ISDIR(made.st_mode) or getattr(made, "st_file_attributes", 0) & _REPARSE:
            raise NotADirectoryError(f"{folder.name} is not a folder")
        self._folders[folder] = (made.st_dev, made.st_ino)

    def _start_thread(self, name: str) -> None:
        self._thread = threading.Thread(target=self._work, name=name, daemon=True)
        self._thread.start()

    def end(self) -> None:
        """Stop taking requests. Once this returns, nothing more is recorded: a
        request being handled is finished first. Safe to call again."""
        self._finish.set()
        self._wake.set()
        with self._lock:
            self._ended = True
        if self._thread is not None:
            self._thread.join(_END_WAIT_S)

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
        self._say(self._unusable(exc.strerror if isinstance(exc, OSError) and exc.strerror else type(exc).__name__))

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
            request = _parse(_read_regular(path, MAX_REQUEST_BYTES), request_uuid, self._address, self._more)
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
        if self._cap_s is not None and time.monotonic() - self._spent_since >= self._cap_s:
            self._spent, self._spent_since, self._full_said = 0, time.monotonic(), False
        if request is None or not self._takes_effect(request):
            if self._spent >= self._max:
                if not self._full_said:
                    self._full_said = True
                    self._say(self._full())
                self._remove(path)
                return
            self._spent += 1
        self._handled.add(request_uuid)
        result = self._handle(request_uuid, request, why)
        if result is None:
            return  # the run has ended
        self._remove(path)
        self._check_folders(self.folder / "results")
        _write_json(self.folder / "results" / path.name, result)

    def _result(self, request_uuid: str, command: str | None, outcome: str, reason: str) -> dict[str, Any]:
        return {"v": SCHEMA_VERSION, "request_uuid": request_uuid, "run_id": self._address, "command": command,
                "outcome": outcome, "reason": reason, "at": _utcnow().isoformat()}

    @staticmethod
    def _remove(path: Path) -> None:
        try:
            os.unlink(path)  # a symbolic link is removed, never what it points to
        except OSError:
            pass


@dataclass(frozen=True)
class WebAnswer:
    """How a question to the web UI ended: the command that answered it, or
    ``timeout``. What the page said of itself is only its claim."""
    command: str
    claimed_channel: str | None = None
    claimed_principal: str | None = None

    def origin(self) -> dict[str, Any]:
        """Who answered, as the audit log records it."""
        return {"channel": CHANNEL_WEB, "principal": None, "claimed_channel": self.claimed_channel,
                "claimed_principal": self.claimed_principal}

    def audit(self) -> dict[str, Any]:
        return {"outcome": self.command}


class _Question:
    def __init__(self, request_id: str, digest: str, commands: Sequence[str]) -> None:
        self.request_id, self.digest, self.commands = request_id, digest, tuple(commands)
        self.answer: WebAnswer | None = None
        self.done = threading.Event()

    def refusal(self, request: _Request) -> str | None:
        """Why the request is not the answer to this question; None when it is."""
        if not hmac.compare_digest(request.more["request_id"].encode("utf-8", "replace"), self.request_id.encode()):
            return "it is not for the request that is waiting"
        if not hmac.compare_digest(request.more["digest"].encode("utf-8", "replace"), self.digest.encode()):
            return "its digest is not that of the request that is waiting"
        return None if request.command in self.commands else "it does not answer the request that is waiting"


class ControlFolder(_Mailbox):
    """One run's side of the control folder.

    ``record`` is the run's ``AuditLog.record``; ``say`` shows one line in the
    console. The run sets what it is doing (``running``, ``waiting``); the thread
    writes it to ``state.json``, so a slow folder never holds up the run.
    ``web``: the worker started this run, so its questions are answered here
    (``ask``)."""

    _more = {command: ANSWER_FIELDS for command in ANSWER_COMMANDS}

    def __init__(self, root: Path, run_id: str, *, engagement: str, stop: StopController,
                 record: Callable[..., Any], say: Callable[[str], None], poll_s: float = POLL_S,
                 max_requests: int = MAX_REQUESTS, web: bool = False) -> None:
        super().__init__(Path(root) / run_id, run_id, say=say, poll_s=poll_s, max_requests=max_requests)
        self.run_id = run_id
        self._engagement = engagement
        self._stop = stop
        self._record = record
        self._web = web
        self._channel = CHANNEL_WEB if web else CHANNEL_CONTROL
        self._question: _Question | None = None
        self._brief: dict[str, Any] | None = None  # to be written, before the state that names it
        self._state = STATE_BRIEF
        self._pending: dict[str, Any] | None = None
        self._written: dict[str, Any] | None = None  # the state last written, without its time

    # -- the run's side: never raises for the folder ---------------------------------
    def start(self) -> None:
        """Create the run's folder and start the thread."""
        try:
            for folder in (self.folder, self.folder / "requests", self.folder / "results"):
                folder.mkdir(mode=0o700)
                self._own(folder)
            self._write_state()
        except OSError as exc:
            self._broken(exc)
        self._start_thread("op06d-control")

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

    def show_brief(self, request_id: str, digest: str, lines: Sequence[str]) -> None:
        """The run brief as rendered, for ``brief.json``."""
        with self._lock:
            self._brief = {"v": SCHEMA_VERSION, "run_id": self.run_id, "request_id": request_id, "digest": digest,
                           "lines": [clean(scrub_text(line), 2000) for line in lines]}

    def ask(self, state: str, pending: Mapping[str, Any], commands: Sequence[str], timeout: float) -> WebAnswer:
        """Wait for one of ``commands`` from the web UI, on the calling thread. An
        operator stop ends the wait (``RunInterrupted``). A run that is not the
        worker's gets ``timeout`` at once."""
        if not self._web:
            return WebAnswer(TIMEOUT)
        question = _Question(pending["request_id"], pending["digest"], commands)
        deadline = time.monotonic() + timeout
        with self._lock:
            self._question = question
        try:
            with self.waiting(state, pending, timeout):
                while not question.done.wait(max(0.0, min(interrupt.WAKE_S, deadline - time.monotonic()))):
                    self._stop.check()
                    if time.monotonic() >= deadline:
                        with self._lock:  # with _handle: the answer came first, or it is refused
                            if question.answer is None:
                                self._question = None
                                return WebAnswer(TIMEOUT)
                        question.done.wait(_END_WAIT_S)
                        break
                self._stop.check()  # a stop wins over the answer
                assert question.answer is not None
                return question.answer
        finally:
            with self._lock:
                self._question = None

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

    def _write_state(self) -> None:
        with self._lock:
            state, pending, brief = self._state, self._pending, self._brief
        if brief is not None:
            self._check_folders(self.folder)
            _write_json(self.folder / "brief.json", brief)
            with self._lock:
                self._brief = None
        if state != STATE_CLOSED and self._stop.requested is not None:
            state, pending = STATE_STOPPING, None
        now = {"v": SCHEMA_VERSION, "run_id": self.run_id, "engagement": self._engagement, "state": state,
               "pending": pending}
        if now == self._written:
            return
        self._check_folders(self.folder)
        _write_json(self.folder / "state.json", {**now, "updated_at": _utcnow().isoformat()})
        self._written = now

    def _unusable(self, why: str) -> str:
        return (f"the control folder {self.folder} cannot be used ({why}): an outside stop may not arrive. "
                "The run goes on, and Ctrl+C still stops it")

    def _full(self) -> str:
        return (f"{self._max} requests were handled in the control folder, the most for one run: later "
                "ones are dropped without an answer, except a stop" + (" or an awaited answer" if self._web else ""))

    def _takes_effect(self, request: _Request) -> bool:
        if self._stop.requested is not None:
            return False
        if request.command == STOP:
            return True
        with self._lock:
            question = self._question
            return (question is not None and question.answer is None and request.command in ANSWER_COMMANDS
                    and question.refusal(request) is None)

    def _handle(self, request_uuid: str, request: _Request | None, why: str) -> dict[str, Any] | None:
        """Carry out one request, record it and return its result."""
        with self._lock:  # with end(): a stop that took effect is also recorded
            if self._ended:
                return None
            outcome = REFUSED
            command = clean(scrub_text(request.command), 40) if request is not None else None
            answered: _Question | None = None
            if request is None:
                reason = f"request refused: {why}"
            elif request.command == STOP:
                outcome = ACCEPTED
                stopped = self._stop.request_outside(claimed_channel=request.claimed_channel,
                                                     claimed_principal=request.claimed_principal,
                                                     channel=self._channel)
                reason = "stop accepted" if stopped else "stop accepted: the run was already stopping"
            elif self._web and request.command in ANSWER_COMMANDS:
                question = self._question
                if self._stop.requested is not None:
                    refusal: str | None = "the run is stopping"
                elif question is None or question.answer is not None:
                    refusal = "nothing is waiting for an answer: it was answered already, or the time was up"
                else:
                    refusal = question.refusal(request)
                if refusal is None:
                    assert question is not None
                    outcome, reason, answered = ACCEPTED, f"{command} accepted", question
                    question.answer = WebAnswer(request.command, request.claimed_channel, request.claimed_principal)
                else:
                    reason = f"{command} refused: {refusal}"
            elif request.command == "grant" or request.command in ANSWER_COMMANDS:
                reason = (f"{command} refused: an approval is given only in the run's own terminal, with its one-time "
                          "code" if not self._web else f"{command} refused: unknown command")
            else:
                reason = "request refused: unknown command"
            try:
                self._record(
                    EVENT_OPERATOR_COMMAND, tool="operator", allowed=outcome == ACCEPTED, reason=reason,
                    parameters={"request_uuid": request_uuid, "command": command, "outcome": outcome,
                                "channel": self._channel, "principal": None,
                                "claimed_channel": request.claimed_channel if request is not None else None,
                                "claimed_principal": request.claimed_principal if request is not None else None})
            except Exception:
                pass  # the log is unusable, which the gate sees for itself; the stop stands
            if answered is not None:
                answered.done.set()  # after its entry, so the log reads in order
        return self._result(request_uuid, command, outcome, reason)


class WebRun:
    """Makes a run take its answers from the web UI. Only ``op06d worker`` passes one
    to ``run_engagement``; ``started`` is told the run's id once it exists."""

    def __init__(self, started: Callable[[str], None] = lambda run_id: None) -> None:
        self.started = started


class WebApprover:
    """Asks the web UI for each approval of a run the worker started. No answer,
    a decline and any failure are a no."""

    def __init__(self, timeout: float) -> None:
        self._timeout = timeout
        self.control: ControlFolder | None = None
        self.last_asked: WebAnswer | None = None
        self.last_origin: dict[str, Any] = WebAnswer(TIMEOUT).origin()

    def approve(self, request: Any) -> bool:
        self.last_asked, self.last_origin = None, WebAnswer(TIMEOUT).origin()
        if self.control is None:
            return False
        answer = self.control.ask(STATE_WAITING, _pending_approval(request), APPROVAL_COMMANDS, self._timeout)
        self.last_asked, self.last_origin = answer, answer.origin()
        return answer.command == APPROVE


def _pending_approval(request: Any) -> dict[str, Any]:
    return {"kind": "approval", "request_id": request.request_id, "digest": request.request_digest,
            "tool": request.tool, "target": request.target, "parameters": request.parameters,
            "risk": request.risk.name, "reasons": list(request.approval_reasons),
            "why": clean(scrub_text(str(request.reason or "")), 400)}


# -- the worker's side -------------------------------------------------------------------

@dataclass(frozen=True)
class Order:
    """A start the worker accepted."""
    file: str
    sha256: str
    planner: str


class WorkerFolder(_Mailbox):
    """The worker's side of the control folder. ``listing`` returns the engagement
    files as they are now, ``refusal(file, sha256, planner)`` why a start is refused
    (None: it is not). One run at a time: an accepted start is active until
    ``finished``."""

    _more = {START: START_FIELDS}
    _cap_s = WORKER_CAP_S

    def __init__(self, root: Path, *, listing: Callable[[], dict[str, Any]],
                 refusal: Callable[[str, str, str], str | None], about: Mapping[str, Any],
                 say: Callable[[str], None], poll_s: float = POLL_S, max_requests: int = MAX_REQUESTS) -> None:
        super().__init__(Path(root) / WORKER, str(uuid.uuid4()), say=say, poll_s=poll_s, max_requests=max_requests)
        self._listing, self._refusal, self._about = listing, refusal, dict(about)
        self._files: dict[str, Any] = {}
        self._listed = self._wrote = float("-inf")
        self._active: dict[str, Any] | None = None
        self._last: dict[str, Any] | None = None
        self._orders: queue.Queue[Order] = queue.Queue()
        self._written: dict[str, Any] | None = None

    def prepare(self) -> None:
        """Create the folder and empty it of what an earlier start left. Raises ``ControlError``."""
        try:
            for folder in (self.folder, self.folder / "requests", self.folder / "results"):
                folder.mkdir(mode=0o700, exist_ok=True)
                self._own(folder)
            for folder in (self.folder / "requests", self.folder / "results"):
                for entry in os.scandir(folder):
                    if _NAME_RE.fullmatch(entry.name):
                        self._remove(folder / entry.name)
        except OSError as exc:
            raise ControlError(f"the worker's folder {self.folder} cannot be used ({exc.strerror or exc}). "
                               "Nothing was run") from None

    def start(self) -> None:
        self._write_state()
        self._start_thread("op06d-worker")

    def next(self, timeout: float) -> Order | None:
        try:
            return self._orders.get(timeout=timeout)
        except queue.Empty:
            return None

    def started(self, run_id: str) -> None:
        with self._lock:
            if self._active is not None:
                self._active = {**self._active, "run_id": run_id}
        self._wake.set()

    def finished(self, last: Mapping[str, Any]) -> None:
        with self._lock:
            self._active, self._last = None, scrub(dict(last))
        self._wake.set()

    def stopped(self) -> None:
        """The worker is ending: no more requests, and a last state that says so."""
        self.end()
        try:
            self._write_state(stopped=True)
        except Exception as exc:
            self._broken(exc)

    def _write_state(self, stopped: bool = False) -> None:
        now = time.monotonic()
        if now - self._listed >= LISTING_S:
            self._files, self._listed = scrub(self._listing()), now
        with self._lock:
            state = {"v": SCHEMA_VERSION, "worker_id": self._address, "stopped": stopped, "active": self._active,
                     "last": self._last, **self._about, **self._files}
        if state == self._written and now - self._wrote < HEARTBEAT_S:
            return
        self._check_folders(self.folder)
        _write_json(self.folder / "state.json", {**state, "updated_at": _utcnow().isoformat()})
        self._written, self._wrote = state, now

    def _unusable(self, why: str) -> str:
        return f"the worker's folder {self.folder} cannot be used ({why}): the web UI may not reach this worker"

    def _full(self) -> str:
        return (f"{self._max} requests were refused within a minute, the most: others are dropped without an "
                "answer for the rest of it, except a start that is accepted")

    def _takes_effect(self, request: _Request) -> bool:
        return request.command == START and self._why_not(request) is None

    def _why_not(self, request: _Request) -> str | None:
        with self._lock:
            if self._active is not None:
                return "a run is active, and the worker runs one at a time"
        return self._refusal(request.more["file"], request.more["sha256"], request.more["planner"])

    def _handle(self, request_uuid: str, request: _Request | None, why: str) -> dict[str, Any] | None:
        outcome, command = REFUSED, clean(scrub_text(request.command), 40) if request is not None else None
        if request is None:
            reason = f"request refused: {why}"
        elif request.command != START:
            reason = "request refused: unknown command"
        else:
            refusal = self._why_not(request)
            if refusal is None:
                outcome, reason = ACCEPTED, "start accepted"
            else:
                reason = f"start refused: {refusal}"
        with self._lock:
            if self._ended:
                return None
            if outcome == ACCEPTED:
                assert request is not None
                order = Order(**request.more)
                self._active = {"file": order.file, "planner": order.planner, "run_id": None}
                self._orders.put(order)
        by = f" (from {request.claimed_channel}, {request.claimed_principal})" if request is not None else ""
        self._say(f"{reason}{by}")
        return self._result(request_uuid, command, outcome, reason)


class AnnouncingApprover:
    """The run's approver, with each request shown in ``state.json`` while it
    waits. It decides nothing. ``control`` is set once the run has its folder."""

    def __init__(self, approver: Any, timeout: float) -> None:
        self._approver, self._timeout = approver, timeout
        self.control: ControlFolder | None = None

    def approve(self, request: Any) -> bool:
        if self.control is None:
            return False
        with self.control.waiting(STATE_WAITING, _pending_approval(request), self._timeout):
            return self._approver.approve(request)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._approver, name)  # last_answer, last_asked


# -- the frontend's side -----------------------------------------------------------------

def _result(path: Path, limit: int = 2 * MAX_REQUEST_BYTES) -> dict[str, Any] | None:
    try:
        value = _strict_json(_read_regular(path, limit))
    except (OSError, ValueError, RecursionError, _Invalid, _NotReadable):
        return None
    return value if isinstance(value, dict) else None


def _withdraw(path: Path) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass


def send_request(control: str | Path, run_id: str, command: str, *, claimed_channel: str, claimed_principal: str,
                 timeout: float = 5.0, poll_s: float = 0.1, more: Mapping[str, str] | None = None,
                 request_uuid: str | None = None, folder: str | None = None) -> dict[str, Any]:
    """Leave a request for run ``run_id`` in the control folder and return the
    run's answer (``outcome`` ``accepted`` or ``refused``, and ``reason``).
    ``more`` holds the command's own fields. ``request_uuid`` makes a repeat of the
    same click the same request, which is handled once. ``folder`` is the folder's
    name when it is not ``run_id``.
    Raises ``TimeoutError`` without an answer in ``timeout`` seconds (the request is
    then withdrawn), and ``OSError`` when the folder cannot be written."""
    place = run_id if folder is None else folder
    if not place or Path(place).name != place or place in (".", ".."):
        raise ValueError("run_id is not a run's id")
    name = request_uuid or str(uuid.uuid4())
    if _NAME_RE.fullmatch(f"{name}.json") is None:
        raise ValueError("request_uuid is not a uuid")
    asked, answered = (Path(control) / place / kind / f"{name}.json" for kind in ("requests", "results"))
    _write_json(asked, {
        "v": SCHEMA_VERSION, "request_uuid": name, "run_id": run_id, "command": command,
        "claimed_channel": claimed_channel, "claimed_principal": claimed_principal, **(more or {})})
    deadline = time.monotonic() + timeout
    while True:
        answer = _result(answered)
        if answer is not None:
            return answer
        if time.monotonic() >= deadline:
            _withdraw(asked)
            raise TimeoutError(f"run {run_id} did not answer within {timeout:.0f}s")
        time.sleep(poll_s)


def _printable(value: Any) -> Any:
    """``value`` with no lone surrogate in a text, which no page could be encoded with."""
    if isinstance(value, str):
        return value.encode("utf-8", "replace").decode("utf-8")
    if isinstance(value, dict):
        return {_printable(k): _printable(v) for k, v in value.items()}
    return [_printable(v) for v in value] if isinstance(value, list) else value


class WorkerClient:
    """The web UI's side: what the worker and its active run say, and the requests
    the operator's clicks make. It reads and writes only the control folder."""

    _WORKER_KEYS = frozenset({"worker_id", "stopped", "active", "last", "planners", "llm", "engagements", "omitted",
                              "updated_at"})
    _RUN_KEYS = frozenset({"run_id", "engagement", "state", "pending", "updated_at"})
    _BRIEF_KEYS = frozenset({"run_id", "request_id", "digest", "lines"})

    def __init__(self, control: str | Path, *, clock: Callable[[], datetime] = _utcnow) -> None:
        self._control = Path(control)
        self._clock = clock
        self._principal = os_user()

    def _read(self, place: str, name: str, keys: frozenset[str]) -> dict[str, Any] | None:
        for attempt in range(_READ_TRIES):  # Windows: the file may be being replaced right now
            value = _result(self._control / place / name, MAX_STATE_BYTES)
            if value is not None:
                break
            time.sleep(0.02)
        if value is None or value.get("v") != SCHEMA_VERSION or set(value) != keys | {"v"}:
            return None
        return _printable(value)

    def worker(self) -> dict[str, Any] | None:
        """The worker's state, or None when no worker answers."""
        state = self._read(WORKER, "state.json", self._WORKER_KEYS)
        if state is None or state["stopped"]:
            return None
        try:
            age = (self._clock() - datetime.fromisoformat(state["updated_at"])).total_seconds()
        except (TypeError, ValueError):
            return None
        return state if abs(age) <= FRESH_S else None

    def run(self, run_id: str) -> dict[str, Any] | None:
        """The state of a run the worker named."""
        state = self._read(run_id, "state.json", self._RUN_KEYS) if self._is_run(run_id) else None
        return state if state is not None and state["run_id"] == run_id else None

    def brief(self, run_id: str) -> dict[str, Any] | None:
        """The run brief of a run the worker named."""
        brief = self._read(run_id, "brief.json", self._BRIEF_KEYS) if self._is_run(run_id) else None
        return brief if brief is not None and brief["run_id"] == run_id else None

    @staticmethod
    def _is_run(run_id: object) -> bool:
        return isinstance(run_id, str) and _NAME_RE.fullmatch(f"{run_id}.json") is not None

    def _send(self, address: str, command: str, click: str, more: Mapping[str, str], folder: str | None = None
              ) -> dict[str, Any]:
        answer = send_request(self._control, address, command, claimed_channel=CHANNEL_WEB,
                              claimed_principal=self._principal, more=more, request_uuid=click, folder=folder)
        return _printable(answer)

    def start(self, click: str, *, file: str, sha256: str, planner: str) -> dict[str, Any]:
        """Ask the worker for a run. ``click`` is the uuid of the button pressed."""
        worker = self.worker()
        if worker is None:
            raise TimeoutError("no worker answers")
        return self._send(worker["worker_id"], START, click, {"file": file, "sha256": sha256, "planner": planner},
                          WORKER)

    def answer(self, click: str, run_id: str, command: str, *, request_id: str, digest: str) -> dict[str, Any]:
        if not self._is_run(run_id) or command not in ANSWER_COMMANDS:
            raise ValueError("not an answer to a run")
        return self._send(run_id, command, click, {"request_id": request_id, "digest": digest})

    def stop(self, click: str, run_id: str) -> dict[str, Any]:
        if not self._is_run(run_id):
            raise ValueError("run_id is not a run's id")
        return self._send(run_id, STOP, click, {})
