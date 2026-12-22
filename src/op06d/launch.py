# SPDX-License-Identifier: AGPL-3.0-or-later
"""Launch checks: a fixed sequence of checks, run in order, that stops at the
first one that is not PASS.

This is the core that ``op06d preflight`` and ``op06d postflight`` sit on
(their checks are in ``op06d.launch_checks``) and that any other frontend
uses the same way: build the checks, call ``run_sequence`` with a callback,
render the events it receives. Nothing here prints.

A check has an id, a title and a function that returns a ``Verdict``:
``PASS``, ``FAIL`` or ``INCONCLUSIVE``, with detail lines and, when not PASS,
what to do next. A check may also say it does not apply (``applies`` returns
the reason), and is then reported ``not_applicable`` and skipped.

``run_sequence`` emits, through the callback, one event at the start of the
sequence, then per check ``started`` and ``verdict`` (or ``not_applicable``,
or ``not_run`` for every check after the first FAIL or INCONCLUSIVE), and
one at the end. An exception raised by a check, or by its ``applies``, is
that check's INCONCLUSIVE, never its PASS. Every string in every event is
scrubbed of registered secrets (``op06d.redaction``) and of control
characters (``op06d.activity.clean``).

Exit codes: ``EXIT_PASS`` (0) every check PASS or not applicable,
``EXIT_FAIL`` (1), ``EXIT_INCONCLUSIVE`` (2), ``EXIT_NOT_STARTED`` (3) the
sequence could not start (bad arguments or unusable input before the first
check; the caller returns it, ``run_sequence`` never does).

Records: ``save_record`` writes a sequence's events as one JSON file under
``<out>/launch/``, a new file per invocation that is never overwritten.
"""

from __future__ import annotations

import json
import os
import sys
import traceback
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from op06d.activity import clean
from op06d.redaction import scrub_text

__all__ = [
    "PASS", "FAIL", "INCONCLUSIVE", "VERDICTS",
    "EXIT_PASS", "EXIT_FAIL", "EXIT_INCONCLUSIVE", "EXIT_NOT_STARTED", "EXIT_CODES",
    "EVENT_SEQUENCE_STARTED", "EVENT_STARTED", "EVENT_VERDICT", "EVENT_NOT_APPLICABLE", "EVENT_NOT_RUN",
    "EVENT_SEQUENCE_ENDED", "LAUNCH_DIR", "LAUNCHER_KINDS",
    "Verdict", "Check", "SequenceResult", "run_sequence", "sanitize", "save_record", "record_paths",
]

PASS = "PASS"
FAIL = "FAIL"
INCONCLUSIVE = "INCONCLUSIVE"
VERDICTS = (PASS, FAIL, INCONCLUSIVE)

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_INCONCLUSIVE = 2
EXIT_NOT_STARTED = 3
EXIT_CODES = {PASS: EXIT_PASS, FAIL: EXIT_FAIL, INCONCLUSIVE: EXIT_INCONCLUSIVE}

EVENT_SEQUENCE_STARTED = "sequence_started"
EVENT_STARTED = "started"
EVENT_VERDICT = "verdict"
EVENT_NOT_APPLICABLE = "not_applicable"
EVENT_NOT_RUN = "not_run"
EVENT_SEQUENCE_ENDED = "sequence_ended"

LAUNCH_DIR = "launch"
# The records the host launcher (op06d.host_launcher) saves beside preflight's and postflight's.
LAUNCHER_KINDS = ("launcher-check", "launcher-run", "launcher-postflight")

_LINE_CHARS = 2_000


@dataclass(frozen=True)
class Verdict:
    """What a check found. ``detail``: what it saw, one line each. ``next``:
    what to do now (empty for a PASS). ``data``: the same facts as values,
    for a frontend and for the record."""

    verdict: str
    detail: tuple[str, ...] = ()
    next: tuple[str, ...] = ()
    data: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.verdict not in VERDICTS:
            raise ValueError(f"a verdict is one of {VERDICTS}, not {self.verdict!r}")
        object.__setattr__(self, "detail", tuple(self.detail))
        object.__setattr__(self, "next", tuple(self.next))

    @classmethod
    def passed(cls, *detail: str, **data: Any) -> "Verdict":
        return cls(PASS, detail, (), data)

    @classmethod
    def failed(cls, detail: Sequence[str], next: Sequence[str] = (), **data: Any) -> "Verdict":
        return cls(FAIL, tuple(detail), tuple(next), data)

    @classmethod
    def inconclusive(cls, detail: Sequence[str], next: Sequence[str] = (), **data: Any) -> "Verdict":
        return cls(INCONCLUSIVE, tuple(detail), tuple(next), data)


@dataclass(frozen=True)
class Check:
    """One check of a sequence. ``run`` returns its ``Verdict``. ``applies``,
    when given, returns None when the check applies, or why it does not."""

    id: str
    title: str
    run: Callable[[], Verdict]
    applies: Callable[[], str | None] | None = None


@dataclass(frozen=True)
class SequenceResult:
    name: str
    verdict: str  # PASS, FAIL or INCONCLUSIVE
    exit_code: int
    stopped_at: str | None  # the id of the check that stopped the sequence
    events: tuple[dict[str, Any], ...]
    started_at: str
    ended_at: str


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def sanitize(value: Any, _depth: int = 0) -> Any:
    """A copy of ``value`` with every string scrubbed of secrets and control
    characters (one printable line each, at most 2000 characters)."""
    if isinstance(value, str):
        return clean(scrub_text(value), _LINE_CHARS)
    if _depth > 32:
        return None
    if isinstance(value, Mapping):
        return {clean(scrub_text(str(k)), 200): sanitize(v, _depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        items = sorted(value, key=str) if isinstance(value, (set, frozenset)) else value
        return [sanitize(v, _depth + 1) for v in items]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return clean(scrub_text(str(value)), _LINE_CHARS)


def _crash(exc: BaseException) -> Verdict:
    where = traceback.extract_tb(exc.__traceback__)[-1] if exc.__traceback__ else None
    at = f" (at {Path(where.filename).name}:{where.lineno})" if where else ""
    message = " ".join(str(exc).split())
    return Verdict.inconclusive(
        [f"the check stopped with an unexpected error: {type(exc).__name__}"
         + (f": {message}" if message else "") + at],
        ["this is an error in the check itself, not a finding about the run: report it, and do not "
         "treat the check as passed"],
        error=type(exc).__name__)


def run_sequence(name: str, checks: Sequence[Check], emit: Callable[[dict[str, Any]], None], *,
                 context: Mapping[str, Any] | None = None) -> SequenceResult:
    """Run ``checks`` in order; emit each event (sanitized) to ``emit``. The
    first FAIL or INCONCLUSIVE stops the sequence; the checks after it are
    reported ``not_run``. ``context`` goes into the start event as it is
    (sanitized)."""
    ids = [c.id for c in checks]
    if len(set(ids)) != len(ids):
        raise ValueError("check ids must be unique")
    events: list[dict[str, Any]] = []
    total = len(checks)

    def send(event: dict[str, Any]) -> None:
        clean_event = sanitize({"event": event.pop("event"), "at": _now(), **event})
        events.append(clean_event)
        emit(clean_event)

    started_at = _now()
    send({"event": EVENT_SEQUENCE_STARTED, "sequence": name,
          "checks": [{"n": n, "id": c.id, "title": c.title} for n, c in enumerate(checks, start=1)],
          **({"context": dict(context)} if context else {})})
    verdict, stopped_at = PASS, None
    for n, check in enumerate(checks, start=1):
        where = {"n": n, "total": total, "id": check.id, "title": check.title}
        if stopped_at is not None:
            send({"event": EVENT_NOT_RUN, **where, "why": f"the sequence stopped at {stopped_at}"})
            continue
        try:
            reason = check.applies() if check.applies is not None else None
        except Exception as exc:  # deciding whether it applies failed: never a PASS
            send({"event": EVENT_STARTED, **where})
            result = _crash(exc)
        else:
            if reason:
                send({"event": EVENT_NOT_APPLICABLE, **where, "why": reason})
                continue
            send({"event": EVENT_STARTED, **where})
            try:
                result = check.run()
                if not isinstance(result, Verdict):
                    raise TypeError(f"the check returned {type(result).__name__}, not a Verdict")
            except Exception as exc:
                result = _crash(exc)
        send({"event": EVENT_VERDICT, **where, "verdict": result.verdict, "detail": list(result.detail),
              "next": list(result.next), "data": dict(result.data)})
        if result.verdict != PASS:
            verdict, stopped_at = result.verdict, check.id
    ended_at = _now()
    code = EXIT_CODES[verdict]
    send({"event": EVENT_SEQUENCE_ENDED, "sequence": name, "verdict": verdict, "exit_code": code,
          "stopped_at": stopped_at})
    return SequenceResult(name, verdict, code, stopped_at, tuple(events), started_at, ended_at)


def _stamp(at: str) -> str:
    return at.replace("-", "").replace(":", "").replace(".", "")


def record_paths(out_dir: str | Path, engagement: str | None, kind: str) -> list[Path]:
    """The launch records of ``kind`` (``preflight``, ``postflight``,
    ``manifest``) for ``engagement`` in ``<out>/launch/``, oldest first."""
    folder = Path(out_dir) / LAUNCH_DIR
    prefix = f"{engagement}.{kind}." if engagement else f"{kind}."
    try:
        names = sorted(n for n in os.listdir(folder) if n.startswith(prefix) and n.endswith(".json"))
    except OSError:
        return []
    return [folder / n for n in names]


def save_record(out_dir: str | Path, kind: str, engagement: str | None, body: Mapping[str, Any], *,
                at: str | None = None) -> Path:
    """Write ``body`` (sanitized) as a new JSON file
    ``<out>/launch/<engagement>.<kind>.<time>.json``; never overwrites one.
    The output folder must exist; ``launch/`` is created in it. Raises
    ``OSError`` when it cannot be written."""
    out = Path(out_dir)
    if not out.is_dir():
        raise FileNotFoundError(f"no output folder at {out}")
    folder = out / LAUNCH_DIR
    folder.mkdir(exist_ok=True)
    base = f"{engagement + '.' if engagement else ''}{kind}.{_stamp(at or _now())}"
    data = (json.dumps(sanitize(dict(body)), indent=2, sort_keys=True) + "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if sys.platform == "win32":
        flags |= os.O_BINARY
    for n in range(1000):
        path = folder / (f"{base}.json" if n == 0 else f"{base}_{n:03d}.json")  # sorts after the first
        try:
            fd = os.open(path, flags, 0o644)
        except FileExistsError:
            continue
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        return path
    raise FileExistsError(f"no free record name for {base} in {folder}")
