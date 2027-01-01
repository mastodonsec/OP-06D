# OP-06D — AI-driven security validation
# Copyright (c) 2026 Thomas Pavan / Mastodon Security
# SPDX-License-Identifier: AGPL-3.0-or-later
"""``op06d worker``: runs the engagements the web UI starts, one at a time.

The web UI loads no tool code and starts no process. It leaves requests in the
control folder (``op06d.control``), and this process carries them out by calling
``run_engagement``, so a run from the browser passes the same gate, toolbox and
audit log as ``op06d run``. What differs is who answers: the run brief and every
approval wait ``ANSWER_TIMEOUT_S`` for the web UI, then count as EXIT or declined.

**What can be started.** The ``.yaml`` files directly in the engagements folder:
regular files with a printable name, no symbolic links, no subfolders, at most
``MAX_FILES``. The folder is only read. A start names one of them, its SHA-256 and the
planner; the file is read again at that moment, and ``run_engagement`` parses
only content with that SHA-256. A file that is not valid now, whose window is not
open, or that enables openvas (which needs the host launcher's checks) is refused.

**Stopping.** SIGINT and SIGTERM end the worker; an active run is stopped first
and closed as interrupted. A run that fails does not end it.
"""

from __future__ import annotations

import hashlib
import os
import signal
import sys
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

from op06d import writer_lock
from op06d.activity import ActivityStream, clean
from op06d.cli import RunSummary, _one_line, _print_summary, prepare_output_dir, run_engagement
from op06d.control import (
    ControlError, Order, WebRun, WorkerFolder, apart, prepare_control_dir, read_regular,
)
from op06d.engagement import Engagement, EngagementError, parse_engagement
from op06d.interrupt import StopController
from op06d.launch_info import OPENVAS
from op06d.preflight import WINDOW_OPEN, window_state
from op06d.redaction import scrub_text
from op06d.targets import opted_in_for
from op06d.writer_lock import WriterLockHeld

__all__ = ["ANSWER_TIMEOUT_S", "Engagements", "run_worker"]

ANSWER_TIMEOUT_S = 600.0
MAX_FILES = 100
MAX_FILE_BYTES = 1024 * 1024
MAX_SCOPE_SHOWN = 100  # scope entries of one file in the worker's state
NAME_CHARS = 200
_IDLE_S = 0.25
_SIGNALS = (signal.SIGINT, signal.SIGTERM)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Engagements:
    """The engagement files of one folder, read again each time they are asked for."""

    def __init__(self, folder: Path, *, provider: str | None = None, clock: Callable[[], datetime] = _utcnow) -> None:
        self._folder = folder
        self._provider = provider  # the llm planner's; None when there is none
        self._clock = clock
        self._parsed: dict[str, Engagement | str] = {}  # by SHA-256

    def _names(self) -> tuple[list[str], int]:
        """The names that may be started, and how many .yaml files are left out."""
        names, left_out = [], 0
        with os.scandir(self._folder) as found:
            for entry in found:
                if not entry.name.endswith(".yaml") or not entry.is_file(follow_symlinks=False):
                    continue
                if entry.name == clean(entry.name, NAME_CHARS):
                    names.append(entry.name)
                else:
                    left_out += 1
        names.sort()
        return names[:MAX_FILES], left_out + max(0, len(names) - MAX_FILES)

    def _read(self, name: str) -> tuple[str | None, Engagement | str]:
        """The file's SHA-256, and the engagement or why it is not valid."""
        try:
            raw = read_regular(self._folder / name, MAX_FILE_BYTES)
        except OSError as exc:
            return None, f"it cannot be read: {exc.strerror or exc}"
        digest = hashlib.sha256(raw).hexdigest()
        if digest not in self._parsed:
            try:
                self._parsed[digest] = parse_engagement(raw.decode("utf-8"), read_credentials=False)
            except (EngagementError, UnicodeDecodeError, RecursionError) as exc:
                why = str(exc) if isinstance(exc, EngagementError) else "it is not UTF-8 text in YAML"
                self._parsed[digest] = clean(scrub_text(why), 400)
        return digest, self._parsed[digest]

    def _problem(self, eng: Engagement) -> str | None:
        """Why a run of ``eng`` cannot start from the web UI now."""
        if OPENVAS in opted_in_for(eng):
            return "it enables openvas: start it with the host launcher (op06d launcher), not from the web UI"
        state, text = window_state(eng, self._clock())
        return None if state == WINDOW_OPEN else f"its window is {text}"

    def _entry(self, name: str) -> tuple[dict[str, Any], str | None]:
        digest, eng = self._read(name)
        if isinstance(eng, str):
            return {"name": name, "sha256": digest, "engagement": None, "client": None, "in_scope": [],
                    "out_of_scope": [], "more": 0, "window": None, "problem": eng}, digest
        inside, outside = eng.scope.in_scope, eng.scope.out_of_scope
        start, end = eng.authorization.window
        return {
            "name": name, "sha256": digest, "engagement": eng.engagement,
            "client": clean(eng.authorization.client, 200), "in_scope": inside[:MAX_SCOPE_SHOWN],
            "out_of_scope": outside[:MAX_SCOPE_SHOWN],
            "more": max(0, len(inside) - MAX_SCOPE_SHOWN) + max(0, len(outside) - MAX_SCOPE_SHOWN),
            "window": [start.isoformat(), end.isoformat()], "problem": self._problem(eng)}, digest

    def listing(self) -> dict[str, Any]:
        """Every file with its facts; ``problem`` is None for one that may start now."""
        try:
            names, left_out = self._names()
        except OSError:
            return {"engagements": [], "omitted": 0}
        entries = [self._entry(name) for name in names]
        kept = {digest for _, digest in entries}
        self._parsed = {digest: eng for digest, eng in self._parsed.items() if digest in kept}
        return {"engagements": [entry for entry, _ in entries], "omitted": left_out}

    def refusal(self, name: str, sha256: str, planner: str) -> str | None:
        """Why this start is refused now; None when it is not."""
        if planner not in ("fixed", "llm") or (planner == "llm" and self._provider is None):
            return "the worker does not offer this planner"
        try:
            if name not in self._names()[0]:  # an exact name of the folder: never a path
                return "it is not one of the listed engagement files"
        except OSError as exc:
            return f"the engagements folder cannot be read: {exc.strerror or exc}"
        digest, eng = self._read(name)
        if digest is not None and digest != sha256:
            return "the file changed after it was listed: look at it again"
        if isinstance(eng, str):
            return eng
        denied = eng.provider_refusal(self._provider, "planner") if planner == "llm" else None
        return denied or self._problem(eng)


class _Worker:
    def __init__(self, folder: WorkerFolder, run: Callable[[Order, StopController, WebRun], RunSummary],
                 say: Callable[[str], None]) -> None:
        self._folder, self._run, self._say = folder, run, say
        self._ending = False
        self._controller: StopController | None = None

    def _signal(self, signum: int, frame: object) -> None:
        """Between runs, and while a run is being set up or has just closed. In
        between, the run's own controller has the signals."""
        self._ending = True
        if self._controller is not None:
            self._controller.request(signum)

    @contextmanager
    def _signals(self) -> Iterator[None]:
        if threading.current_thread() is not threading.main_thread():
            yield
            return
        before = {sig: signal.signal(sig, self._signal) for sig in _SIGNALS}
        try:
            yield
        finally:
            for sig, handler in before.items():
                signal.signal(sig, handler)

    def serve(self, stop: threading.Event | None = None) -> None:
        with self._signals():
            self._folder.start()
            try:
                while not self._ending and not (stop is not None and stop.is_set()):
                    order = self._folder.next(_IDLE_S)
                    if order is not None and not self._ending:
                        self._one(order)
            finally:
                self._folder.stopped()

    def _one(self, order: Order) -> None:
        self._controller = controller = StopController()
        last: dict[str, Any] = {"file": order.file, "run_id": None, "status": None, "error": None}

        def started(run_id: str) -> None:
            last["run_id"] = run_id
            self._folder.started(run_id)

        try:
            summary = self._run(order, controller, WebRun(started))
            last["status"] = summary.status
            _print_summary(summary)
        except Exception as exc:  # this run's failure; the next one may still run
            last["error"] = _one_line(exc)
            self._say(f"the run of {order.file} failed: {last['error']}")
        finally:
            self._controller = None
            self._ending = self._ending or controller.signalled
            self._folder.finished(last)


def run_worker(engagements: str | Path, out: str | Path, control: str | Path, *, llm: Mapping[str, Any] | None = None,
               require_output_volume: bool = False, answer_timeout: float = ANSWER_TIMEOUT_S,
               say: Callable[[str], None] | None = None, clock: Callable[[], datetime] = _utcnow,
               stop: threading.Event | None = None, **run_options: Any) -> int:
    """Serve until SIGINT or SIGTERM (or ``stop``, for tests). ``llm`` holds
    ``run_engagement``'s planner arguments when there is a planner profile, and
    ``run_options`` its other ones. Raises ``ControlError`` and
    ``OutputDirectoryError`` when a folder cannot be used."""
    say = say or (lambda line: print(f"worker: {line}", flush=True))
    files = Path(engagements).resolve()
    if not files.is_dir():
        raise ControlError(f"the engagements folder {engagements} is not a folder. Nothing was run")
    root = prepare_control_dir(control, out)
    if not apart(files, root):  # the web UI may write there
        raise ControlError(f"the control folder {control} must be outside the engagements folder {engagements}: "
                           "not the same, not inside it and not around it. Nothing was run")
    prepare_output_dir(Path(out), require_volume=require_output_volume)
    identity = llm["llm_settings"].resolved().identity("planner") if llm is not None else None
    listed = Engagements(files, provider=identity["provider"] if identity else None, clock=clock)
    folder = WorkerFolder(root, listing=listed.listing, refusal=listed.refusal, say=say, about={
        "planners": ["fixed", "llm"] if identity else ["fixed"],
        "llm": {"provider": str(identity["provider"]), "model": str(identity["model"])} if identity else None})

    def run(order: Order, controller: StopController, web: WebRun) -> RunSummary:
        activity = ActivityStream(sys.stdout)
        try:
            return run_engagement(
                files / order.file, out, engagement_sha256=order.sha256, control=root, web=web,
                stop_controller=controller, approval_timeout=answer_timeout, activity=activity,
                planner_mode=order.planner, require_output_volume=require_output_volume,
                **(llm if llm is not None and order.planner == "llm" else {}), **run_options)
        finally:
            activity.close()

    try:
        lock = writer_lock.acquire(root, command="op06d worker")
    except WriterLockHeld as exc:
        raise ControlError(f"another op06d worker uses the control folder {control}: "
                           f"{writer_lock.describe_holder(exc.holder)}. Nothing was run") from None
    with lock:
        folder.prepare()
        say(f"waiting for runs from the web UI (op06d web --out {out} --control {control}); engagement files in "
            f"{engagements}. Ctrl+C stops")
        _Worker(folder, run, say).serve(stop)
    say("stopped")
    return 0
