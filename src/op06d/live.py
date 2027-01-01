# OP-06D — AI-driven security validation
# Copyright (c) 2026 Thomas Pavan / Mastodon Security
# SPDX-License-Identifier: AGPL-3.0-or-later
"""What an active run is doing, for the web UI: the latest lines of its audit
log, the action in progress, and its counts.

``LiveRun`` follows one run through the read API (``op06d.reader``): the log from
a cursor, so each read takes only what is new, and the counts from the evidence
store. It writes nothing and loads no tool code. Several pages may share one; it
reads at most once every ``READ_S``.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from op06d import reader
from op06d.activity import ActivityEvent, audit_events, clean
from op06d.audit import AuditEntry

__all__ = ["LINES", "Live", "LiveRun"]

LINES = 30
READ_S = 1.0
# Gate entries that are not an action of the plan: the target health probes.
_PROBE_TOOLS = ("target_health", "watchdog")


@dataclass(frozen=True)
class Live:
    lines: tuple[ActivityEvent, ...] = ()  # newest first
    action: str | None = None  # the action in progress, in words
    summary: reader.RunSummary | None = None  # the run with its counts
    problem: str | None = None  # why the log could not be read this time


class LiveRun:
    def __init__(self, out: str | Path, engagement: str, run_id: str) -> None:
        self._out, self._engagement, self._run_id = out, engagement, run_id
        self._lock = threading.Lock()
        self._cursor: str | None = None
        self._lines: deque[ActivityEvent] = deque(maxlen=LINES)
        self._action: tuple[Any, str] | None = None  # its iteration, and its words
        self._summary: reader.RunSummary | None = None
        self._problem: str | None = None
        self._read_at = float("-inf")

    def read(self) -> Live:
        with self._lock:
            if time.monotonic() - self._read_at >= READ_S:
                self._log()
                self._counts()
                self._read_at = time.monotonic()
            return Live(tuple(reversed(self._lines)), self._action[1] if self._action else None, self._summary,
                        self._problem)

    def _log(self) -> None:
        try:
            page = reader.events(self._out, self._engagement, self._cursor, self._run_id)
        except reader.LogChanged as exc:  # recovered or replaced: from the start next time
            self._cursor, self._problem = None, str(exc)
            self._lines.clear()
            return
        except reader.ReadError as exc:
            self._problem = str(exc)
            return
        self._cursor, self._problem = page.cursor, None
        self._lines.extend(audit_events(page.entries))
        for entry in page.entries:
            self._follow(entry)

    def _follow(self, e: AuditEntry) -> None:
        """Keep the action the gate allowed last, until its end is in the log."""
        step = e.parameters.get("iteration")
        if e.event == "gate_decision" and e.tool not in _PROBE_TOOLS and not e.parameters.get("probe"):
            target = (e.target or "").strip("'\"")
            self._action = (step, f"step {clean(step, 10)}: {clean(e.tool, 40)} on {clean(target, 253)}") \
                if e.allowed else None
        elif (e.event in ("action_executed", "action_interrupted") or (e.event == "approval" and not e.allowed)) \
                and self._action is not None and self._action[0] == step:
            self._action = None

    def _counts(self) -> None:
        try:
            for run in reader.runs_in(reader.store_path(self._out)):
                if run.run_id == self._run_id:
                    self._summary = run
        except reader.ReadError:
            pass  # busy: the counts read before stay
