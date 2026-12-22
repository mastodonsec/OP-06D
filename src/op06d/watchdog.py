# SPDX-License-Identifier: AGPL-3.0-or-later
"""The watchdog: a long action's target is checked while the action runs.

Once an action has run ``watchdog_start_seconds`` (``target_health.json``),
``GatedToolbox`` probes the address the gate pinned for it every
``watchdog_interval_seconds`` until the action ends. One round is a TCP connect
to the ports this run saw open there (at most ``PROBE_MAX_PORTS``, one try,
``PROBE_TIMEOUT_S`` each) and one HTTP ``HEAD /`` (no redirects,
``HEAD_TIMEOUT_S``) to one web service httpx confirmed there, if any. The
toolbox sends each round through the gate (scope, window, rate cap, audit); a
round the gate refuses is neither an answer nor a failure.

The stop rule (``Watchdog.record``):

* a port refused or reset the connection: stop after that round;
* every port silent (or unreachable), or the HEAD got no answer: stop after
  ``watchdog_silent_rounds`` such rounds in a row;
* any answer resets the count.

A stop ends the tool as the deadline guard does (a local tool's processes are
terminated; a remote scan is asked to stop and keeps its partial results), and
the action then carries a ``watchdog`` target health signal: the address is
quarantined at once, with no confirmation probe (the rounds were it).

This module decides only: it sends nothing. ``run_local`` is the loop for a
local tool (a thread beside the deadline guard); ``tick`` is called from a
remote scan's poll loop. Neither ever slows or pauses the tool.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

from op06d.health_probe import ANSWERED, NO_ANSWER, REFUSED, RESET, SILENT, UNREACHABLE

__all__ = ["WatchdogRules", "Watchdog", "round_verdict", "round_text", "HEAD_TIMEOUT_S",
           "ROUND_ANSWERED", "ROUND_REFUSED", "ROUND_SILENT", "ROUND_NOT_SENT"]

HEAD_TIMEOUT_S = 10.0

ROUND_ANSWERED = "answered"
ROUND_REFUSED = "refused"
ROUND_SILENT = "silent"
ROUND_NOT_SENT = "not sent"  # the gate refused it, or nothing could be sent: neither an answer nor a failure


@dataclass(frozen=True)
class WatchdogRules:
    """When rounds start, how often they run, and how many silent rounds in a row stop the tool."""

    start_s: float
    interval_s: float
    silent_rounds: int

    @classmethod
    def from_thresholds(cls, rules: Mapping[str, float]) -> "WatchdogRules":
        return cls(float(rules["watchdog_start_seconds"]), float(rules["watchdog_interval_seconds"]),
                   int(rules["watchdog_silent_rounds"]))


def round_verdict(rnd: Mapping[str, Any]) -> str:
    """One round's verdict: ``refused`` (a port refused or reset the
    connection), ``silent`` (every port that was tried was silent or
    unreachable, or the HEAD got no answer), ``answered`` (something
    answered), or ``not sent``."""
    if not rnd.get("sent"):
        return ROUND_NOT_SENT
    tried = [str(r.get("result")) for r in rnd.get("results") or [] if isinstance(r, Mapping)]
    head = rnd.get("head") if isinstance(rnd.get("head"), Mapping) else None
    head_result = str(head.get("result")) if head else None
    if any(r in (REFUSED, RESET) for r in tried) or head_result in (REFUSED, RESET):
        return ROUND_REFUSED
    connects = [r for r in tried if r in (ANSWERED, SILENT, UNREACHABLE)]
    if (connects and all(r in (SILENT, UNREACHABLE) for r in connects)) or head_result in (NO_ANSWER, SILENT,
                                                                                         UNREACHABLE):
        return ROUND_SILENT
    if ANSWERED in connects or head_result == ANSWERED:
        return ROUND_ANSWERED
    return ROUND_NOT_SENT


def round_text(rnd: Mapping[str, Any]) -> str:
    """One round in plain words: ``80/tcp silent, HEAD http://...:80/ no answer``."""
    if not rnd.get("sent"):
        return f"not sent ({rnd.get('why') or 'refused'})"
    parts = [f"{r.get('port')}/tcp {r.get('result')}" for r in rnd.get("results") or [] if isinstance(r, Mapping)]
    head = rnd.get("head") if isinstance(rnd.get("head"), Mapping) else None
    if head:
        parts.append(f"HEAD {head.get('url')} {head.get('result')}")
    return ", ".join(parts) or "nothing probed"


@dataclass
class Watchdog:
    """One action's watchdog: its rounds so far and whether they call for a stop.

    ``probe(n, ran_s)`` sends round ``n`` (the toolbox: through the gate,
    audited) and returns it as a dict with ``sent``, ``results`` and ``head``.
    Thread-safe: the local loop runs it on its own thread."""

    rules: WatchdogRules
    probe: Callable[[int, float], dict[str, Any]]
    rounds: list[dict[str, Any]] = field(default_factory=list)
    streak: int = 0
    stop_reason: str | None = None
    _next_at: float | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    @property
    def stopped(self) -> bool:
        return self.stop_reason is not None

    def record(self, rnd: dict[str, Any]) -> bool:
        """Count one round; True when it calls for a stop."""
        verdict = round_verdict(rnd)
        rnd["verdict"] = verdict
        with self._lock:
            self.rounds.append(rnd)
            if self.stop_reason is not None:
                return True
            if verdict == ROUND_ANSWERED:
                self.streak = 0
            elif verdict == ROUND_SILENT:
                self.streak += 1
            if verdict == ROUND_REFUSED:
                self.stop_reason = f"round {rnd.get('n')}: {round_text(rnd)}"
            elif verdict == ROUND_SILENT and self.streak >= self.rules.silent_rounds:
                tail = self.rounds[-self.streak:]
                self.stop_reason = (f"{self.streak} round(s) in a row without an answer: "
                                    + "; ".join(f"round {r.get('n')}: {round_text(r)}" for r in tail))
            return self.stop_reason is not None

    def one_round(self, ran_s: float) -> bool:
        """Send the next round now, after the action ran ``ran_s`` seconds; True to stop."""
        n = len(self.rounds) + 1
        try:
            rnd = dict(self.probe(n, ran_s))
        except Exception as exc:  # a probe bug is not a target failure
            rnd = {"sent": False, "why": f"probe error ({type(exc).__name__})"}
        rnd.setdefault("n", n)
        rnd.setdefault("ran_s", int(ran_s))
        return self.record(rnd)

    def tick(self, ran_s: float) -> bool:
        """For a poll loop: send a round when one is due (first at
        ``start_s``, then every ``interval_s``); True when the tool must stop."""
        if self.stopped:
            return True
        due = self.rules.start_s if self._next_at is None else self._next_at
        if ran_s < due:
            return False
        self._next_at = max(due, ran_s) + self.rules.interval_s
        return self.one_round(ran_s)

    def run_local(self, ended: Callable[[float], bool], elapsed: Callable[[], float],
                  on_stop: Callable[[], None]) -> None:
        """The loop for a local tool, on its own thread: wait ``start_s``, then
        a round every ``interval_s`` (the wait after a round is the interval
        less the time the round took) until ``ended(seconds)`` (a wait that
        returns True once the action has ended) or a stop, which calls
        ``on_stop``."""
        if ended(self.rules.start_s):
            return
        while True:
            began = elapsed()
            if self.one_round(began):
                on_stop()
                return
            spent = max(0.0, elapsed() - began)
            if ended(max(0.0, self.rules.interval_s - spent)):
                return

    def summary(self) -> dict[str, Any]:
        """What the audit log and the health event keep of the rounds."""
        with self._lock:
            return {"rounds": [dict(r) for r in self.rounds][-20:], "stop_reason": self.stop_reason,
                    "rules": {"start_s": self.rules.start_s, "interval_s": self.rules.interval_s,
                              "silent_rounds": self.rules.silent_rounds}}
