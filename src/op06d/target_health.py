# SPDX-License-Identifier: AGPL-3.0-or-later
"""Target health: the thresholds file, the signals plugins report and the
decision the toolbox takes from them.

After each action the toolbox (``op06d.tools.GatedToolbox``) asks the tool's
plugin for its ``health_signals(findings)``: facts about the target, read from
the result the tool already produced (no process, network or file use). This
module turns them, per pinned address, into hard and soft signals by the
thresholds in ``target_health.json`` (versioned; its SHA-256 is recorded; the
run refuses to start when it cannot be loaded), tightened by the engagement's
``target_health`` block. The toolbox decides what follows (a confirmation
probe, suspect, degraded and quarantined); this module holds no state.

Signals a plugin reports (dicts; anything malformed is dropped):

* ``{"kind": "port", "port": int, "state": "open" | "refused" | "reset" | "silent"
  | "no_answer", "detail": str, "address": str (optional)}``: what the tool saw
  on one TCP port. ``no_answer``: a timeout that does not say whether the
  connection was made (a dead host and a service that accepts the connection
  but never answers read the same).
* ``{"kind": "host_unresponsive", "detail": str, "address": str (optional)}``:
  the tool reports the host unresponsive (nmap: host down; nuclei: its
  max-host-error skip).
* ``{"kind": "connection_failed", "detail": str}``: the tool failed with a
  connection error (refused, reset, unreachable, connect timeout).
* ``{"kind": "timeout", "detail": str}``: the tool did not finish within its
  own run timeout (not the action's deadline, not an operator stop).
* ``{"kind": "watchdog", "detail": str}``: the watchdog (``op06d.watchdog``)
  stopped the action because the address stopped answering its rounds. Only
  the toolbox reports it, never a plugin.
* ``{"kind": "requests", "sent": int, "errors": int, "planned": int | None,
  "stopped_at_time_limit": bool, "paced": bool}``: the requests the tool sent
  and how many failed; ``planned`` and ``stopped_at_time_limit`` when the tool
  has its own time limit (ffuf's -maxtime, not the action's deadline);
  ``paced`` when it sends at the engagement's max_rps, so its achieved rate
  means something.

A signal without ``address`` is about the address the action scanned.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Iterable, Mapping

DEFAULT_TARGET_HEALTH_PATH = os.path.join(os.path.dirname(__file__), "target_health.json")
_REFUSAL = "refusing to run without target health detection"

# Address states. An address the run has no record of is healthy.
HEALTHY = "healthy"
SUSPECT = "suspect"
DEGRADED = "degraded"

HARD = "hard"
SOFT = "soft"

# The refusal code of an action against a quarantined address (deny: target_degraded: ...).
TARGET_DEGRADED = "target_degraded"
# The termination, and run status, of a run in which every in-scope address was quarantined.
TARGETS_DEGRADED = "targets_degraded"

# The confirmation probe: one TCP connect to each port this run saw open on the
# address, at most PROBE_MAX_PORTS of them, one try each.
PROBE_MAX_PORTS = 5
PROBE_TIMEOUT_S = 5.0
PROBE_ANSWERED = "answered"

# Signal kinds a plugin reports.
KIND_PORT = "port"
KIND_HOST = "host_unresponsive"
KIND_CONNECTION = "connection_failed"
KIND_REQUESTS = "requests"
KIND_TIMEOUT = "timeout"
KIND_WATCHDOG = "watchdog"
NO_ANSWER = "no_answer"
PORT_STATES = ("open", "refused", "reset", "silent", NO_ANSWER)

# What the toolbox found, by code.
PORT_LOST = "port_lost"
PORT_NO_ANSWER = "port_no_answer"
TOOL_TIMEOUT = "tool_timeout"
WATCHDOG_STOP = "watchdog_stop"
# The status of an action the watchdog stopped.
TARGET_UNRESPONSIVE = "target_unresponsive"
HOST_UNRESPONSIVE = "host_unresponsive"
CONNECTION_FAILED = "connection_failed"
ALL_REQUESTS_FAILED = "all_requests_failed"
REQUEST_ERRORS = "request_errors"
TIME_LIMIT = "time_limit"
REQUEST_RATE = "request_rate"

# name -> (type, which way is stricter, lowest, highest). "lower": a lower value
# detects sooner; "higher": a higher value does.
THRESHOLDS: Mapping[str, tuple[type, str, float, float]] = MappingProxyType({
    "request_error_ratio": (float, "lower", 0.0, 1.0),
    "request_errors_min": (int, "lower", 1, 1_000_000),
    "time_limit_sent_ratio": (float, "higher", 0.0, 1.0),
    "request_rate_ratio": (float, "higher", 0.0, 1.0),
    "request_rate_min_seconds": (int, "lower", 1, 86_400),
    "connection_failures_min_requests": (int, "lower", 1, 1_000_000),
    "watchdog_start_seconds": (int, "lower", 10, 3_600),
    "watchdog_interval_seconds": (int, "lower", 5, 600),
    "watchdog_silent_rounds": (int, "lower", 1, 10),
})
_TOP_KEYS = frozenset({"description", "version", "thresholds"})
MAX_DETAIL_CHARS = 300


class TargetHealthError(Exception):
    """The target health thresholds could not be loaded, or the engagement
    would loosen them."""


def threshold_problem(name: str, value: object) -> str | None:
    """Why ``value`` is not a usable value for threshold ``name``, or None."""
    spec = THRESHOLDS.get(name)
    if spec is None:
        return f"unknown threshold {name!r} (known: {', '.join(sorted(THRESHOLDS))})"
    kind, _, low, high = spec
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return f"{name} must be a number"
    if kind is int and not isinstance(value, int):
        return f"{name} must be a whole number"
    if kind is float:
        if not low < value <= high:
            return f"{name} must be greater than {low:g} and at most {high:g}"
    elif not low <= value <= high:
        return f"{name} must be from {low:g} to {high:g}"
    return None


def looser(name: str, value: float, base: float) -> bool:
    """Whether ``value`` would detect later than ``base`` for threshold ``name``."""
    direction = THRESHOLDS[name][1]
    return value > base if direction == "lower" else value < base


@dataclass(frozen=True)
class HealthRules:
    """The thresholds a run uses: the file's, with the engagement's stricter
    values (``tightened``) over them."""

    version: str
    sha256: str
    file: str
    thresholds: Mapping[str, float]
    engagement: Mapping[str, float] = field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self) -> None:
        object.__setattr__(self, "thresholds", MappingProxyType(dict(self.thresholds)))
        object.__setattr__(self, "engagement", MappingProxyType(dict(self.engagement)))

    def __getitem__(self, name: str) -> float:
        return self.thresholds[name]

    def tightened(self, overrides: Mapping[str, Any] | None) -> HealthRules:
        """These rules with the engagement's values in place of the file's.
        Raises ``TargetHealthError`` for a value that would loosen one."""
        given = {k: v for k, v in dict(overrides or {}).items() if v is not None}
        for name, value in given.items():
            problem = threshold_problem(name, value)
            if problem:
                raise TargetHealthError(f"target_health: {problem}")
            if looser(name, value, self.thresholds[name]):
                raise TargetHealthError(
                    f"target_health.{name}: {loosening_text(name, value, self.thresholds[name], self.file)}")
        return HealthRules(self.version, self.sha256, self.file, {**self.thresholds, **given}, given)

    def as_dict(self) -> dict[str, Any]:
        """What the audit log, the store and the report record of them."""
        out: dict[str, Any] = {"file": self.file, "version": self.version, "sha256": self.sha256,
                               "thresholds": dict(self.thresholds)}
        if self.engagement:
            out["engagement"] = dict(self.engagement)
        return out


def loosening_text(name: str, value: float, base: float, file: str) -> str:
    stricter = "lower" if THRESHOLDS[name][1] == "lower" else "higher"
    return (f"{value:g} would loosen the {file} value {base:g}; an engagement may only make a threshold "
            f"stricter (for {name}, {stricter})")


def load_target_health(path: str = DEFAULT_TARGET_HEALTH_PATH) -> HealthRules:
    """Read and check the thresholds file: exactly ``description``, a
    ``version`` string and ``thresholds`` holding every known threshold with a
    usable value. Raises ``TargetHealthError`` when it is missing, unreadable,
    not JSON or not that shape."""
    try:
        with open(path, "rb") as f:
            raw = f.read()
        data = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError) as exc:
        raise TargetHealthError(f"could not read the target health thresholds {path!r}: {exc}; {_REFUSAL}") from None
    try:
        return _rules(data, hashlib.sha256(raw).hexdigest(), os.path.basename(path))
    except TargetHealthError as exc:
        raise TargetHealthError(f"the target health thresholds {path!r} are invalid: {exc}; {_REFUSAL}") from None


def _rules(data: Any, sha256: str, file: str) -> HealthRules:
    if not isinstance(data, dict):
        raise TargetHealthError("the file is not a JSON object")
    if set(data) != _TOP_KEYS:
        raise TargetHealthError(f"expected exactly the keys {sorted(_TOP_KEYS)}, found {sorted(data)}")
    if not isinstance(data["description"], str) or not data["description"].strip():
        raise TargetHealthError("'description' must be a non-empty string")
    if not isinstance(data["version"], str) or not data["version"].strip():
        raise TargetHealthError("'version' must be a non-empty string")
    values = data["thresholds"]
    if not isinstance(values, dict) or set(values) != set(THRESHOLDS):
        found = sorted(values) if isinstance(values, dict) else type(values).__name__
        raise TargetHealthError(f"'thresholds' must hold exactly {sorted(THRESHOLDS)}, found {found}")
    for name, value in values.items():
        problem = threshold_problem(name, value)
        if problem:
            raise TargetHealthError(problem)
    return HealthRules(data["version"].strip(), sha256, file, values)


# --- reading what a tool reported ------------------------------------------------------

_REFUSED_RE = re.compile(r"connection refused|actively refused", re.I)
_RESET_RE = re.compile(r"connection reset|reset by peer|forcibly closed", re.I)
# A reset after the connection was made (a service that drops a request it does
# not understand) is no port state: only a reset while connecting counts.
_AFTER_CONNECT_RE = re.compile(r"\b(read|write|recv|send)(:|\s+tcp)", re.I)
_SILENT_RE = re.compile(
    r"no route to host|host is unreachable|network is unreachable|host unreachable"
    r"|dial tcp[^\n]*i/o timeout|connect: connection timed out|connection timed out"
    r"|connect timeout|timed out while connecting", re.I)
# A timeout that names no connection step: httpx reports "context deadline
# exceeded" both for an address that no longer answers at all and for a port
# that accepts the connection and never answers.
_NO_ANSWER_RE = re.compile(r"deadline exceeded|i/o timeout|timed out|timeout", re.I)


def connection_state(text: object) -> str | None:
    """The TCP state a tool's connection error names: ``refused``, ``reset``
    or ``silent`` (no route, unreachable, connect timeout); None when the text
    names none (a read timeout or reset after the connection was made, a
    malformed response or anything else is no port state)."""
    if not isinstance(text, str) or not text:
        return None
    if _REFUSED_RE.search(text):
        return "refused"
    if _RESET_RE.search(text):
        return None if _AFTER_CONNECT_RE.search(text) else "reset"
    if _SILENT_RE.search(text):
        return "silent"
    return None


def failed_connection(findings: object) -> list[dict[str, Any]]:
    """For a tool's error result (``{"status": "error", "error": {"code",
    "message"}}``) whose message names a connection error: one
    ``connection_failed`` signal; else none. A stop at the action's deadline
    or by the operator is never one."""
    if not isinstance(findings, Mapping) or findings.get("status") != "error":
        return []
    error = findings.get("error")
    if not isinstance(error, Mapping) or error.get("code") in ("deadline_reached", "interrupted",
                                                                 TARGET_UNRESPONSIVE):
        return []
    message = error.get("message")
    return [{"kind": KIND_CONNECTION, "detail": _clip(message)}] if connection_state(message) else []


def no_answer(text: object) -> bool:
    """Whether a tool's error is a timeout that names no connection state
    (``connection_state`` is None): the target may be gone, or the service
    may have taken the connection and never answered."""
    return isinstance(text, str) and connection_state(text) is None and bool(_NO_ANSWER_RE.search(text))


def timed_out(findings: object) -> list[dict[str, Any]]:
    """For a tool's error result with code ``timeout`` (its own run timeout,
    not ``deadline_reached`` or ``interrupted``): one ``timeout`` signal; else
    none."""
    if not isinstance(findings, Mapping) or findings.get("status") != "error":
        return []
    error = findings.get("error")
    if not isinstance(error, Mapping) or error.get("code") != "timeout":
        return []
    return [{"kind": KIND_TIMEOUT, "detail": _clip(error.get("message"))}]


def _clip(value: object, limit: int = MAX_DETAIL_CHARS) -> str:
    text = " ".join(str(value).split()) if value is not None else ""
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _count(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def checked_signals(raw: object) -> list[dict[str, Any]]:
    """A plugin's signals, checked: each a dict of a known kind with usable
    values; anything else is dropped, and so is the ``watchdog`` kind, which
    only the toolbox reports. At most 1000."""
    out: list[dict[str, Any]] = []
    if not isinstance(raw, (list, tuple)):
        return out
    for s in list(raw)[:1000]:
        if not isinstance(s, Mapping):
            continue
        kind = s.get("kind")
        address = s.get("address")
        entry: dict[str, Any] = {"kind": kind}
        if address is not None:
            if not isinstance(address, str) or not address or len(address) > 64:
                continue
            entry["address"] = address
        if kind == KIND_PORT:
            port = _count(s.get("port"))
            if port is None or not 1 <= port <= 65535 or s.get("state") not in PORT_STATES:
                continue
            entry.update(port=port, state=s["state"], detail=_clip(s.get("detail")))
        elif kind in (KIND_HOST, KIND_CONNECTION, KIND_TIMEOUT):
            entry["detail"] = _clip(s.get("detail"))
        elif kind == KIND_REQUESTS:
            sent, errors = _count(s.get("sent")), _count(s.get("errors"))
            planned = s.get("planned")
            if sent is None or errors is None or (planned is not None and _count(planned) is None):
                continue
            entry.update(sent=sent, errors=errors, planned=planned,
                         stopped_at_time_limit=s.get("stopped_at_time_limit") is True,
                         paced=s.get("paced") is True)
        else:
            continue
        out.append(entry)
    return out


def by_address(signals: Iterable[Mapping[str, Any]], default: str | None) -> dict[str, list[Mapping[str, Any]]]:
    """The signals per address; one without an address is about ``default``
    (dropped when that is None: a range the action scanned)."""
    out: dict[str, list[Mapping[str, Any]]] = {}
    for s in signals:
        address = s.get("address") or default
        if address:
            out.setdefault(str(address), []).append(s)
    return out


@dataclass(frozen=True)
class Signal:
    """One thing the toolbox found: hard or soft, its code and plain words."""

    level: str
    code: str
    text: str

    def as_dict(self) -> dict[str, str]:
        return {"level": self.level, "code": self.code, "text": self.text}


def _pct(part: float, whole: float) -> str:
    return f"{100.0 * part / whole:.1f}%" if whole else "n/a"


def assess(
    signals: Iterable[Mapping[str, Any]],
    *,
    tool: str,
    seen_open: frozenset[int],
    seen_alive: bool,
    max_rps: int,
    seconds: float,
    rules: HealthRules,
) -> list[Signal]:
    """The hard and soft signals in one address's ``signals`` (from ``tool``),
    given the TCP ports this run saw open there before (``seen_open``) and
    whether it saw the address answer at all (``seen_alive``). Nothing counts
    for an address the run never saw answer: a target down from the start has
    not degraded. ``seconds`` is how long the action ran."""
    if not seen_alive:
        return []
    found: list[Signal] = []
    for s in signals:
        kind = s.get("kind")
        if kind == KIND_PORT:
            if s["state"] != "open" and s["port"] in seen_open:
                detail = f" ({s['detail']})" if s.get("detail") else ""
                if s["state"] == NO_ANSWER:
                    found.append(Signal(SOFT, PORT_NO_ANSWER, f"port {s['port']}/tcp, open earlier in this run, "
                                                              f"sent {tool} no answer before its timeout{detail}"))
                else:
                    found.append(Signal(HARD, PORT_LOST, f"port {s['port']}/tcp, open earlier in this run, is now "
                                                         f"{s['state']}{detail}"))
        elif kind == KIND_HOST:
            found.append(Signal(HARD, HOST_UNRESPONSIVE, f"{tool} reports the host unresponsive"
                                + (f" ({s['detail']})" if s.get("detail") else "")))
        elif kind == KIND_CONNECTION:
            found.append(Signal(HARD, CONNECTION_FAILED, f"{tool} failed with a connection error"
                                + (f" ({s['detail']})" if s.get("detail") else "")))
        elif kind == KIND_WATCHDOG:
            found.append(Signal(HARD, WATCHDOG_STOP, f"the watchdog stopped {tool}"
                                + (f" ({s['detail']})" if s.get("detail") else "")))
        elif kind == KIND_TIMEOUT:
            found.append(Signal(SOFT, TOOL_TIMEOUT, f"{tool} did not finish within its time limit"
                                + (f" ({s['detail']})" if s.get("detail") else "")))
        elif kind == KIND_REQUESTS:
            found += _request_signals(s, tool=tool, max_rps=max_rps, seconds=seconds, rules=rules)
    return found


def _request_signals(s: Mapping[str, Any], *, tool: str, max_rps: int, seconds: float,
                     rules: HealthRules) -> list[Signal]:
    sent, errors, planned = s["sent"], s["errors"], s.get("planned")
    if sent >= rules["connection_failures_min_requests"] and errors >= sent:
        return [Signal(HARD, ALL_REQUESTS_FAILED, f"every one of the {sent} requests {tool} sent failed")]
    out: list[Signal] = []
    ratio, minimum = rules["request_error_ratio"], rules["request_errors_min"]
    if sent and errors >= minimum and errors >= ratio * sent:
        out.append(Signal(SOFT, REQUEST_ERRORS, f"{errors} of the {sent} requests {tool} sent failed "
                          f"({_pct(errors, sent)}; threshold {ratio * 100:g}% and at least {minimum:g})"))
    share = rules["time_limit_sent_ratio"]
    if s.get("stopped_at_time_limit") and planned and sent < share * planned:
        out.append(Signal(SOFT, TIME_LIMIT, f"{tool} stopped at its time limit with {sent} of {planned} planned "
                          f"requests sent ({_pct(sent, planned)}; threshold {share * 100:g}%)"))
    least, wanted = rules["request_rate_min_seconds"], rules["request_rate_ratio"]
    if s.get("paced") and seconds >= least and max_rps > 0:
        rate = sent / seconds
        if rate < wanted * max_rps:
            out.append(Signal(SOFT, REQUEST_RATE, f"{tool} achieved {rate:.1f} requests/s over {seconds:.0f}s, "
                              f"under {wanted * 100:g}% of max_rps {max_rps} ({wanted * max_rps:g}/s)"))
    return out


def signals_text(signals: Iterable[Signal | Mapping[str, Any]]) -> str:
    """The signals in one line: their texts, joined."""
    texts = [s.text if isinstance(s, Signal) else str(s.get("text", "")) for s in signals]
    return "; ".join(t for t in texts if t)


def probe_text(probe: Mapping[str, Any] | None) -> str:
    """The confirmation probe in plain words."""
    if not probe:
        return "no probe"
    if not probe.get("sent"):
        return f"probe not sent ({probe.get('why') or 'refused'})"
    results = probe.get("results") or []
    parts = [f"{r.get('port')}/tcp {r.get('result')}" for r in results if isinstance(r, Mapping)]
    return "probe: " + (", ".join(parts) if parts else "no port probed")
