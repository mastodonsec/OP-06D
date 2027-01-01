# SPDX-License-Identifier: AGPL-3.0-or-later
"""The live activity stream: one time-stamped console line per run event.

**Where it comes from.** ``ActivityStream.on_audit`` is an observer on the
audit write path (``AuditLog.add_observer``): it is called with each entry
after the entry is durably written, so every line that describes a run event
is built from an audit entry, carries that entry's ``ts`` and ``seq``, and the
stream cannot show anything the audit log does not have. Lines with no audit
event behind them are console-only and say so (``source: "console"`` in JSONL):

* the run start's extra context (engagement, planner, window end, limits),
  enriching the ``run_started`` entry;
* the plan line;
* the run brief (the preview ``op06d run`` shows before the first action);
  in ``text`` mode its lines are printed as they are, without time or kind;
* a problem with the control folder (``op06d.control``), said once;
* an approval request (before the prompt; the answer is the ``approval`` entry);
* an action start (step label, tool, selection, target and pinned IP, risk);
* a heartbeat every ``heartbeat_s`` while a tool process runs (for a
  long-running remote tool it carries the last ``scan_progress`` entry's
  state and percent);
* the finding counts on an action's end line (the line itself is the
  ``action_executed`` entry);
* the report paths.

**Safety.** Lines use only the audit entries' fields (already redacted and
scrubbed) and the toolbox's redacted parameters. Every string goes through
``clean``: terminal escape sequences and control, format and separator
characters are removed, whitespace collapsed, and the result truncated.

**Output.** ``text`` mode: ``HH:MM:SSZ  kind     text``, colour only when
the output is a terminal and ``NO_COLOR`` is unset, never cursor movement.
``jsonl`` mode: the same events as one JSON object per line. A stream failure
never fails the run.
"""

from __future__ import annotations

import io
import json
import os
import re
import threading
import unicodedata
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Iterator, Mapping, Sequence, TextIO

from op06d.audit import AuditEntry, stopped_by
from op06d.redaction import scrub_text
from op06d.target_health import probe_text

__all__ = ["ANSWER_CHARS", "clip_answer", "say_answer", "MODES", "ActivityEvent", "ActivityStream", "audit_events", "clean", "format_line", "paint", "use_colour"]

MODES = ("text", "jsonl")
HEARTBEAT_S = 60.0
FIELD_CHARS = 160
KIND_WIDTH = 8

# CSI, OSC, DCS/SOS/PM/APC strings, two-byte ESC sequences, and 8-bit CSI.
_ESCAPES = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?"
    r"|\x1b[PX^_][^\x1b]*(?:\x1b\\)?"
    r"|\x1b[@-Z\\-_]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
)
_SPACE = re.compile(r"\s+")


def clean(value: object, limit: int = FIELD_CHARS) -> str:
    """Printable, single-line, bounded text from anything a target or a model wrote."""
    text = _ESCAPES.sub("", "" if value is None else str(value))
    out = []
    for ch in text:
        cat = unicodedata.category(ch)
        if ch in "\t\n\r" or cat in ("Zl", "Zp"):
            out.append(" ")
        elif cat[0] == "C":  # Cc controls (incl. ESC and C1), Cf format (bidi, zero width), Co, Cs, Cn
            continue
        else:
            out.append(ch)
    text = _SPACE.sub(" ", "".join(out)).strip()
    return text if len(text) <= limit else text[: max(limit - 3, 1)] + "..."


ANSWER_CHARS = 40  # an operator's answer as shown and recorded


def clip_answer(text: str) -> str:
    """An operator's answer as it may be shown or recorded: printable, one line,
    secrets redacted, at most ``ANSWER_CHARS`` characters."""
    return clean(scrub_text(text), ANSWER_CHARS)


def say_answer(text: str | None) -> str:
    """`` (answer: "...")`` for an answer that was read, ``""`` for none."""
    if text is None:
        return ""
    return f" (answer: {json.dumps(clip_answer(text), ensure_ascii=False)})"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _parse_ts(ts: str) -> datetime:
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return _utcnow()


def _duration(seconds: float) -> str:
    seconds = max(int(round(seconds)), 0)
    if seconds < 60:
        return f"{seconds}s"
    m, s = divmod(seconds, 60)
    if m < 60:
        return f"{m}m{s:02d}s" if s else f"{m}m"
    h, m = divmod(m, 60)
    return f"{h}h{m:02d}m"


def _target(audit_target: str | None) -> str:
    """The audit stores ``repr(target)``; show the plain string."""
    if not audit_target:
        return ""
    t = audit_target
    if len(t) >= 2 and t[0] == t[-1] and t[0] in "'\"":
        t = t[1:-1]
    return clean(t, 100)


def _params(params: object) -> str:
    if not isinstance(params, dict) or not params:
        return ""
    parts = []
    for k, v in params.items():
        if isinstance(v, (list, tuple)):
            v = ",".join(str(x) for x in v)
        parts.append(f"{k}={v}")
    return clean(" ".join(parts), 100)


def _needs(reasons: object) -> str:
    """Why an action needs approval, as ``(needs approval: 65535 ports > 1000)``."""
    if not isinstance(reasons, (list, tuple)) or not reasons:
        return ""
    return f"(needs approval: {clean('; '.join(str(r) for r in reasons), 160)})"


def format_line(ts: datetime, kind: str, text: str) -> str:
    return f"{ts.astimezone(timezone.utc):%H:%M:%S}Z  {kind:<{KIND_WIDTH}} {text}"


# Bright + bold SGR for the kind column: readable on dark terminal themes, one
# colour per line type. Info lines (run, dns, scope, plan, planner, end, report)
# have none.
_COLOURS = {
    "blue": "1;94",     # gate allowed
    "yellow": "1;93",   # start
    "green": "1;92",    # done
    "cyan": "1;96",     # propose
    "magenta": "1;95",  # approval request/answer, rate limited, invalid reply, repeat refused, flag
    "red": "1;91",      # denied, error, stop, planner error
    "dim": "2",         # running heartbeat
}


def use_colour(isatty: Callable[[], bool], environ: Mapping[str, str] | None = None) -> bool:
    """Colour only on a terminal, and never when ``NO_COLOR`` is set."""
    env = os.environ if environ is None else environ
    try:
        return bool(isatty()) and not env.get("NO_COLOR")
    except Exception:
        return False


def paint(kind: str, colour: str | None) -> str:
    """The kind column, padded, wrapped in its colour's SGR codes."""
    padded = f"{kind:<{KIND_WIDTH}}"
    return f"\x1b[{_COLOURS[colour]}m{padded}\x1b[0m" if colour else padded


@dataclass
class ActivityEvent:
    ts: datetime
    kind: str
    text: str
    source: str  # "audit" or "console"
    audit_seq: int | None = None
    audit_event: str | None = None
    outcome: str | None = None
    fields: dict[str, Any] = field(default_factory=dict)
    colour: str | None = None

    def as_json(self) -> dict[str, Any]:
        return {
            "ts": self.ts.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "kind": self.kind, "source": self.source, "audit_seq": self.audit_seq,
            "audit_event": self.audit_event, "outcome": self.outcome, "text": self.text, **self.fields,
        }


class ActivityStream:
    def __init__(
        self, out: TextIO, *, mode: str = "text", colour: bool | None = None,
        heartbeat_s: float = HEARTBEAT_S, clock: Callable[[], datetime] = _utcnow,
        environ: dict[str, str] | None = None,
    ) -> None:
        if mode not in MODES:
            raise ValueError(f"activity mode must be one of {MODES}")
        self.out = out
        self.mode = mode
        if colour is None:
            colour = use_colour(out.isatty, environ)
        self.colour = colour and mode == "text"
        self.heartbeat_s = heartbeat_s
        self._clock = clock
        self._lock = threading.RLock()
        self._paused = 0
        self._held: list[ActivityEvent] = []
        self._total: int | None = None
        self.run_info: dict[str, Any] = {}
        self._starts: dict[int, tuple[datetime, str, str]] = {}  # iteration -> (start, tool, label)
        self._executed: dict[int, AuditEntry] = {}
        self._beat_stop: threading.Event | None = None
        self._progress = ""  # the running remote scan's last state and percent, for the heartbeat
        self.events: list[ActivityEvent] = []  # everything emitted, for tests

    # -- output -----------------------------------------------------------------------
    def _emit(self, event: ActivityEvent) -> None:
        try:
            with self._lock:
                if self._paused:
                    self._held.append(event)
                    return
                self._write(event)
        except Exception:
            pass  # the console must never fail the run

    def _write(self, event: ActivityEvent) -> None:
        self.events.append(event)
        if self.mode == "jsonl":
            line = json.dumps(event.as_json(), default=str, ensure_ascii=True)
        elif event.kind == "brief" and event.source == "console":
            line = event.text  # the run brief reads as op06d plan prints it
        else:
            kind = event.kind
            if self.colour and event.colour:
                kind = paint(kind, event.colour)
            line = format_line(event.ts, kind, event.text)
        try:
            self.out.write(line + "\n")
        except UnicodeEncodeError:
            self.out.write(line.encode("ascii", "replace").decode("ascii") + "\n")
        self.out.flush()

    def _console(self, kind: str, text: str, *, outcome: str | None = None, colour: str | None = None,
                 **fields: Any) -> None:
        self._emit(ActivityEvent(self._clock(), kind, text, "console", outcome=outcome, colour=colour,
                                 fields=fields))

    @contextmanager
    def prompting(self) -> Iterator[None]:
        """Hold every line while an approval prompt waits for input."""
        with self._lock:
            self._paused += 1
        try:
            yield
        finally:
            with self._lock:
                self._paused -= 1
                if not self._paused:
                    held, self._held = self._held, []
                    for event in held:
                        try:
                            self._write(event)
                        except Exception:
                            pass

    # -- labels ---------------------------------------------------------------------------
    def set_total(self, total: int) -> None:
        self._total = total

    def _label(self, iteration: object) -> str:
        if not isinstance(iteration, int):
            return ""
        return f"[{iteration}/{self._total}]" if self._total else f"step {iteration}"

    # -- console-only events -------------------------------------------------------------
    def plan(self, text: str) -> None:
        text = clean(text)
        self._console("plan", text[len("plan: "):] if text.startswith("plan: ") else text)

    def control(self, text: str) -> None:
        """A message about the run's control folder (``op06d.control``)."""
        self._console("control", clean(text, 400), outcome="warning", colour="red")

    def brief(self, lines: Sequence[str]) -> None:
        """The run brief's lines (``op06d.preflight.render_preflight``)."""
        for n, line in enumerate(lines, start=1):
            self._console("brief", clean(line, 2000), line_no=n)

    def approval_requested(self, *, iteration: int, tool: str, target: str, parameters: dict,
                           risk: str, reason: str, needs: Sequence[str] = ()) -> None:
        why = clean(scrub_text(reason or ""), 120)
        asked = _needs(needs)
        self._console(
            "approve",
            f"{self._label(iteration)} {clean(tool, 40)} {clean(target, 100)} {_params(parameters)} "
            f"risk={risk}{' ' + asked if asked else ''}{': ' + why if why else ''} - waiting for the operator",
            outcome="requested", colour="magenta", iteration=iteration, tool=clean(tool, 40),
            target=clean(target, 100), risk=risk, approval=[clean(n, 200) for n in needs],
        )

    def action_started(self, *, iteration: int, tool: str, target: str, parameters: dict,
                       scan_ip: str | None, risk: str, inputs: str = "") -> None:
        """``inputs``: what the action takes from the run itself (the open
        ports it probes), shown with its parameters."""
        label = self._label(iteration)
        tool, target = clean(tool, 40), clean(target, 100)
        pinned = f" ({clean(scan_ip, 45)})" if scan_ip and scan_ip != target else ""
        now = self._clock()
        self._starts[iteration] = (now, tool, label)
        selection = " ".join(x for x in (_params(parameters), clean(inputs, 300)) if x) or "defaults"
        self._emit(ActivityEvent(
            now, "start", f"{label} {tool} {target}{pinned} {selection} risk={risk}",
            "console", outcome="started", colour="yellow",
            fields={"iteration": iteration, "tool": tool, "target": target, "scan_ip": scan_ip, "risk": risk},
        ))
        self._start_heartbeat(now, tool, label)

    def action_recorded(self, *, iteration: int, outcome: str, status: str | None,
                        severity_counts: dict[str, int] | None) -> None:
        """An executed action's end line: the ``action_executed`` entry plus the
        normalizer's finding counts (console-only)."""
        entry = self._executed.pop(iteration, None)
        started = self._starts.pop(iteration, None)
        self._stop_heartbeat()
        ts = _parse_ts(entry.ts) if entry else self._clock()
        tool = clean(entry.tool, 40) if entry and entry.tool else (started[1] if started else "")
        label = self._label(iteration)
        took = f" {_duration((ts - started[0]).total_seconds())}" if started else ""
        code = clean(status or "", 40)
        if outcome == "executed":
            counts = ", ".join(f"{k}={v}" for k, v in (severity_counts or {}).items() if v)
            text = f"{label} {tool} {code}{took} findings: {counts or 'none'}"
            kind, colour = "done", "green"
        else:
            text = f"{label} {tool} {code}{took}"
            kind, colour = "error", "red"
        self._emit(ActivityEvent(
            ts, kind, text, "audit" if entry else "console", audit_seq=entry.seq if entry else None,
            audit_event=entry.event if entry else None, outcome=outcome, colour=colour,
            fields={"iteration": iteration, "tool": tool, "status": code,
                    "severity_counts": dict(severity_counts or {})},
        ))

    def report_written(self, html: object, pdf: object = None) -> None:
        self._console("report", f"html {clean(html, 200)}", path=str(html), format="html")
        if pdf:
            self._console("report", f"pdf {clean(pdf, 200)}", path=str(pdf), format="pdf")

    # -- heartbeat -------------------------------------------------------------------------
    def _start_heartbeat(self, started: datetime, tool: str, label: str) -> None:
        self._stop_heartbeat()
        stop = threading.Event()
        self._beat_stop = stop

        self._progress = ""

        def beat() -> None:
            while not stop.wait(self.heartbeat_s):
                with self._lock:
                    if self._paused or stop.is_set():
                        continue
                self._emit(self.running_event(started, tool, label))

        threading.Thread(target=beat, name="op06d-heartbeat", daemon=True).start()

    def running_event(self, started: datetime, tool: str, label: str) -> ActivityEvent:
        """A heartbeat line: how long the tool has run, and a remote scan's last progress."""
        now = self._clock()
        progress = f"; {self._progress}" if self._progress else ""
        return ActivityEvent(
            now, "running", f"{label} {tool} still running ({_duration((now - started).total_seconds())}{progress})",
            "console", outcome="running", colour="dim",
        )

    def _stop_heartbeat(self) -> None:
        if self._beat_stop is not None:
            self._beat_stop.set()
            self._beat_stop = None

    def close(self) -> None:
        self._stop_heartbeat()
        for iteration in list(self._executed):
            self.action_recorded(iteration=iteration, outcome="executed",
                                 status=None, severity_counts=None)

    # -- the audit observer ------------------------------------------------------------------
    def on_audit(self, e: AuditEntry) -> None:
        try:
            self._on_audit(e)
        except Exception:
            pass

    def _audit(self, e: AuditEntry, kind: str, text: str, *, outcome: str | None = None,
               colour: str | None = None, **fields: Any) -> None:
        self._emit(ActivityEvent(_parse_ts(e.ts), kind, text, "audit", audit_seq=e.seq,
                                 audit_event=e.event, outcome=outcome, colour=colour, fields=fields))

    def _on_audit(self, e: AuditEntry) -> None:
        p = e.parameters or {}
        it = p.get("iteration")
        label = self._label(it)
        tool = clean(e.tool or "", 40)
        target = _target(e.target)
        reason = clean(e.reason or "", FIELD_CHARS)
        ev = e.event
        common = {"iteration": it, "tool": tool or None, "target": target or None}

        if ev == "run_started":
            info = self.run_info
            parts = [clean(p.get("run_id"), 40), f"engagement={clean(info.get('engagement', ''), 64)}",
                     f"planner={clean(p.get('planner'), 10)}"]
            if info.get("model"):
                parts.append(f"model={clean(info.get('provider'), 260)}/{clean(info.get('model'), 60)}")
            if info.get("window_end"):
                parts.append(f"window-end={clean(info['window_end'], 40)}")
            if info.get("limits"):
                parts.append(_params(info["limits"]))
            self._audit(e, "run", " ".join(parts), run_id=p.get("run_id"), planner=p.get("planner"))
        elif ev == "address_group":
            notice = clean(e.reason or "", 240)
            self._audit(e, "scope", notice[len("scope: "):] if notice.startswith("scope: ") else notice,
                        address=target)
        elif ev == "dns_pinned":
            ips = ", ".join(clean(ip, 45) for ip in p.get("resolved_ips") or [])
            self._audit(e, "dns", f"{target} pinned to {ips}", **common)
        elif ev == "planner_config":
            parts = [f"{clean(p.get('provider'), 260)}/{clean(p.get('model'), 60)}"]
            for key, name in (("profile", "profile"), ("endpoint_class", "endpoint"), ("endpoint", "host"),
                              ("format", "format"), ("context_tokens", "context")):
                if p.get(key) is not None:
                    parts.append(f"{name}={clean(p[key], 260)}")
            self._audit(e, "planner", " ".join(parts), provider=p.get("provider"), model=p.get("model"))
        elif ev == "iteration":
            if reason.startswith("planned"):
                why = reason.split(":", 1)[1].strip() if ":" in reason else ""
                self._audit(e, "propose", f"{label} {tool} {target} {_params(p.get('params'))}"
                            + (f" - {why}" if why else ""), outcome="proposed", colour="cyan", **common)
            elif reason.startswith("invalid planner reply"):
                self._audit(e, "invalid", f"{label} {reason}", outcome="invalid_reply", colour="magenta", **common)
            elif reason.startswith("repeat of a refused"):
                self._audit(e, "repeat", f"{label} {reason}", outcome="repeat_refused", colour="magenta", **common)
            elif reason == "planner reports objective met":
                self._audit(e, "planner", f"{label} objective met", outcome="objective_met", **common)
            else:
                self._audit(e, "planner", f"{label} {reason}", outcome="planner_error", colour="red", **common)
        elif ev == "gate_decision" and p.get("probe"):
            ports = ",".join(clean(x, 6) for x in p.get("ports") or [])
            what = f"confirmation probe of {clean(p.get('address'), 64)} (tcp connect to {ports or 'no port'})"
            if e.allowed:
                self._audit(e, "probe", f"{label} allowed {what}", outcome="allowed", colour="blue", **common)
            else:
                why = reason[6:] if reason.startswith("deny: ") else reason
                self._audit(e, "probe", f"{label} DENIED {what}: {why}", outcome="denied", colour="red", **common)
        elif ev == "gate_decision" and p.get("watchdog"):
            pass  # a watchdog round's gate decision: a round that failed has its own line
        elif ev == "watchdog_round":
            if p.get("verdict") in ("refused", "silent"):
                address = clean(p.get("address"), 64)
                ran = p.get("ran_s") if isinstance(p.get("ran_s"), int) else 0
                self._audit(e, "probe", f"{label} watchdog round {clean(p.get('round'), 6)} of {address} "
                            f"({tool} running {_duration(ran)}): {reason}", outcome=str(p.get("verdict")),
                            colour="red", address=address or None, **common)
        elif ev == "watchdog_stop":
            pass  # the target_degraded line that follows names the watchdog and its rounds
        elif ev in ("target_degraded", "target_suspect"):
            address = clean(p.get("address"), 64)
            named = f"{address} ({target})" if target and target != address else address
            signals = [x for x in p.get("signals") or [] if isinstance(x, dict)]
            said = clean("; ".join(str(x.get("text")) for x in signals), 600)
            probe = p.get("probe") if isinstance(p.get("probe"), dict) else None
            tried = clean(probe_text(probe), 200) if probe else ""
            fields = {"address": address or None, "signals": [x.get("code") for x in signals], **common}
            if ev == "target_degraded":
                self._audit(e, "health", f"TARGET DEGRADED {named} during {label} {tool}: {said}"
                            + (f"; {tried}" if tried else "") + ". Quarantined: OP-06D sends it nothing more in "
                            "this run. Call the client's stop contact now.", outcome="degraded", colour="red",
                            **fields)
            else:
                self._audit(e, "health", f"target suspect: {named} after {label} {tool}: {said}"
                            + (f"; {tried}" if tried else "") + ". Testing continues; the next such signal "
                            "quarantines it.", outcome="suspect", colour="magenta", **fields)
        elif ev == "gate_decision":
            if e.allowed:
                asked = _needs(p.get("approval"))
                pre = p.get("pre_approved")
                pre = f" ({clean(pre, 400)})" if isinstance(pre, str) and pre else ""
                self._audit(e, "gate", f"{label} allowed {tool} {target}" + (f" {asked}" if asked else "") + pre,
                            outcome="allowed", colour="blue", **common)
            else:
                why = reason[6:] if reason.startswith("deny: ") else reason
                rate = why.startswith("rate cap")
                self._audit(e, "gate", f"{label} {'rate limited' if rate else 'DENIED'} {tool} {target}: {why}",
                            outcome="rate_limited" if rate else "denied", colour="magenta" if rate else "red",
                            **common)
        elif ev == "approval":
            asked = _needs(p.get("approval"))
            read = p.get("answer_read")
            self._audit(e, "approve", f"{label} {'approved' if e.allowed else 'declined'} {tool} {target}"
                        + (f" {asked}" if asked else "") + say_answer(read if isinstance(read, str) else None),
                        outcome="approved" if e.allowed else "declined",
                        colour="magenta", **common)
        elif ev == "injection_flag":
            self._audit(e, "flag", f"{label} {tool} {target}: {reason}", outcome="flagged", colour="magenta",
                        **common)
        elif ev == "action_executed":
            self._stop_heartbeat()
            if isinstance(it, int):
                self._executed[it] = e  # rendered with its finding counts by action_recorded
        elif ev == "action_interrupted":
            self._stop_heartbeat()
            self._starts.pop(it, None)
            self._audit(e, "stop", f"{label} {tool} {target}: {reason}", outcome="interrupted", colour="red",
                        **common)
        elif ev == "deadline_reached":
            self._stop_heartbeat()
            self._audit(e, "deadline", f"{label} {tool} {target}: {reason}", outcome="deadline_reached",
                        colour="red", deadline=p.get("deadline"), deadline_of=p.get("deadline_of"), **common)
        elif ev == "scan_started":
            limits = ",".join(f"{clean(k, 40)}={clean(v, 40)}" for k, v in sorted((p.get("limits") or {}).items()))
            self._audit(e, "scan", f"{label} {tool} {target}: remote task {clean(p.get('task_id'), 64)} started "
                        f"(config {clean(p.get('config'), 60) or 'default'}; limits {limits or 'none'})",
                        outcome="scan_started", colour="yellow", task_id=p.get("task_id"), **common)
        elif ev == "scan_progress":
            percent = p.get("percent")
            state = clean(p.get("state"), 40)
            self._progress = f"{percent}% {state}" if isinstance(percent, int) else state
        elif ev == "scan_stopped":
            self._audit(e, "stop" if p.get("by") != "deadline" else "deadline",
                        f"{label} {tool} {target}: remote task {clean(p.get('task_id'), 64)} {reason}",
                        outcome="scan_stopped", colour="red", stopped_by=p.get("by"), **common)
            if str(p.get("remote_stop") or "").startswith("not confirmed"):
                self._audit(e, "warning", f"{label} {tool} {target}: remote task {clean(p.get('task_id'), 64)} at "
                            f"{clean(p.get('endpoint'), 120) or 'its service'}: the remote scan may still be "
                            "running; stop it on the service", outcome="stop_not_confirmed", colour="red",
                            task_id=p.get("task_id"), endpoint=p.get("endpoint"), **common)
        elif ev == "scan_finished":
            self._audit(e, "scan", f"{label} {tool} {target}: remote task {clean(p.get('task_id'), 64)} {reason}",
                        outcome="scan_finished", **common)
        elif ev == "loop_terminated":
            stats = " ".join(f"{k}={p[k]}" for k in ("actions", "input_tokens", "output_tokens") if k in p)
            self._audit(e, "end", f"planner stopped: {reason} (iterations={it}{' ' + stats if stats else ''})",
                        outcome=reason)
        elif ev == "run_brief":
            source = clean(p.get("source"), 20)
            read = p.get("answer_read")
            said = say_answer(read if isinstance(read, str) else None)
            if e.allowed:
                n = p.get("actions")
                if n is None:
                    what = "the planner loop starts"
                else:
                    what = f"{n} action(s), plan sha256 {clean(p.get('plan_sha256'), 64)[:12]}"
                self._audit(e, "brief", f"RUN NOW from {source}{said}: {what}", outcome="run_now", colour="green",
                            answered_by=source, actions=n, plan_sha256=p.get("plan_sha256"))
            else:
                why = reason[len("EXIT: "):] if reason.startswith("EXIT: ") else reason
                self._audit(e, "brief", f"EXIT from {source}: {why}", outcome="exit",
                            colour="red", answered_by=source, answer=p.get("answer"))
        elif ev == "run_interrupted":
            flight = p.get("in_flight")
            not_run = p.get("not_run") or []
            text = f"run stopped by {clean(stopped_by(p) or 'the operator', 20)}; closing it as interrupted"
            if isinstance(flight, dict):
                text += f"; stopped: {clean(flight.get('tool'), 40)} {clean(flight.get('target'), 100)}"
            if not_run:
                text += f"; not run: {len(not_run)} action(s)"
            self._audit(e, "stop", text, outcome="interrupted", colour="red", signal=p.get("signal"))
        elif ev == "operator_command":
            accepted = p.get("outcome") == "accepted"
            self._audit(e, "control", reason, outcome=clean(p.get("outcome"), 20) or None,
                        colour="magenta" if accepted else "red", command=clean(p.get("command"), 40) or None)
        elif ev == "findings_merged":
            self._audit(e, "merge", reason, outcome="merged", tool_findings=p.get("tool_findings"),
                        reported_findings=p.get("reported_findings"))
        elif ev in ("egress_allowlist_loaded", "egress_allowlist_cleared", "egress_check"):
            verdict = clean(p.get("verdict"), 20) or None
            ok = e.allowed is not False
            self._audit(e, "egress", f"{label + ' ' if isinstance(it, int) else ''}{reason}",
                        outcome=verdict or ("ok" if ok else "failed"), colour=None if ok else "red",
                        phase=clean(p.get("phase"), 20) or None, sha256=p.get("sha256"))
        elif ev in ("finding_adjusted", "finding_rerecorded"):
            self._audit(e, "audit", f"{ev} {reason}", finding_id=clean(p.get("finding_id"), 40) or None)
        elif ev == "log_recovered":
            damage = p.get("damage") if isinstance(p.get("damage"), dict) else {}
            self._audit(e, "audit", f"log recovered: {clean(p.get('previous_segment'), 160)} sealed at line "
                        f"{clean(damage.get('line'), 12)} ({clean(damage.get('kind'), 20)}); continues in "
                        f"{clean(p.get('segment'), 160)}", colour="magenta",
                        previous_segment=p.get("previous_segment"), segment=p.get("segment"),
                        damage=clean(damage.get("kind"), 20) or None)
        elif ev == "run_failed":
            self._audit(e, "error", f"internal error: {clean(p.get('message'), FIELD_CHARS)}; closing the run "
                        "as failed", outcome="failed", colour="red", error=p.get("error"))
        else:
            self._audit(e, "audit", f"{clean(ev, 40)} {reason}".strip())


def audit_events(entries: Iterable[AuditEntry]) -> list[ActivityEvent]:
    """Stored audit entries as the stream words them, for a page that follows the
    log. An executed action has the entry's own reason: its finding counts are not
    in the log."""
    stream = ActivityStream(io.StringIO(), colour=False)
    for e in entries:
        stream.run_info = {"engagement": e.engagement}
        if e.event == "action_executed":
            p = e.parameters or {}
            ok = str(e.reason or "").startswith("ok")
            outcome = clean(str(e.reason or "").split(" risk=")[0].rstrip(":"), FIELD_CHARS)  # without sizes and hashes
            stream._audit(e, "done" if ok else "error", f"{stream._label(p.get('iteration'))} {clean(e.tool, 40)} "
                          f"{_target(e.target)}: {outcome}", outcome="executed" if ok else "tool_error")
        else:
            stream.on_audit(e)
    return stream.events
