# SPDX-License-Identifier: AGPL-3.0-or-later
"""Preflight: what an engagement would do, without sending traffic.

``compute_preflight`` builds the same gate, toolbox and plan a run builds and
asks, for each planned action, what the run would decide before the tool runs
(``GatedToolbox.preview``): refused before the gate, denied at the gate, needs
approval, or allowed. ``render_preflight`` turns that into console lines.
``op06d plan`` prints them. ``preflight_for`` builds the same preview from a
gate and toolbox the caller already has: ``op06d run`` uses it for its run
brief, on the run's own gate (so the preview uses the run's resolve-once pins)
and its own plan, before the first action.

What a preview never does: run a tool, call a model, take a rate slot, or
ask the operator; ``compute_preflight`` also writes nothing. The caller builds the toolbox from the gate and the
audit log this module hands it: a log that refuses every write. Only
``preview`` and ``describe`` are called on that toolbox.

Time: the preview shows the time left before the window end (from the
window start when it has not opened yet), less the stop lead every action's
budget leaves (``op06d.tools.DEADLINE_STOP_LEAD_S``). Each planned action is
judged as if it started now, so one that would not fit is shown as refused
``window_too_short``, in the run's own wording.

DNS: inside the window, the fixed planner's names are resolved exactly as a
run resolves them (``Gate.preview``, resolve-once), so the plan groups entries
by address as the run will. Outside the window nothing is resolved and every
entry is planned on its own, as a run started then would. The LLM planner's
targets are chosen at run time, so nothing is resolved for it.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Sequence

from op06d.activity import clean
from op06d.audit import AuditError
from op06d.engagement import Engagement
from op06d.gate import Gate
from op06d.limits import window_problem
from op06d.orchestrator import CHARS_PER_TOKEN, Orchestrator, RunLimits
from op06d.targets import TargetPlan, plan_targets
from op06d.tools import (
    DEADLINE_STOP_LEAD_S,
    PREVIEW_ALLOWED,
    PREVIEW_APPROVAL,
    PREVIEW_DENIED,
    PREVIEW_REFUSED,
    ActionPreview,
    GatedToolbox,
)

__all__ = [
    "WINDOW_OPEN", "WINDOW_NOT_OPEN", "WINDOW_CLOSED", "WINDOW_UNUSABLE",
    "Preflight", "compute_preflight", "preflight_for", "llm_summary", "render_preflight",
    "time_left", "window_state", "brief_plan", "plan_sha256",
]

WINDOW_OPEN = "open"
WINDOW_NOT_OPEN = "not open yet"
WINDOW_CLOSED = "closed"
WINDOW_UNUSABLE = "unusable"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class _NoAuditLog:
    """Stands in for the audit log: a preview writes nothing, so every write fails."""

    def __getattr__(self, name: str) -> Callable[..., Any]:
        def refuse(*args: Any, **kwargs: Any) -> Any:
            raise AuditError("a preflight writes no audit log")
        return refuse


class _NoModel:
    """Stands in for the model: a preflight never calls it."""

    last_usage = None

    def complete(self, system: str, messages: list[dict]) -> str:
        raise RuntimeError("a preflight never calls the model")


def _span(seconds: float) -> str:
    seconds = max(int(seconds), 0)
    days, rest = divmod(seconds, 86_400)
    hours, rest = divmod(rest, 3_600)
    minutes = rest // 60
    if days:
        return f"{days}d{hours}h"
    if hours:
        return f"{hours}h{minutes:02d}m"
    return f"{minutes}m" if minutes else f"{seconds}s"


def window_state(engagement: Engagement, now: datetime) -> tuple[str, str]:
    """``(state, text)`` for the engagement's authorized window at ``now``."""
    window = engagement.authorization.window
    problem = window_problem(window)
    if problem:
        return WINDOW_UNUSABLE, f"unusable ({problem}): every action is refused"
    start, end = window
    if now < start:
        return WINDOW_NOT_OPEN, (f"not open yet, opens in {_span((start - now).total_seconds())} "
                                 f"(at {start.isoformat()}, closes at {end.isoformat()})")
    if now >= end:
        return WINDOW_CLOSED, f"closed, ended {_span((now - end).total_seconds())} ago (at {end.isoformat()})"
    return WINDOW_OPEN, f"open, closes in {_span((end - now).total_seconds())} (at {end.isoformat()})"


@dataclass(frozen=True)
class Preflight:
    engagement: Engagement
    now: datetime
    planner: str  # "fixed" or "llm"
    window: str  # one of the WINDOW_* states
    window_text: str
    intensity: dict[str, Any]
    resolved: bool  # names were resolved (fixed planner, window open)
    pins: tuple[tuple[str, tuple[str, ...]], ...]  # hostname -> pinned addresses, in order
    plan: TargetPlan | None  # fixed planner
    actions: tuple[ActionPreview, ...]  # fixed planner, in run order
    tools: tuple[dict[str, Any], ...]  # what the toolbox offers (the LLM planner's tools)
    llm: dict[str, Any] | None = None  # LLM planner: provider, model, endpoint, context, limits
    time_left: float | None = None  # seconds an action starting now has (window open or not open yet)
    egress: tuple[str, ...] = ()  # the run brief's egress gateway lines (op06d.egress.EgressGuard.open)

    def counts(self) -> dict[str, int]:
        out = {PREVIEW_ALLOWED: 0, PREVIEW_APPROVAL: 0, PREVIEW_REFUSED: 0, PREVIEW_DENIED: 0}
        for a in self.actions:
            out[a.decision] = out.get(a.decision, 0) + 1
        return out


def brief_plan(p: Preflight) -> list[dict[str, Any]]:
    """The fixed planner's previewed actions, in run order, as the run brief's
    audit entry (``run_brief``) records them."""
    return [{"tool": a.tool, "target": a.target, "scan_addresses": list(a.scan_addresses),
             "parameters": a.parameters, "decision": a.decision} for a in p.actions]


def plan_sha256(p: Preflight) -> str:
    """The SHA-256 of ``brief_plan(p)``: the run brief's ``plan_sha256``, and
    ``op06d preflight``'s, so the two are equal for the same plan."""
    return hashlib.sha256(json.dumps(brief_plan(p), sort_keys=True, separators=(",", ":"),
                                     default=str).encode("utf-8")).hexdigest()


def time_left(engagement: Engagement, now: datetime) -> float | None:
    """The time budget of an action starting now (at the window start, before
    it opens): seconds to the window end less the stop lead. None when the
    window is closed or unusable."""
    window = engagement.authorization.window
    if window_problem(window):
        return None
    start, end = window
    if now >= end:
        return None
    return max(0.0, (end - max(now, start)).total_seconds() - DEADLINE_STOP_LEAD_S)


def _intensity(engagement: Engagement) -> dict[str, Any]:
    return {
        "max_rps": engagement.intensity.max_rps,
        "approve_ports_over": engagement.intensity.approve_ports_over,
        "name_and_ip": engagement.intensity.name_and_ip,
        "destructive": bool(engagement.intensity.destructive),
        "allow_uncapped": list(engagement.intensity.allow_uncapped),
    }


def llm_summary(llm_settings: Any, limits: RunLimits, max_iterations: int) -> dict[str, Any]:
    """What the preview shows of the LLM planner's resolved settings."""
    return {
        **llm_settings.identity("planner"), "context_tokens": llm_settings.context_tokens,
        "limits": {"max_iterations": max_iterations, **limits.as_dict()},
    }


def preflight_for(
    engagement: Engagement,
    box: GatedToolbox,
    *,
    at: datetime,
    pins: Sequence[tuple[str, Sequence[str]]] = (),
    plan: TargetPlan | None = None,
    llm: dict[str, Any] | None = None,
    egress: Sequence[str] = (),
) -> Preflight:
    """The preview from a toolbox the caller built: the fixed planner's
    ``plan`` (each action through ``box.preview``), or the LLM planner's
    ``llm`` summary (``llm_summary``). ``pins`` are the gate's resolve-once
    pins so far, in order; ``at`` the time the window is judged at;
    ``egress`` the run's egress gateway lines (allowlist and check)."""
    if (plan is None) == (llm is None):
        raise ValueError("pass the fixed planner's plan or the LLM planner's summary")
    state, text = window_state(engagement, at)
    left = time_left(engagement, at)
    described = tuple(box.describe())
    if plan is not None:
        actions = tuple(box.preview(a) for a in plan.actions)
        return Preflight(engagement, at, "fixed", state, text, _intensity(engagement), state == WINDOW_OPEN,
                         tuple((h, tuple(ips)) for h, ips in pins), plan, actions, described,
                         time_left=left, egress=tuple(egress))
    return Preflight(engagement, at, "llm", state, text, _intensity(engagement), False, (), None, (),
                     described, llm, time_left=left)


def compute_preflight(
    engagement: Engagement,
    make_toolbox: Callable[[Gate, Any], GatedToolbox],
    *,
    resolver: Callable[[str], Sequence[str]],
    planner: str = "fixed",
    llm_settings: Any = None,
    limits: RunLimits | None = None,
    max_iterations: int = 25,
    now: Callable[[], datetime] = _utcnow,
) -> Preflight:
    """The preview of ``engagement`` as a run would see it now.
    ``make_toolbox(gate, log)`` builds the toolbox the run would build, on the
    gate and the (write-refusing) audit log given. ``resolver`` is the run's
    resolver; the gate calls it, once per name, only inside the window. For the
    LLM planner pass the resolved ``llm_settings``, ``limits`` and
    ``max_iterations`` the run would use; the same settings errors are raised
    (``ValueError``), and the model is never built or called."""
    if planner not in ("fixed", "llm"):
        raise ValueError("planner must be 'fixed' or 'llm'")
    at = now()
    pins: list[tuple[str, tuple[str, ...]]] = []
    gate = Gate(engagement, resolver=resolver, now=lambda: at,
                audit_pin=lambda host, ips: pins.append((host, tuple(ips))))
    box = make_toolbox(gate, _NoAuditLog())

    if planner == "fixed":
        return preflight_for(engagement, box, at=at, pins=pins, plan=plan_targets(engagement, gate.preview))

    if llm_settings is None:
        raise ValueError("the LLM planner needs its settings")
    run_limits = limits or RunLimits(max_output_tokens=llm_settings.max_output_tokens)
    # The run's own settings checks (iterations, context size against the system
    # prompt), with a model that is never called and a log that is never written.
    Orchestrator(engagement, _NoModel(), box, _NoAuditLog(),  # type: ignore[arg-type]
                 max_iterations=max_iterations, limits=run_limits,
                 context_budget_chars=llm_settings.context_tokens * CHARS_PER_TOKEN)
    return preflight_for(engagement, box, at=at, llm=llm_summary(llm_settings, run_limits, max_iterations))


# --- rendering -----------------------------------------------------------------------

def _params(params: dict[str, Any]) -> str:
    if not params:
        return "defaults"
    parts = []
    for k, v in params.items():
        if isinstance(v, (list, tuple)):
            v = ",".join(str(x) for x in v)
        parts.append(f"{k}={v}")
    return clean(" ".join(parts), 160)


def _is_address(target: str) -> bool:
    try:
        ipaddress.ip_network(target, strict=False)
        return True
    except ValueError:
        return False


def _deny(reason: str) -> str:
    return clean(reason[len("deny: "):] if reason.startswith("deny: ") else reason, 300)


def _decision(a: ActionPreview) -> str:
    pre = f"; {clean(a.pre_approved, 400)}" if a.pre_approved else ""
    if a.decision == PREVIEW_ALLOWED:
        return f"allowed{pre}"
    if a.decision == PREVIEW_APPROVAL:
        return f"needs approval ({clean('; '.join(a.approval_reasons), 200)}){pre}"
    if a.decision == PREVIEW_REFUSED:
        return f"refused: {_deny(a.reason)}"
    return f"denied at the gate: {_deny(a.reason)}"


def _action_line(n: int, total: int, a: ActionPreview, resolved: bool) -> str:
    target = clean(a.target, 100)
    if a.scan_addresses:
        where = f" ({', '.join(clean(ip, 45) for ip in a.scan_addresses)})"
    elif not _is_address(a.target) and not resolved:
        where = " (not resolved)"
    else:
        where = ""
    risk = f" risk={a.risk.name}" if a.risk is not None else ""
    # A tool that takes its ports from this run says so instead of "defaults".
    shown = (clean(a.inputs, 160) + (f" {_params(a.parameters)}" if a.parameters else "")
             if a.inputs else _params(a.parameters))
    return f"[{n}/{total}] {clean(a.tool, 40)} {target}{where} {shown}{risk}: {_decision(a)}"


def _summary(p: Preflight) -> str:
    c = p.counts()
    n = len(p.actions)
    return (f"{n} action{'' if n == 1 else 's'}: {c[PREVIEW_ALLOWED]} allowed, "
            f"{c[PREVIEW_APPROVAL]} need approval, {c[PREVIEW_REFUSED]} refused, "
            f"{c[PREVIEW_DENIED]} denied at the gate")


def render_preflight(p: Preflight, *, run: bool = False, launch: bool = False) -> list[str]:
    """The preview as console lines: ``op06d plan``'s, with ``run`` the run
    brief's, or with ``launch`` ``op06d preflight``'s plan check (the same
    lines; only the first and the closing ones differ)."""
    eng = p.engagement
    i = p.intensity
    lines = []
    name = clean(eng.engagement, 64)
    if run:
        lines.append(f"brief: {name}, {p.planner} planner; nothing has been sent to the targets yet"
                     + ("" if p.planner == "fixed" else " and the model has not been called"))
    elif launch:
        lines.append(f"preflight: {name}, {p.planner} planner; "
                     + ("" if p.planner == "fixed" else "the model is not called, ")
                     + "nothing is sent to the targets, and the only file written is preflight's own "
                     "record in the output folder's launch/")
    elif p.planner == "fixed":
        lines.append(f"preflight: {name}, fixed planner; nothing is sent to the "
                     "targets and nothing is written")
    else:
        lines.append(f"preflight: {name}, llm planner; the model is not called, "
                     "nothing is sent to the targets and nothing is written")
    lines.append(f"window: {p.window_text}")
    if p.time_left is not None:
        since = "from now" if p.window == WINDOW_OPEN else "from the window start"
        lines.append(f"time left: {_span(p.time_left)} ({int(p.time_left)}s {since}); every action must "
                     "finish before the window end: one that would not fit when it starts is refused "
                     "(window_too_short), and one still running at the end is stopped (deadline_reached)")
    lines.append(f"intensity: max_rps={i['max_rps']} approve_ports_over={i['approve_ports_over']} "
                 f"name_and_ip={i['name_and_ip']} destructive={str(i['destructive']).lower()}"
                 + (f" allow_uncapped={','.join(clean(n, 40) for n in i['allow_uncapped'])}"
                    if i.get("allow_uncapped") else ""))

    if p.planner == "llm":
        assert p.llm is not None
        llm = p.llm
        profile = f"profile {clean(llm['profile'], 64)}, " if llm.get("profile") else ""
        lines.append(f"planner: {clean(llm['provider'], 260)}/{clean(llm['model'], 60)} ({profile}"
                     f"{llm['endpoint_class']} endpoint {clean(llm['endpoint'], 260)}, format {llm['format']}), "
                     f"context {llm['context_tokens']} tokens")
        if llm["provider"] != "local":
            lines.append("data: findings about the client's systems will be sent to "
                         f"{clean(llm['provider'], 260)}")
        lines.append("limits: " + " ".join(f"{k}={v}" for k, v in llm["limits"].items()))
        lines.append("scope: in scope " + ", ".join(clean(e, 100) for e in eng.scope.in_scope)
                     + ("; out of scope " + ", ".join(clean(e, 100) for e in eng.scope.out_of_scope)
                        if eng.scope.out_of_scope else ""))
        offered = "; ".join(
            f"{clean(t['name'], 40)} (risk {t['risk']}; parameters: {', '.join(t['parameters']) or 'none'})"
            for t in p.tools)
        lines.append(f"tools offered to the model: {offered or 'none'}")
        lines.append("dns: not resolved: the model chooses its targets at run time")
        lines.append("actions: chosen by the model at run time; each goes through the same checks "
                     "(refusal, gate, approval) when it is proposed")
        return lines

    assert p.plan is not None
    if p.resolved:
        if p.pins:
            pinned = "; ".join(f"{clean(h, 100)} -> {', '.join(clean(ip, 45) for ip in ips)}"
                               for h, ips in p.pins)
            lines.append(f"dns: resolved as the run resolves them, once per name: {pinned}")
        else:
            lines.append("dns: no in-scope name needed resolving")
    else:
        lines.append("dns: not resolved: the window is not open, so no name was resolved and "
                     "entries are not grouped by address")
    lines.extend(clean(g.notice(), 400) for g in p.plan.groups)
    lines.extend(clean(line, 600) for line in p.egress)
    lines.append(p.plan.plan_line())
    total = len(p.actions)
    lines.extend(_action_line(n, total, a, p.resolved) for n, a in enumerate(p.actions, start=1))
    lines.append(_summary(p))
    if run:
        lines.append("RUN NOW runs these actions in this order; each is decided again when it runs, "
                     "with the rate cap, and the approvals listed are asked for.")
        return lines
    if p.window == WINDOW_NOT_OPEN:
        lines.append("Run op06d plan again inside the window to see the addresses and how entries "
                     "are grouped.")
    lines.append("op06d run decides each action again when it runs it, and also applies the rate "
                 "cap and asks for the approvals listed.")
    return lines
