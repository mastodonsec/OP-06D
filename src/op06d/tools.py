"""The gated tool layer: the only way from the loop to a tool.

``GatedToolbox`` owns the tools. It exposes exactly one way to run one:
``execute(action)``, which always goes

    validate -> destructive check -> tool refusal -> Gate.check
        -> (approval, if risky) -> run -> sanitize -> record

There is no accessor that returns a tool, and the tools live in a name-mangled
private attribute, so code holding a toolbox (the orchestrator loop) cannot
invoke a tool without passing the gate. Python cannot make this absolute, so
the property is also asserted by tests (a denied action's tool is never run).

``preview(action)`` answers what ``execute`` would decide, by the same checks in
the same order, without auditing, a rate slot, a prompt or the tool. It returns
data (``ActionPreview``) and cannot run anything; ``op06d plan`` is built on it.
Concrete tools are constructed only by ``op06d.registry.build_tools``, from
the plugins it lists (``default_tools`` below delegates to it); nothing else
imports them.

Sanitization happens here too: ``execute`` returns the raw output (for
evidence) alongside the sanitized, wrapped version of the tool's
findings, and the loop only ever puts the sanitized version in the planning
context.

Per-invocation risk, destructiveness and redaction
--------------------------------------------------
A tool may refine its declared ``risk``/``destructive`` for one concrete
invocation by implementing ``risk_for(parameters)`` / ``destructive_for(
parameters)`` (nmap: an intrusive NSE category raises the risk). The toolbox
uses the invocation's value for the approval threshold and the destructive
check, and fails closed (EXPLOIT / destructive) if those hooks raise.

Tool refusal
------------
A tool may refuse one invocation on its own settings by implementing
``refusal_for(parameters)`` (nmap: a scan too slow to finish at the
engagement's ``max_rps``, ``profile_too_slow``). The toolbox asks it after the
destructive check and before the gate, so a refused action is audited and
denied without a gate check, a rate-limit slot or an approval prompt. A hook
that raises or returns something unusable refuses the action.

Parameters are redacted before they reach ANY audit record or approval
request: keys the tool lists in ``sensitive_parameters`` and any key that looks
like a secret (password, token, key, ...) are replaced by ``[REDACTED]``. This
includes actions the toolbox refuses, so a secret in a rejected action cannot
leak into the client-facing log either.

Approval hook
-------------
An action pauses for operator approval *after* the gate allows it when its
invocation risk is at or above ``approval_threshold`` OR its tool's optional
``approval_reason(parameters)`` hook returns a reason (nmap: more ports per host
than the engagement's ``approve_ports_over``). Every reason is shown in the
prompt and recorded on the gate and approval entries and in the action's gate
reason. Declined, timed-out, errored or unrecordable approvals all mean the
action does not run. Each request has a random ``request_id`` and a
``request_digest`` (``request_digest()``) over the run, the action, its risk and
the reasons; both are in the approval entry. After the answer the digest is
computed again from the action about to run, and an action that changed is
refused as ``approval_mismatch``. Default threshold: ``Risk.INTRUSIVE``; see
docs/orchestrator.md.

Deadline: the authorization window bounds every action
-----------------------------------------------------
No tool may send traffic at or after the end of the authorization window
(``[start, end)``, as in ``op06d.limits``), or after the LLM planner's
wall-clock end. Each action's deadline is the window end, capped by the
caller's ``not_after`` (the orchestrator passes its wall-clock end; the fixed
planner passes none), read on the gate's clock. Its time budget is the time to
the deadline less ``DEADLINE_STOP_LEAD_S``, so a stop that needs the
terminate-then-kill grace still ends before the deadline.

* Before the gate, a tool's optional ``window_refusal(parameters,
  seconds_left)`` hook may refuse an action that would not fit
  (``window_too_short``): audited and denied like ``refusal_for``, with no rate
  slot and no approval prompt, and shown the same way by ``preview``. An
  action that waited for operator approval is checked again before it runs.
  Once the window has closed, the gate's window denial decides instead; once
  the wall-clock end has passed, the action is refused (``deadline_passed``).
* The tool gets the deadline as ``run(..., deadline=...)`` and sizes its own
  timeouts to the budget.
* Hard backstop: the tool runs inside ``op06d.interrupt.deadline_guard``,
  which terminates its processes when the budget runs out. A run the guard
  cut off, or that the tool itself reports as ``deadline_reached``, ends with
  status ``deadline_reached`` (a ``deadline_reached`` audit entry, then
  ``action_executed``); its partial output is not used as findings. The
  deadline and the seconds left are in the ``action_executed`` detail.

Long-running remote tools
-------------------------
A plugin with a ``LongRunning`` declaration (``op06d.remote``) runs through
the same ``execute``. Before the gate it is refused as ``rate_below_floor``
when ``max_rps`` is under its floor, and as ``window_too_short`` with less
than its ``min_run_seconds`` plus its ``stop_lead_seconds`` left. Without a packets-per-second cap it
runs only when the engagement lists it in ``intensity.allow_uncapped``: then it is pre-approved (a
``pre_approved`` audit entry with who authorized it and the limits the rate maps to; the operator is
not asked for that reason), and otherwise it is refused before the gate as ``uncapped_not_authorized``.
Any other approval reason on the same action is still asked. At the run
step the toolbox builds its remote handle, refuses the action unless the
handle's target list is exactly the pinned address, and ``op06d.remote.drive``
runs the scan: it is recorded for recovery, audited (``scan_started``,
``scan_progress``, ``scan_stopped`` or ``scan_finished``), stopped by its own
watchdog before the deadline (the deadline guard stays the backstop) or by
the operator, and keeps the partial results it can read when stopped
(statuses ``deadline_reached``, ``interrupted``, ``remote_error``), labelled
partial, as are results kept up to its caps (``results_truncated``,
``output_too_large``). An operator stop returns the result; the run loop's next check stops
the run.

Tool wrappers must: use argv, never a shell; declare only ``allowed_parameters``
that cannot carry a second target (the gate checks ``target`` only); validate
parameter values in ``validate_parameters``; and bound the traffic the tool
itself sends using the engagement's ``max_rps``.

Resolve-once DNS: ``__execute`` never hands a tool the hostname it was
given. If ``action.target`` was a hostname, the gate already resolved and
pinned it (``op06d.resolve.DnsPinner``) to decide scope, and
``GateDecision.resolved_ips`` carries that pinned address; ``__execute`` scans
*that* address, passing the original hostname separately only as the
``hostname=`` keyword (for vhost/SNI correctness - nuclei). A tool must never
perform its own DNS lookup; this is what closes the TOCTOU between "the gate
approved this address" and "the tool touched that address".
"""

from __future__ import annotations

import contextlib
import copy
import dataclasses
import functools
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import tempfile
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum, IntEnum
from typing import Any, Callable, Iterable, Iterator, Mapping, Protocol

from op06d import children, health_probe, interrupt, remote
from op06d.activity import clip_answer
from op06d.audit import (
    EVENT_ACTION_INTERRUPTED,
    EVENT_APPROVAL,
    EVENT_DEADLINE_REACHED,
    EVENT_INJECTION_FLAG,
    EVENT_PRE_APPROVED,
    EVENT_TARGET_DEGRADED,
    EVENT_TARGET_SUSPECT,
    EVENT_WATCHDOG_ROUND,
    EVENT_WATCHDOG_STOP,
    AuditError,
    AuditLog,
)
from op06d.egress import EGRESS_ALLOWLIST_MISMATCH, EGRESS_NOT_CONFIGURED, EgressGuard
from op06d.engagement import Engagement
from op06d.gate import ALLOWED, DENIED_AUDIT, DENIED_RATE, Gate, GateDecision
from op06d.normalize import host_name_key
from op06d.redaction import scrub
from op06d.watchdog import HEAD_TIMEOUT_S, Watchdog, WatchdogRules, round_text, round_verdict
from op06d.sanitize import SanitizedOutput, sanitize_tool_output, sha256_of
from op06d.target_health import (
    DEGRADED,
    HARD,
    KIND_WATCHDOG,
    TARGET_UNRESPONSIVE,
    PROBE_ANSWERED,
    PROBE_MAX_PORTS,
    PROBE_TIMEOUT_S,
    SUSPECT,
    TARGET_DEGRADED,
    HealthRules,
    assess,
    by_address,
    checked_signals,
    load_target_health,
    probe_text,
    signals_text,
)
from op06d.tool_env import TOOL_ENV_ALLOWLIST
from op06d.toolplugin import RATE_BELOW_FLOOR, UNCAPPED_NOT_AUTHORIZED, LongRunning, active_registry

STAGE_TOOL = "tool"  # denied before the gate: unknown tool, bad parameters, destructive
STAGE_APPROVAL = "approval"

# Deadlines. A tool's time budget ends this long before the deadline, so the
# terminate-then-kill stop (op06d.interrupt.TERMINATE_GRACE_S) finishes by it.
DEADLINE_STOP_LEAD_S = interrupt.DEADLINE_STOP_LEAD_S
# The least time any action needs: nmap's smallest estimate (its fixed slack).
# The LLM planner proposes no action with less left.
MIN_ACTION_SECONDS = 60
WINDOW_TOO_SHORT = "window_too_short"  # refused: the action would not finish in the time left
DEADLINE_PASSED = "deadline_passed"  # refused: the wall-clock end has passed
DEADLINE_REACHED = "deadline_reached"  # status: stopped at its deadline
NO_OPEN_PORTS = "no_open_ports"  # refused: no open TCP ports from this run for the target's address
NO_HTTP_SERVICES = "no_http_services"  # refused: no HTTP(S) service confirmed in this run for the target
HEALTH_PROBE = "target_health"  # the tool name on the confirmation probe's gate decision
WATCHDOG_PROBE = "watchdog"  # the tool name on a watchdog round's gate decision
# How long the end of an action waits for a watchdog round still in flight.
WATCHDOG_JOIN_S = PROBE_MAX_PORTS * PROBE_TIMEOUT_S + HEAD_TIMEOUT_S + 5.0
APPROVAL_MISMATCH = "approval_mismatch"  # refused: the action is not the one the operator approved
WINDOW_END = "authorization window end"
WALL_CLOCK_END = "run wall-clock end"

MAX_PARAMETERS_CHARS = 4_000
MAX_TARGET_CHARS = 253

REDACTED = "[REDACTED]"
# Over-redaction is the safe direction: a harmless key lost from the log is
# better than a credential in client-facing evidence.
_SECRET_KEY_RE = re.compile(
    r"pass|secret|token|key|cred|auth|cookie|session|bearer|signature|otp", re.I
)


class Risk(IntEnum):
    PASSIVE_RECON = 0  # reads public data, never touches the target
    ACTIVE_RECON = 1  # probes the target in ways a normal client could (nmap, nuclei default templates)
    INTRUSIVE = 2  # may degrade a service or send attack-shaped traffic (fuzzing, intrusive templates)
    EXPLOIT = 3  # attempts to gain access or change state


class Tool(Protocol):
    """What a tool must provide. Optional hooks (looked up by name):

    ``sensitive_parameters: frozenset[str]``
    ``validate_parameters(parameters) -> str | None`` (a problem, or None)
    ``risk_for(parameters) -> Risk``
    ``destructive_for(parameters) -> bool``
    ``approval_reason(parameters) -> str | None``: a reason this invocation
    needs operator approval whatever its risk (e.g. "65535 ports > 1000"), or None
    ``refusal_for(parameters) -> str | None``: why this invocation is refused
    without operator input, from the tool's own settings such as the rate
    (e.g. "profile_too_slow: ..."), or None. Asked before the gate and any
    approval prompt; a hook that raises refuses the action.
    ``window_refusal(parameters, seconds_left) -> str | None``: why this
    invocation would not finish in ``seconds_left`` (``window_too_short: ...``),
    or None. Asked after ``refusal_for``, before the gate, while the deadline
    is still ahead; a hook that raises refuses the action.
    ``parameter_schema() -> dict[str, dict]``: for each parameter the planner
    may be offered, a JSON-schema fragment for its value, in agreement with
    ``validate_parameters``. It is guidance for the planner (the prompt and
    the model's structured output); ``validate_parameters`` stays the check.
    A parameter left out is not offered to the planner.
    ``open_tcp_ports(findings) -> Mapping[str, Sequence[int]] | None``: the
    open TCP ports an executed action with status ok found, by address (an
    address it scanned and found no open port on maps to an empty list). The
    toolbox keeps them for the run, for tools that probe them (below).
    ``open_ports_from_run: str``: set on a tool that probes only the open TCP
    ports earlier actions of this run found on its target's address; the text
    says which ones, and the plan shows it. The toolbox looks the ports up for
    the address the gate pins, refuses the action before the gate when there
    are none (``no_open_ports: ...``), asks ``window_refusal`` again with
    ``open_ports=``, and passes them to ``run`` as ``open_ports`` (a sorted
    tuple of ints). They are never a parameter, so the planner cannot choose
    them.
    ``http_services(findings) -> Mapping[str, Sequence[tuple[str, int]]] | None``:
    the HTTP(S) services an executed action with status ok confirmed, by
    address, as ``(scheme, port)`` pairs (``scheme`` "http" or "https"; an
    address it probed and found none on maps to an empty list). The toolbox
    keeps them for the run, per address and requested host name, for tools
    that work on them (below).
    ``http_services_from_run: str``: set on a tool that works only on the
    HTTP(S) services earlier actions of this run confirmed on its target's
    address for the same host name (or for the address itself when that is the
    target); the text says which ones, and the plan shows it. The toolbox
    looks them up for the address the gate pins and that name, keeps only those on a port
    this run's port scans found open there, refuses the action before the
    gate when none are left (``no_http_services: ...``), asks
    ``window_refusal`` again with ``http_services=``, and passes them to
    ``run`` as ``http_services`` (a sorted tuple of ``(scheme, port)``). They
    are never a parameter, so the planner cannot choose them.
    ``optional_http_services_from_run: str``: the same services for a tool that
    also works without them (nuclei): when there are none the action is not
    refused and ``run`` gets no ``http_services``. The text says what the tool
    does with and without them, and the plan shows it.
    ``takes_http_services(parameters) -> bool``: for such a tool, whether this
    invocation works on them (default: always); a hook that raises refuses the
    action.
    ``audit_facts: str``: fixed facts about what the tool runs with (such as
    a bundled wordlist's source and sha256), appended to every
    ``action_executed`` audit entry of the tool.
    """

    name: str
    description: str
    risk: Risk  # baseline; risk_for may raise it for a specific invocation
    destructive: bool
    allowed_parameters: frozenset[str]

    def run(self, target: str, parameters: Mapping[str, Any], *, hostname: str | None = None,
            deadline: datetime | None = None) -> object: ...
    # ``target``: the address to actually scan - the IP the gate resolved and
    # approved (resolve-once), or the original target unchanged if it was already an
    # IP/CIDR. ``hostname``: the original hostname when ``target`` is its
    # pinned IP, else None. A tool must never resolve ``target`` itself; it
    # may use ``hostname`` only for vhost/SNI correctness (nuclei), never as
    # something to connect to or re-resolve. ``deadline``: the time the
    # action must be over by, on the system clock (``seconds_left`` gives its
    # budget); the toolbox always passes it, and stops the tool's processes
    # when it is reached.


@dataclass(frozen=True)
class ToolOutput:
    """A structured tool result.

    ``findings`` is parsed, structured data: it is what is sanitized and shown
    to the planner (and later normalized). ``raw`` is the tool's
    unmodified output, kept only as evidence. ``status`` is "ok" or an error
    code; a non-ok status is a tool error the loop handles, not an exception.
    """

    findings: object
    raw: object = None
    status: str = "ok"


class ApprovalHook(Protocol):
    """``op06d.approval.ConsoleApprover`` implements this (CLI prompt). It
    must enforce its own timeout and return False on timeout; any exception is treated as a decline."""

    def approve(self, request: "ApprovalRequest") -> bool: ...


_NOT_ASKED = object()  # an approver without a prompt keeps no answer


class DenyAllApprover:
    """Default: nothing is approved unless a real hook is supplied."""

    def approve(self, request: "ApprovalRequest") -> bool:
        return False


@dataclass(frozen=True)
class ToolAction:
    tool: str
    target: str
    parameters: dict[str, Any] = field(default_factory=dict)
    reason: str = ""


@dataclass(frozen=True)
class ApprovalRequest:
    iteration: int
    tool: str
    target: str
    parameters: dict[str, Any]  # redacted
    risk: Risk  # this invocation's risk
    reason: str
    # Why it needs approval: "risk INTRUSIVE" and/or the tool's reason ("65535 ports > 1000").
    approval_reasons: tuple[str, ...] = ()
    request_id: str = ""  # random, unique in the run
    request_digest: str = ""  # request_digest() of this request


def request_digest(*, run_id: str | None, request_id: str, tool: str, target: str, parameters: Mapping[str, Any],
                   risk: Risk, approval_reasons: Iterable[str], plan_sha256: str | None = None) -> str:
    """The SHA-256 of an approval request as canonical JSON (sorted keys, no
    spaces, ASCII). ``parameters`` are the redacted ones. ``plan_sha256`` is the
    run brief's, for the fixed planner; without one the key is left out."""
    body: dict[str, Any] = {
        "run_id": run_id, "request_id": request_id, "tool": tool, "target": target, "parameters": dict(parameters),
        "risk": Risk(risk).name, "approval_reasons": list(approval_reasons)}
    if plan_sha256 is not None:
        body["plan_sha256"] = plan_sha256
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                                     default=str).encode("ascii")).hexdigest()


def approval_text(reasons: Iterable[str]) -> str:
    """``needs approval: risk INTRUSIVE; 65535 ports > 1000``"""
    return "needs approval: " + "; ".join(reasons)


class Outcome(str, Enum):
    EXECUTED = "executed"
    TOOL_ERROR = "tool_error"  # the tool ran and failed or raised
    DENIED = "denied"
    RATE_LIMITED = "rate_limited"
    DECLINED = "declined"


@dataclass(frozen=True)
class ExecutionResult:
    action: ToolAction
    outcome: Outcome
    decision: GateDecision
    executed: bool
    raw_output: object = None  # evidence only: never goes into the planning context
    sanitized: SanitizedOutput | None = None  # the only form the planner may see
    status: str = ""
    recorded: bool = True  # False if the execution record could not be written
    findings: object = None  # structured, unsanitized: for normalization only
    risk: Risk | None = None  # the invocation's risk
    # Called once the action and its findings are stored: a long-running remote
    # tool's cleanup on its service (op06d.remote.cleanup). Never raises.
    after_store: Callable[[], None] | None = None
    # The audit seq of the action's gate_decision entry (the last one it wrote, which
    # holds the decision above) and of its action_executed entry; None when not written.
    gate_seq: int | None = None
    executed_seq: int | None = None
    # What target health decided after this action, one entry per address it changed
    # (op06d.target_health): the address, its new state (suspect or degraded), the
    # signals, the probe, the thresholds and the target_degraded/target_suspect seq.
    health: tuple[dict[str, Any], ...] = ()


PREVIEW_REFUSED = "refused"  # refused before the gate (validation, destructive, refusal_for)
PREVIEW_DENIED = "denied"  # the gate would deny it (window, scope)
PREVIEW_APPROVAL = "needs approval"  # the gate would allow it; the operator is asked
PREVIEW_ALLOWED = "allowed"  # the gate would allow it; no approval needed


@dataclass(frozen=True)
class ActionPreview:
    """What ``execute`` would decide for an action before running its tool.
    Data only: nothing in it can run a tool."""

    tool: str
    target: str
    parameters: dict[str, Any]  # redacted, as in the audit log
    decision: str  # one of the PREVIEW_* values
    reason: str  # the deny reason, the approval text, or the gate's allow reason
    risk: Risk | None = None
    approval_reasons: tuple[str, ...] = ()
    scan_addresses: tuple[str, ...] = ()  # the pinned addresses for a hostname; () otherwise
    stage: str = ""  # STAGE_TOOL for a refusal, the gate stage for a gate decision
    inputs: str = ""  # what the tool takes from the run itself (open_ports_from_run, http_services_from_run, optional_http_services_from_run), or ""
    # A tool without a packets-per-second cap that the engagement lists in
    # intensity.allow_uncapped: "pre-approved by the engagement (...): ..."; "" otherwise.
    pre_approved: str = ""


def redact_parameters(
    parameters: object, sensitive: Iterable[str] = ()
) -> dict[str, Any]:
    """A copy of ``parameters`` that is safe to write to the audit log."""
    if not isinstance(parameters, dict):
        return {"_invalid_parameters": True}
    sens = {str(s).lower() for s in sensitive}
    out: dict[str, Any] = {}
    for k, v in parameters.items():
        key = k if isinstance(k, str) else repr(k)
        out[key] = REDACTED if (key.lower() in sens or _SECRET_KEY_RE.search(key)) else scrub(v)
    return out


# --- helpers shared by concrete tools (nmap, nuclei) --------------------------

_TARGET_CHARS_RE = re.compile(r"[A-Za-z0-9:][A-Za-z0-9.:/_-]*")


def seconds_left(deadline: datetime, now: datetime) -> float:
    """A tool's time budget: the seconds from ``now`` to ``deadline``, less
    ``DEADLINE_STOP_LEAD_S``."""
    return (deadline - now).total_seconds() - DEADLINE_STOP_LEAD_S


def clip(value: object, limit: int = 2_000) -> str:
    text = "" if value is None else str(value)
    return text if len(text) <= limit else text[:limit] + "...[truncated]"


def tool_error(code: str, message: str, raw: object = None) -> ToolOutput:
    """A structured, non-raising tool failure the loop can read."""
    return ToolOutput(
        {"status": "error", "error": {"code": code, "message": clip(message, 500)}},
        raw=raw,
        status=code,
    )


def argv_target_problem(target: object) -> str | None:
    """Defense in depth for tools that put the target in an argv list. The gate
    has already approved it; this still refuses anything that could be read as
    an option, a URL, a second host or an octet range (``203.0.113.1-20``)."""
    if not isinstance(target, str) or not target or len(target) > 253:
        return "target must be a non-empty string"
    if not _TARGET_CHARS_RE.fullmatch(target):
        return "target contains characters that are not allowed"
    try:
        ipaddress.ip_network(target, strict=True)
        return None
    except ValueError:
        pass
    last = target.rsplit(".", 1)[-1]
    if "/" in target or not re.search(r"[A-Za-z]", last):
        return "target must be a hostname, an IP address or a CIDR network"
    return None


@dataclass(frozen=True)
class ProcessResult:
    returncode: int
    stdout: bytes
    stderr: bytes


def tool_environment(*, home: str, extra: Mapping[str, str] | None = None) -> dict[str, str]:
    """The whole environment of a tool process: the ``TOOL_ENV_ALLOWLIST``
    variables that are set in OP-06D's environment, ``HOME=home``, and
    ``extra``. Nothing else is inherited."""
    env = {name: os.environ[name] for name in TOOL_ENV_ALLOWLIST if name in os.environ}
    env["HOME"] = home
    env.update(extra or {})
    return env


@contextlib.contextmanager
def tool_home(tool: str) -> Iterator[str]:
    """A fresh, empty, per-run directory for a tool's ``HOME``, so no dotfile of
    the operator's (``~/.nmap``, ``~/.config/nuclei``) is read. It is removed on
    every exit path, including a timeout or a failure to start the tool."""
    with tempfile.TemporaryDirectory(prefix=f"op06d-{tool}-home-") as home:
        yield home


def run_subprocess(
    argv: list[str], timeout: float, *, env: Mapping[str, str],
) -> ProcessResult:
    """The only place a process is started: argv list, no shell, no stdin.

    ``env`` is the process's whole environment and is required: nothing is
    inherited from OP-06D's own. Callers build it with ``tool_environment``.

    The process is registered with the active stop controller
    (``op06d.interrupt``): an operator stop terminates it, and this raises
    ``RunInterrupted`` instead of returning its partial output. On a timeout
    the process is killed and ``subprocess.TimeoutExpired`` is raised. The
    action's deadline guard terminates it too; then, or when the deadline has
    already been reached, ``subprocess.TimeoutExpired`` is raised and the
    partial output is not returned.

    On POSIX the process starts in its own session (``op06d.children``): every
    stop above signals its whole process group, so what the tool started stops
    with it. On Linux it also dies with SIGKILL if OP-06D dies. While a run is
    in progress the process is recorded for it in the evidence store until it
    exits."""
    interrupt.checkpoint()
    if interrupt.deadline_reached():
        raise subprocess.TimeoutExpired(argv, 0)  # the deadline has passed: nothing is started
    group: dict[str, Any] = {}
    if children.POSIX:
        group["start_new_session"] = True
        preexec = children.pdeathsig_preexec()
        if preexec is not None:
            group["preexec_fn"] = preexec
    with subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        stdin=subprocess.DEVNULL,
        env=env,
        **group,
    ) as proc:
        pid = getattr(proc, "pid", None)
        grouped = children.POSIX and isinstance(pid, int) and pid > 0
        handle = children.GroupProcess(proc) if grouped else proc
        record = (children.started(os.path.basename(str(argv[0])), pid, pid if grouped else None)
                  if isinstance(pid, int) and pid > 0 else None)
        try:
            with interrupt.tracking(handle):
                try:
                    stdout, stderr = proc.communicate(timeout=timeout)
                except subprocess.TimeoutExpired:
                    handle.kill()
                    stdout, stderr = proc.communicate()
                    interrupt.checkpoint()
                    raise subprocess.TimeoutExpired(argv, timeout, stdout, stderr) from None
                except BaseException:
                    handle.kill()
                    proc.wait()
                    raise
        finally:
            children.ended(record)
    interrupt.checkpoint()  # stopped by the operator: the partial output is discarded
    if interrupt.deadline_reached():  # stopped at the deadline: the partial output is not a result
        raise subprocess.TimeoutExpired(argv, timeout, stdout, stderr)
    return ProcessResult(proc.returncode, stdout or b"", stderr or b"")


def watchdog_wait_for_end(ended: threading.Event, seconds: float) -> bool:
    """The local watchdog's wait between rounds: True once the action has ended."""
    return ended.wait(seconds)


def watchdog_address(scan_target: object) -> str | None:
    """The one address a watchdog probes for an action on ``scan_target``: the
    pinned IP, or None for a range or anything else."""
    if not isinstance(scan_target, str) or "/" in scan_target:
        return None
    try:
        return str(ipaddress.ip_address(scan_target))
    except ValueError:
        return None


def _url_host(address: str) -> str:
    return f"[{address}]" if ":" in address else address


def _coverage_detail(findings: object) -> str:
    """`` templates_loaded=N`` (and `` coverage_warning``) for the audit entry of a
    tool that reports its template coverage (nuclei); empty for any other tool."""
    summary = findings.get("summary") if isinstance(findings, dict) else None
    if not isinstance(summary, dict) or "templates_loaded" not in summary:
        return ""
    loaded = summary.get("templates_loaded")
    shown = loaded if isinstance(loaded, int) and not isinstance(loaded, bool) else "unknown"
    return f" templates_loaded={shown}" + (" coverage_warning" if findings.get("coverage_warning") else "")


def _remote_error_detail(findings: object) -> str:
    """``; error: <message>``, the end of the audit entry of a remote action
    that failed (the message is already scrubbed and bounded by
    op06d.remote); empty otherwise."""
    error = findings.get("error") if isinstance(findings, dict) else None
    message = error.get("message") if isinstance(error, dict) else None
    if not isinstance(message, str) or not message:
        return ""
    return f"; error: {clip(' '.join(message.split()), 400)}"


def _ports_from_run(tool: object) -> str:
    """The tool's ``open_ports_from_run`` text, or "" for a tool that does not
    take its ports from the run."""
    text = getattr(tool, "open_ports_from_run", "")
    return " ".join(text.split()) if isinstance(text, str) else ""


def _services_from_run(tool: object) -> str:
    """The tool's ``http_services_from_run`` text, or "" for a tool that does
    not take HTTP(S) services from the run."""
    text = getattr(tool, "http_services_from_run", "")
    return " ".join(text.split()) if isinstance(text, str) else ""


def _optional_services_from_run(tool: object, params: Mapping[str, Any]) -> str:
    """The tool's ``optional_http_services_from_run`` text, or "" for a tool
    that does not take them or an invocation that does not work on them
    (``takes_http_services``)."""
    text = getattr(tool, "optional_http_services_from_run", "")
    text = " ".join(text.split()) if isinstance(text, str) else ""
    hook = getattr(tool, "takes_http_services", None)
    return text if text and (hook is None or hook(dict(params))) else ""


def _inputs_from_run(tool: object, params: Mapping[str, Any]) -> str:
    """What this invocation takes from the run itself, as the plan shows it, or ""."""
    return _ports_from_run(tool) or _services_from_run(tool) or _optional_services_from_run(tool, params)


def _audit_facts(tool: object) -> str:
    """The tool's ``audit_facts`` for its ``action_executed`` entries, or ""."""
    text = getattr(tool, "audit_facts", "")
    text = " ".join(text.split()) if isinstance(text, str) else ""
    return clip(text, 2_000) if text.isprintable() else ""


def _services_text(services: tuple[tuple[str, int], ...], address: str) -> str:
    host = f"[{address}]" if ":" in address else address
    return ",".join(f"{scheme}://{host}:{port}" for scheme, port in services)


def _http_services_found(tool: Tool, findings: object) -> dict[str, frozenset[tuple[str, int]]]:
    """The tool's ``http_services`` for an ok result, checked: address keys,
    scheme http or https, port numbers 1-65535. Anything malformed records
    nothing."""
    hook = getattr(tool, "http_services", None)
    if hook is None:
        return {}
    try:
        found = hook(findings)
        out: dict[str, frozenset[tuple[str, int]]] = {}
        for address, services in (found or {}).items():
            key = str(ipaddress.ip_address(address))
            values = [tuple(s) for s in services]
            if not all(len(s) == 2 and s[0] in ("http", "https") and isinstance(s[1], int)
                       and not isinstance(s[1], bool) and 1 <= s[1] <= 65535 for s in values):
                return {}
            out[key] = frozenset((str(s[0]), int(s[1])) for s in values)
        return out
    except Exception:
        return {}


def _open_ports_found(tool: Tool, findings: object) -> dict[str, frozenset[int]]:
    """The tool's ``open_tcp_ports`` for an ok result, checked: address keys,
    port numbers 1-65535. Anything malformed records nothing."""
    hook = getattr(tool, "open_tcp_ports", None)
    if hook is None:
        return {}
    try:
        found = hook(findings)
        out: dict[str, frozenset[int]] = {}
        for address, ports in (found or {}).items():
            key = str(ipaddress.ip_address(address))
            values = list(ports)
            if not all(isinstance(p, int) and not isinstance(p, bool) and 1 <= p <= 65535 for p in values):
                return {}
            out[key] = frozenset(values)
        return out
    except Exception:
        return {}


def _decision(target: object, reason: str, stage: str) -> GateDecision:
    label = target if isinstance(target, str) else f"<{type(target).__name__}>"
    return GateDecision(label, False, reason, stage)


def parameter_schema_of(tool: Tool) -> dict[str, dict[str, Any]]:
    """The tool's ``parameter_schema()``, limited to its ``allowed_parameters``
    and in name order. A tool without the hook offers every allowed parameter
    with no constraint on its value."""
    hook = getattr(tool, "parameter_schema", None)
    if not callable(hook):
        return {name: {} for name in sorted(tool.allowed_parameters)}
    declared = hook()
    return {name: dict(declared[name]) for name in sorted(declared) if name in tool.allowed_parameters}


def _json_safe(value: object, depth: int = 0) -> bool:
    if depth > 4:
        return False
    if value is None or isinstance(value, (str, int, float, bool)):
        return True
    if isinstance(value, (list, tuple)):
        return all(_json_safe(v, depth + 1) for v in value)
    return False


class GatedToolbox:
    def __init__(
        self,
        engagement: Engagement,
        gate: Gate,
        log: AuditLog,
        tools: Iterable[Tool],
        *,
        approver: ApprovalHook | None = None,
        approval_threshold: Risk = Risk.INTRUSIVE,
        activity: Any = None,
        sleep: Callable[[float], None] | None = None,
        egress: EgressGuard | None = None,
        health: HealthRules | None = None,
        probe: Callable[[str, int, float], str] | None = None,
        head: Callable[[str, int, str, str | None, float], str] | None = None,
        watchdog_wait: Callable[[threading.Event, float], bool] | None = None,
        plan_sha256: Callable[[], str | None] | None = None,
    ) -> None:
        """``activity`` (``op06d.activity.ActivityStream``) is told when an
        approval is requested (and holds its lines while the prompt waits) and
        when a tool starts; it gets only redacted parameters. ``sleep`` is the
        wait between a remote tool's status polls (tests pass one that moves
        a fake clock); it is always interruptible by an operator stop.
        ``egress`` is the run's OpenVAS egress gateway (``op06d.egress``): a
        tool whose plugin sets ``egress_gateway`` is refused without it, and
        with it unless the gateway holds this run's allowlist and the egress
        check passed. ``health`` is the run's target health thresholds
        (``op06d.target_health``; default: the bundled file, tightened by the
        engagement's ``target_health``); ``probe`` the confirmation probe's one
        TCP connect (default ``op06d.health_probe.tcp_connect``; tests pass a
        fake), also the watchdog's; ``head`` the watchdog's HTTP HEAD (default
        ``op06d.health_probe.http_head``); ``watchdog_wait(ended, seconds)`` the
        local watchdog's wait, True once the action has ended (default
        ``watchdog_wait_for_end``: ``ended.wait``; tests pass one that skips time).
        ``plan_sha256()`` gives the SHA-256 of the plan the run brief showed (fixed
        planner), part of every approval request's digest."""
        self.__activity = activity
        self.__tools: dict[str, Tool] = {}
        for t in tools:
            if t.name in self.__tools:
                raise ValueError(f"duplicate tool name {t.name!r}")
            self.__tools[t.name] = t
        self.__gate = gate
        self.__log = log
        self.__destructive_ok = bool(engagement.intensity.destructive)
        self.__window = engagement.authorization.window
        self.__approver: ApprovalHook = approver or DenyAllApprover()
        self.__threshold = approval_threshold
        # address -> (tools that reported it, its open TCP ports), from this run's
        # executed actions (open_tcp_ports); read by tools with open_ports_from_run.
        self.__open_ports: dict[str, tuple[tuple[str, ...], frozenset[int]]] = {}
        # (address, requested host name or None) -> (tools that reported it, its (scheme, port)
        # HTTP(S) services), from this run's executed actions (http_services); read by tools with
        # http_services_from_run. The name is None when the address itself was the target.
        self.__http_services: dict[tuple[str, str | None],
                                   tuple[tuple[str, ...], frozenset[tuple[str, int]]]] = {}
        # Long-running remote tools, by tool name: their plugin's declaration.
        registry = active_registry()
        self.__remote: dict[str, LongRunning] = {}
        self.__egress_tools: frozenset[str] = frozenset(
            name for name in self.__tools
            if (plugin := registry.get(name)) is not None and plugin.egress_gateway)
        self.__egress = egress
        for name in self.__tools:
            plugin = registry.get(name)
            if plugin is not None and plugin.long_running is not None:
                self.__remote[name] = plugin.long_running
        self.__intensity = engagement.intensity
        self.__allow_uncapped = frozenset(engagement.intensity.allow_uncapped)
        self.__authorization = {"engagement": engagement.engagement,
                                "authorized_by": engagement.authorization.authorized_by,
                                "signed_scope_ref": engagement.authorization.signed_scope_ref}
        self.__credential_refs = engagement.credential_refs()
        self.__sleep = sleep or interrupt.pause
        self.__plan_sha256 = plan_sha256 or (lambda: None)
        # Target health: the thresholds, the probe, and address -> its latest health
        # event (state suspect or degraded); an address without one is healthy.
        overrides = engagement.target_health.values() if engagement.target_health is not None else None
        self.__health_rules = health if health is not None else load_target_health().tightened(overrides)
        self.__probe = probe or health_probe.tcp_connect
        self.__head = head or health_probe.http_head
        self.__watchdog_wait = watchdog_wait or watchdog_wait_for_end
        self.__health: dict[str, dict[str, Any]] = {}
        self.__max_rps = engagement.intensity.max_rps
        self.__in_scope = tuple(engagement.scope.in_scope)

    # -- read-only description for the system prompt (no callables) ----------
    def describe(self) -> list[dict[str, Any]]:
        out = []
        for t in self.__tools.values():
            schema = parameter_schema_of(t)
            out.append({
                "name": t.name,
                "description": t.description,
                "risk": Risk(t.risk).name,
                "parameters": list(schema),
                "parameter_schema": schema,
            })
        return out

    def redact(self, action: ToolAction) -> dict[str, Any]:
        """The action's parameters as safe to log (used by the loop's records)."""
        tool = self.__tools.get(action.tool) if isinstance(action.tool, str) else None
        sensitive = getattr(tool, "sensitive_parameters", ()) if tool else ()
        return redact_parameters(action.parameters, sensitive)

    # -- target health: read-only ------------------------------------------------
    def quarantined(self) -> tuple[str, ...]:
        """The addresses quarantined as degraded so far, in the order they were."""
        return tuple(a for a, e in self.__health.items() if e["state"] == DEGRADED)

    def all_quarantined(self) -> bool:
        """Whether every in-scope address is quarantined: each listed IP, and
        each address the gate pinned for a listed name. False while nothing is,
        and always with a listed range (its addresses are not known one by
        one). Never raises."""
        try:
            degraded = set(self.quarantined())
            if not degraded:
                return False
            addresses: set[str] = set()
            for entry in self.__in_scope:
                decision = self.__gate.preview_decision(entry)
                if not decision.allowed:
                    continue
                if decision.resolved_ips:
                    addresses.update(str(ipaddress.ip_address(ip)) for ip in decision.resolved_ips)
                    continue
                try:
                    addresses.add(str(ipaddress.ip_address(entry)))
                except ValueError:
                    return False
            return bool(addresses) and addresses <= degraded
        except Exception:
            return False

    # -- the only door --------------------------------------------------------
    def execute(self, action: ToolAction, *, iteration: int,
                not_after: datetime | None = None) -> ExecutionResult:
        """Gate, (approve), run, sanitize, record. Never raises. ``not_after``
        caps the action's deadline (the LLM planner's wall-clock end); the
        authorization window end always bounds it."""
        gate_seqs: list[int] = []
        try:
            result = self.__execute(action, iteration, not_after, gate_seqs)
        except Exception as exc:  # fail closed: nothing ran unless we got past the gate
            result = ExecutionResult(
                action, Outcome.DENIED,
                _decision(action.target if isinstance(action, ToolAction) else None,
                          f"deny: toolbox error ({type(exc).__name__})", STAGE_TOOL),
                executed=False,
            )
        return dataclasses.replace(result, gate_seq=gate_seqs[-1] if gate_seqs else None)

    # -- preview: the same decision, nothing done ---------------------------------
    def preview(self, action: ToolAction, *, not_after: datetime | None = None) -> ActionPreview:
        """What ``execute`` would decide for ``action`` now, before its tool
        runs: the same checks in the same order (validation, destructive
        check, ``refusal_for``, approval reasons, then the gate's window and
        scope by ``Gate.preview_decision``). It writes no audit entry, takes no
        rate slot, never asks the operator and never runs a tool. The rate and
        the operator's answer are decided only when the action runs. Never
        raises: an error refuses the action."""
        try:
            return self.__preview(action, not_after)
        except Exception as exc:
            return ActionPreview(
                str(getattr(action, "tool", "")), str(getattr(action, "target", "")), {},
                PREVIEW_REFUSED, f"deny: toolbox error ({type(exc).__name__})", stage=STAGE_TOOL,
            )

    def __preview(self, action: ToolAction, not_after: datetime | None) -> ActionPreview:
        tool_name = action.tool if isinstance(action, ToolAction) and isinstance(action.tool, str) else ""
        target = action.target if isinstance(action, ToolAction) and isinstance(action.target, str) else ""
        params = self.redact(action) if isinstance(action, ToolAction) else {}
        refusal, tool, risk, needs = self.__before_gate(action, not_after)
        if tool is not None:
            refusal = self.__quarantine_refusal(action) or refusal
        # A tool that works on what this run found (open ports, HTTP(S) services): the
        # plan says which, since they are known only when it runs.
        inputs = _inputs_from_run(tool, action.parameters) if tool is not None else ""
        approved_by_engagement = self.__pre_approval(tool)
        pre = approved_by_engagement["text"] if approved_by_engagement else ""
        if not refusal and tool is not None and tool.name in self.__egress_tools:
            refusal = self.__egress_refusal(action, live=False)
        if refusal:
            return ActionPreview(tool_name, target, params, PREVIEW_REFUSED, refusal, risk, stage=STAGE_TOOL,
                                 inputs=inputs)
        decision = self.__gate.preview_decision(action.target)  # no audit, no rate token
        if not decision.allowed:
            return ActionPreview(tool_name, target, params, PREVIEW_DENIED, decision.reason, risk, needs,
                                 decision.resolved_ips, decision.stage, inputs)
        if needs:
            return ActionPreview(tool_name, target, params, PREVIEW_APPROVAL, approval_text(needs), risk,
                                 needs, decision.resolved_ips, decision.stage, inputs, pre)
        return ActionPreview(tool_name, target, params, PREVIEW_ALLOWED, decision.reason, risk, (),
                             decision.resolved_ips, decision.stage, inputs, pre)

    def __sink(self, action: ToolAction, iteration: int, event: str | None = None,
               approval: tuple[str, ...] = (), pre_approved: str = "", seqs: list[int] | None = None):
        kwargs: dict[str, Any] = {} if event is None else {"event": event}
        if seqs is not None:
            kwargs["on_entry"] = lambda entry: seqs.append(entry.seq)
        parameters: dict[str, Any] = {"iteration": iteration, "params": self.redact(action)}
        if approval:
            parameters["approval"] = list(approval)
        if pre_approved:
            parameters["pre_approved"] = pre_approved
        return self.__log.sink(tool=action.tool, parameters=parameters, **kwargs)

    def __approval_reasons(self, tool: Tool, params: dict[str, Any], risk: Risk) -> tuple[str, ...]:
        """Why this invocation needs the operator: its risk at or above the
        threshold, and/or the reason the tool's ``approval_reason`` hook gives.
        Empty when it needs no approval. A hook that raises or returns
        something unusable asks for approval."""
        reasons: list[str] = []
        if risk >= self.__threshold:
            reasons.append(f"risk {Risk(risk).name}")
        hook = getattr(tool, "approval_reason", None)
        if hook is not None:
            try:
                why = hook(dict(params))
            except Exception:
                why = "approval check failed"
            if why is not None:
                text = " ".join(why.split()) if isinstance(why, str) else ""
                reasons.append(clip(text, 200) if text and text.isprintable() else "approval check failed")
        return tuple(reasons)

    def __tool_refusal(self, tool: Tool, params: dict[str, Any]) -> str | None:
        """Why the tool refuses this invocation (its ``refusal_for`` hook), or
        None. A hook that raises or returns something unusable refuses."""
        hook = getattr(tool, "refusal_for", None)
        if hook is None:
            return None
        try:
            why = hook(dict(params))
        except Exception:
            return "refusal check failed"
        if why is None:
            return None
        text = " ".join(why.split()) if isinstance(why, str) else ""
        return clip(text, 400) if text and text.isprintable() else "refusal check failed"

    def __limits(self, long_running: LongRunning) -> dict[str, Any] | None:
        """The limits the engagement's rate maps to for a remote tool, or None
        when its rate mapping fails or returns something unusable."""
        try:
            return remote.check_limits(long_running.rate_mapping(self.__intensity))
        except Exception:
            return None

    def __uncapped(self, tool: Tool | None) -> LongRunning | None:
        """The declaration of a long-running tool without a packets-per-second cap, or None."""
        long_running = self.__remote.get(tool.name) if tool is not None else None
        return long_running if long_running is not None and not long_running.has_packet_rate_cap else None

    def __pre_approval(self, tool: Tool | None) -> dict[str, Any] | None:
        """For a tool without a packets-per-second cap that the engagement lists in
        ``intensity.allow_uncapped``: who authorized it, its limits and the sentence
        the plan, the activity stream, the audit log and the report show. None otherwise."""
        long_running = self.__uncapped(tool)
        if long_running is None or tool is None or tool.name not in self.__allow_uncapped:
            return None
        limits = self.__limits(long_running) or {}
        auth = self.__authorization
        text = clip(f"pre-approved by the engagement (authorized_by {auth['authorized_by']}, "
                    f"{auth['signed_scope_ref']}): {tool.name} has no packets-per-second cap; "
                    f"max_rps={self.__intensity.max_rps} sets its limits to "
                    f"{remote.limits_text(limits) if limits else 'none'}", 400)
        return {**auth, "limits": dict(limits), "text": text}

    def __remote_refusal(self, tool: Tool) -> str | None:
        """Why a long-running tool is refused: not authorized without a rate cap, or
        not at this engagement's rate; None when it is not refused."""
        long_running = self.__remote.get(tool.name)
        if long_running is None:
            return None
        if self.__uncapped(tool) is not None and tool.name not in self.__allow_uncapped:
            return (f"{UNCAPPED_NOT_AUTHORIZED}: {tool.name} has no packets-per-second cap and the engagement "
                    "does not list it in intensity.allow_uncapped")
        max_rps = self.__intensity.max_rps
        if max_rps < long_running.rate_floor:
            return (f"{RATE_BELOW_FLOOR}: {tool.name} runs at max_rps {long_running.rate_floor} or more, and "
                    f"the engagement sets max_rps {max_rps}")
        if self.__limits(long_running) is None:
            return f"rate_mapping_failed: {tool.name}'s limits could not be set from max_rps {max_rps}"
        return None

    def __invocation_risk(self, tool: Tool, params: dict[str, Any]) -> Risk:
        hook = getattr(tool, "risk_for", None)
        if hook is None:
            return Risk(tool.risk)
        try:
            return max(Risk(tool.risk), Risk(hook(dict(params))))
        except Exception:
            return Risk.EXPLOIT  # cannot classify -> treat as the most dangerous

    def __invocation_destructive(self, tool: Tool, params: dict[str, Any]) -> bool:
        if tool.destructive:
            return True
        hook = getattr(tool, "destructive_for", None)
        if hook is None:
            return False
        try:
            return bool(hook(dict(params)))
        except Exception:
            return True

    def __deadline(self, not_after: datetime | None) -> tuple[datetime, str, float]:
        """``(deadline, which end, seconds left)`` for an action starting now
        (or at the window start, before it opens), on the gate's clock."""
        start, end = self.__window
        deadline, which = end, WINDOW_END
        if not_after is not None and not_after < end:
            deadline, which = not_after, WALL_CLOCK_END
        now = self.__gate.now()
        return deadline, which, seconds_left(deadline, max(now, start))

    def __window_refusal(self, tool: Tool, params: dict[str, Any], not_after: datetime | None,
                         open_ports: tuple[int, ...] | None = None,
                         http_services: tuple[tuple[str, int], ...] | None = None) -> str | None:
        """Why the action does not fit before its deadline, or None. Once the
        window has closed the gate's window denial decides, so this says
        nothing then; once the wall-clock end has passed it refuses."""
        deadline, which, left = self.__deadline(not_after)
        if left + DEADLINE_STOP_LEAD_S <= 0:
            if which == WINDOW_END:
                return None  # the gate denies it: outside the authorized window
            return f"{DEADLINE_PASSED}: the {which} ({deadline.isoformat()}) has passed"
        long_running = self.__remote.get(tool.name)
        if long_running is not None:
            # The deadline stop ends the scan at the deadline less the stop lead: the scan
            # needs its minimum run time before that.
            needed = long_running.min_run_seconds + long_running.stop_lead_seconds
            to_deadline = left + DEADLINE_STOP_LEAD_S
            if to_deadline < needed:
                return clip(f"{WINDOW_TOO_SHORT}: {tool.name} needs {long_running.min_run_seconds}s to run plus "
                            f"its {long_running.stop_lead_seconds}s stop lead ({needed}s) and "
                            f"{max(0, int(to_deadline))}s are left (deadline: the {which}, "
                            f"{deadline.isoformat()})", 500)
        hook = getattr(tool, "window_refusal", None)
        if hook is None:
            return None
        try:
            if open_ports is not None:
                why = hook(dict(params), max(0.0, left), open_ports=open_ports)
            elif http_services is not None:
                why = hook(dict(params), max(0.0, left), http_services=http_services)
            else:
                why = hook(dict(params), max(0.0, left))
        except Exception:
            return f"{WINDOW_TOO_SHORT}: deadline check failed"
        if why is None:
            return None
        text = " ".join(why.split()) if isinstance(why, str) else ""
        if not (text and text.isprintable()):
            return f"{WINDOW_TOO_SHORT}: deadline check failed"
        return clip(f"{text} (deadline: the {which}, {deadline.isoformat()})", 500)

    def __before_gate(self, action: ToolAction, not_after: datetime | None = None,
                      ) -> tuple[str | None, Tool | None, Risk | None, tuple[str, ...]]:
        """The checks before the gate, in order: validation, the destructive
        check, the tool's ``refusal_for``, its ``window_refusal`` for the time
        left before the deadline, then the approval reasons. Returns
        ``(refusal, tool, risk, needs)``; ``refusal`` is the ``deny: ...``
        reason when the action is refused here. ``execute`` and ``preview``
        both use it, so they cannot disagree on the order."""
        problem = self.__validate(action)
        if problem:
            return f"deny: {problem}", None, None, ()
        tool = self.__tools[action.tool]
        risk = self.__invocation_risk(tool, action.parameters)
        if (self.__invocation_destructive(tool, action.parameters)
                and not self.__destructive_ok):
            return ("deny: action is destructive and the engagement does not permit destructive actions",
                    tool, risk, ())
        refusal = (self.__tool_refusal(tool, action.parameters)
                   or self.__remote_refusal(tool)
                   or self.__window_refusal(tool, action.parameters, not_after))
        if refusal:  # before the gate: no rate slot, no approval prompt
            return f"deny: {refusal}", tool, risk, ()
        return None, tool, risk, self.__approval_reasons(tool, action.parameters, risk)

    def __open_ports_at(self, tool: Tool, target: str, address: str) -> tuple[tuple[int, ...] | None, str]:
        """The open TCP ports this run found on ``address`` for a tool that
        probes them, or ``(None, refusal)`` when there are none."""
        if "/" in address:
            return None, (f"{NO_OPEN_PORTS}: {tool.name} probes the open ports of one address, and "
                          f"{target} is a range")
        found = self.__open_ports.get(address)
        if found is None:
            return None, (f"{NO_OPEN_PORTS}: no port scan of {address} completed in this run, so "
                          f"{tool.name} had no open TCP ports to probe there")
        by, ports = found
        if not ports:
            return None, (f"{NO_OPEN_PORTS}: {' and '.join(by)} found no open TCP ports on {address} in "
                          f"this run, so {tool.name} had nothing to probe there")
        return tuple(sorted(ports)), ""

    def __http_services_at(self, tool: Tool, target: str, address: str,
                           hostname: str | None) -> tuple[tuple[tuple[str, int], ...] | None, str]:
        """The HTTP(S) services this run confirmed on ``address`` for
        ``hostname`` (None: for the address itself), for a tool that works on
        them, kept only on a port this run's port scans found open there, or
        ``(None, refusal)`` when there are none."""
        if "/" in address:
            return None, (f"{NO_HTTP_SERVICES}: {tool.name} works on the HTTP(S) services of one "
                          f"address, and {target} is a range")
        where = f"{hostname} ({address})" if hostname else address
        found = self.__http_services.get((address, host_name_key(hostname)))
        if found is None:
            return None, (f"{NO_HTTP_SERVICES}: no HTTP(S) probe of {where} completed in this run, so "
                          f"{tool.name} had no HTTP(S) service to work on there")
        by, services = found
        _, open_ports = self.__open_ports.get(address, ((), frozenset()))
        kept = tuple(sorted(s for s in services if s[1] in open_ports))
        if not kept:
            return None, (f"{NO_HTTP_SERVICES}: {' and '.join(by)} confirmed no HTTP(S) service on "
                          f"{where} in this run, so {tool.name} had nothing to work on there")
        return kept, ""

    def __run_inputs_at(self, tool: Tool, params: Mapping[str, Any], target: str, address: str,
                        hostname: str | None) -> tuple[dict[str, Any] | None, str]:
        """The ``run`` keywords a tool that works on this run's results gets for
        ``address`` (``open_ports``, or ``http_services`` confirmed for
        ``hostname``), ``{}`` for any other tool and for one that works without
        services when there are none, or ``(None, refusal)`` when there is
        nothing to work on."""
        if _ports_from_run(tool):
            ports, why = self.__open_ports_at(tool, target, address)
            return ({"open_ports": ports}, "") if ports is not None else (None, why)
        if _services_from_run(tool):
            services, why = self.__http_services_at(tool, target, address, hostname)
            return ({"http_services": services}, "") if services is not None else (None, why)
        if _optional_services_from_run(tool, params):
            services, _ = self.__http_services_at(tool, target, address, hostname)
            return ({"http_services": services} if services is not None else {}), ""
        return {}, ""

    def __run_inputs_refusal(self, action: ToolAction, tool: Tool, not_after: datetime | None) -> str | None:
        """Before the gate, for a tool that works on this run's results: why it
        is refused (nothing recorded for the address the gate pins, or not
        enough time to work on it), or None. Uses the gate's resolve-once pin
        without a rate token or an audit entry; a target the gate would deny is
        left to the gate."""
        decision = self.__gate.preview_decision(action.target)
        if not decision.allowed:
            return None
        address = decision.resolved_ips[0] if decision.resolved_ips else action.target
        inputs, why = self.__run_inputs_at(tool, action.parameters, action.target, address,
                                           action.target if decision.resolved_ips else None)
        if inputs is None:
            return f"deny: {why}"
        late = self.__window_refusal(tool, action.parameters, not_after, inputs.get("open_ports"),
                                     inputs.get("http_services"))
        return f"deny: {late}" if late else None

    def __egress_refusal(self, action: ToolAction, *, live: bool) -> str | None:
        """Before the gate, for a tool whose packets leave through the egress
        gateway: why it is refused (no gateway, not this run's allowlist, the
        egress check not PASS), or None. A target the gate would deny is left
        to the gate. ``live`` asks the gateway for its active list."""
        decision = self.__gate.preview_decision(action.target)
        if not decision.allowed:
            return None
        address = decision.resolved_ips[0] if decision.resolved_ips else action.target
        if self.__egress is None:
            return (f"deny: {EGRESS_NOT_CONFIGURED}: this run has no egress gateway, so nothing confines "
                    "where the tool's packets go")
        why = self.__egress.refusal(address, live=live)
        return f"deny: {clip(why, 400)}" if why else None

    def __note_run_results(self, tool: Tool, findings: object, hostname: str | None) -> None:
        """Keep the open ports (per address) and the HTTP(S) services (per address
        and ``hostname``, the name the action requested) an ok result reports."""
        for address, ports in _open_ports_found(tool, findings).items():
            by, known = self.__open_ports.get(address, ((), frozenset()))
            self.__open_ports[address] = (by if tool.name in by else (*by, tool.name), known | ports)
        for address, services in _http_services_found(tool, findings).items():
            key = (address, host_name_key(hostname))
            by, seen = self.__http_services.get(key, ((), frozenset()))
            self.__http_services[key] = (by if tool.name in by else (*by, tool.name), seen | services)

    def __execute(self, action: ToolAction, iteration: int, not_after: datetime | None,
                  gate_seqs: list[int]) -> ExecutionResult:
        sink = self.__sink(action, iteration, seqs=gate_seqs)

        refusal, tool, risk, needs = self.__before_gate(action, not_after)
        if tool is not None:  # a quarantined address: before the run inputs and the egress check
            refusal = self.__quarantine_refusal(action) or refusal
        if not refusal and tool is not None and _inputs_from_run(tool, action.parameters):
            refusal = self.__run_inputs_refusal(action, tool, not_after)
        if not refusal and tool is not None and tool.name in self.__egress_tools:
            refusal = self.__egress_refusal(action, live=True)
        if refusal:
            return self.__refuse(action, sink, refusal)
        assert tool is not None and risk is not None
        pre = self.__pre_approval(tool)
        gate_sink = (self.__sink(action, iteration, approval=needs, pre_approved=pre["text"] if pre else "",
                                 seqs=gate_seqs)
                     if needs or pre else sink)
        decision = self.__gate.check(action.target, audit=gate_sink)  # <- the gate
        if not decision.allowed:
            outcome = Outcome.RATE_LIMITED if decision.stage == DENIED_RATE else Outcome.DENIED
            return ExecutionResult(action, outcome, decision, executed=False, risk=risk)
        assert decision.stage == ALLOWED
        if pre is not None:
            # The engagement's pre-approval replaces the operator's answer for the missing rate cap
            # (other approval reasons are still asked below). It must be on record before the tool runs.
            try:
                self.__log.record(
                    EVENT_PRE_APPROVED, target=action.target, tool=action.tool, allowed=True,
                    parameters={"iteration": iteration, "params": self.redact(action),
                                **{k: v for k, v in pre.items() if k != "text"}},
                    reason=pre["text"])
            except Exception:
                return self.__deny_after_gate(action, sink, decision, "deny: audit logging failed", risk)
            decision = dataclasses.replace(decision, reason=f"{decision.reason}; {pre['text']}")

        phase = "approval"
        try:
            if needs:
                why = approval_text(needs)
                request = self.__approval_request(action, risk, needs, iteration)
                asked_about = copy.deepcopy(action)
                if not self.__approved(request):
                    return ExecutionResult(
                        action, Outcome.DECLINED,
                        GateDecision(decision.target, False,
                                     f"deny: operator approval not granted ({why})",
                                     STAGE_APPROVAL, decision.resolved_ips),
                        executed=False, risk=risk,
                    )
                interrupt.checkpoint()  # stopped while the approval was recorded: the action does not run
                # What runs from here on is this copy, checked against what the operator was asked about.
                action = copy.deepcopy(action)
                if not self.__is_approved_action(action, asked_about, request):
                    return self.__deny_after_gate(
                        action, sink, decision,
                        f"deny: {APPROVAL_MISMATCH}: the action changed after the operator was asked", risk)
                decision = dataclasses.replace(
                    decision, reason=f"{decision.reason}; operator approved ({why})")
                # The wait for the operator used some of the time: check the fit again.
                pinned_ip = decision.resolved_ips[0] if decision.resolved_ips else None
                again, _ = self.__run_inputs_at(tool, action.parameters, action.target,
                                                pinned_ip or action.target, action.target if pinned_ip else None)
                late = self.__window_refusal(tool, action.parameters, not_after,
                                             (again or {}).get("open_ports"), (again or {}).get("http_services"))
                if late:
                    reason = f"deny: {late} (after operator approval)"
                    try:
                        sink(decision.target, False, reason)
                    except Exception:
                        reason = "deny: audit logging failed"
                    return ExecutionResult(
                        action, Outcome.DENIED,
                        GateDecision(decision.target, False, reason, STAGE_TOOL, decision.resolved_ips),
                        executed=False, risk=risk,
                    )

            deadline, which, budget = self.__deadline(not_after)

            # Resolve-once: scan exactly the IP the gate approved, never the
            # hostname. ``resolved_ips`` is populated only when ``action.target``
            # was a hostname (scope.py never sets it for an IP/CIDR target), so
            # this also leaves IP/CIDR actions byte-for-byte unchanged.
            scan_target = decision.resolved_ips[0] if decision.resolved_ips else action.target
            hostname = action.target if decision.resolved_ips else None
            # The same pin as the check before the gate, so the same ports or services.
            run_kwargs, why = self.__run_inputs_at(tool, action.parameters, action.target, scan_target, hostname)
            if run_kwargs is None:
                return self.__deny_after_gate(action, sink, decision, f"deny: {why}", risk)
            open_ports = run_kwargs.get("open_ports")
            http_services = run_kwargs.get("http_services")
            inputs = (f"open_tcp_ports={','.join(map(str, open_ports))}" if open_ports
                      else f"http_services={_services_text(http_services, scan_target)}" if http_services
                      else "")
            egress_route: remote.EgressRoute | None = None
            if tool.name in self.__egress_tools:
                # The gate allowed it: one TCP connect from ospd-openvas's network through the
                # gateway to the first open port, once per address, before anything reaches the
                # scanner; then the stand-in the scanner is given in place of the address.
                why = (self.__egress.reach(scan_target, open_ports, target=action.target, iteration=iteration)
                       if self.__egress is not None else f"{EGRESS_NOT_CONFIGURED}: no egress gateway")
                route = self.__egress.route(scan_target) if self.__egress is not None and not why else None
                if route is None and not why:
                    why = f"{EGRESS_ALLOWLIST_MISMATCH}: {scan_target} has no stand-in on the egress gateway"
                if why:
                    return self.__deny_after_gate(action, sink, decision, f"deny: {clip(why, 400)}", risk)
                assert route is not None
                egress_route = remote.EgressRoute(*route)

            # A long-running remote tool: its handle, and its exact target list against the pin.
            remote_run: remote.RemoteRun | None = None
            long_running = self.__remote.get(tool.name)
            if long_running is not None:
                limits = self.__limits(long_running) or {}
                handle: remote.RemoteHandle | None = None
                why = None
                try:
                    handle = long_running.handle_factory(tool, remote.RemoteRequest(
                        scan_target, hostname, dict(action.parameters), dict(limits), deadline,
                        tuple(open_ports or ()), egress_route))
                    if not isinstance(handle, remote.RemoteHandle):
                        raise TypeError("the handle factory did not return a RemoteHandle")
                    listed = remote.planned_targets(handle)
                    pinned = remote.canonical((scan_target,))
                    if listed != pinned:
                        why = (f"{remote.REMOTE_TARGETS_MISMATCH}: {tool.name} would submit {', '.join(listed)}, "
                               f"and the gate pinned {', '.join(pinned)}")
                except Exception as exc:
                    why = (f"{remote.REMOTE_HANDLE_FAILED}: {tool.name}'s remote handle or target list "
                           f"failed ({remote.error_text(exc)})")
                if why is not None:
                    if handle is not None:
                        try:
                            handle.close()
                        except Exception:
                            pass
                    return self.__deny_after_gate(action, sink, decision, f"deny: {clip(why, 400)}", risk)
                assert handle is not None
                remote_run = remote.RemoteRun(
                    plugin=tool.name, handle=handle, pinned=pinned, limits=limits, deadline=deadline,
                    deadline_of=which, stop_lead_seconds=long_running.stop_lead_seconds,
                    poll_interval_s=long_running.poll_interval_s,
                    credentials=[{"name": n, "ref": self.__credential_refs[n][0],
                                  "source": self.__credential_refs[n][1]}
                                 for n in long_running.credential_names if n in self.__credential_refs],
                    clock=self.__gate.now, sleep=self.__sleep,
                    max_result_rows=long_running.max_result_rows,
                    max_result_bytes=long_running.max_result_bytes,
                    pre_approved={k: v for k, v in pre.items() if k != "limits"} if pre else None,
                    record=lambda event, parameters, reason: self.__log.record(
                        event, target=action.target, tool=action.tool,
                        parameters={"iteration": iteration, "params": self.redact(action), **parameters},
                        reason=reason),
                )
                inputs = " ".join(filter(None, (inputs, f"limits={remote.limits_text(limits)}")))

            phase = "tool"
            if self.__activity is not None:
                try:
                    self.__activity.action_started(
                        iteration=iteration, tool=action.tool, target=action.target,
                        parameters=self.redact(action), scan_ip=scan_target if hostname else None,
                        risk=risk.name,
                        inputs=inputs,
                    )
                except Exception:
                    pass  # the console never stops an action
            started = self.__gate.now()
            watchdog = self.__watchdog_for(action, iteration, scan_target, hostname, http_services, not_after)
            if remote_run is not None:
                remote_run.watchdog = watchdog
            remote_detail = remote_error = ""
            after_store: Callable[[], None] | None = None
            with interrupt.deadline_guard(budget) as guard:  # the hard backstop
                if remote_run is not None:
                    # A stop keeps the partial results: drive returns them, and the run
                    # loop's next check ends the run after this action is recorded.
                    try:
                        ended = remote.drive(remote_run, guard)
                        produced = ToolOutput(ended.findings, raw=ended.raw, status=ended.status)
                        after_store = functools.partial(remote.cleanup, remote_run, ended)
                        remote_detail = (f" remote_task={ended.task_id or 'none'}"
                                         + (" partial" if ended.partial else ""))
                        remote_error = _remote_error_detail(ended.findings)
                    except Exception as exc:
                        message = remote.error_text(exc)
                        produced = ToolOutput(
                            {"status": "error", "error": {"code": "tool_exception", "message": message}},
                            raw=f"tool error: {message}", status="error",
                        )
                        remote_error = f"; error: {clip(message, 400)}"
                else:
                    try:
                        with self.__watching(watchdog, guard, started):
                            produced = tool.run(scan_target, dict(action.parameters), hostname=hostname,
                                                deadline=self.__tool_deadline(budget), **run_kwargs)
                    except Exception as exc:
                        produced = ToolOutput(
                            {"status": "error", "error": {"code": "tool_exception",
                                                          "message": f"{type(exc).__name__}: {exc}"}},
                            raw=f"tool error: {type(exc).__name__}: {exc}", status="error",
                        )
            if remote_run is None:
                interrupt.checkpoint()  # stopped while it ran: its output is discarded
        except interrupt.RunInterrupted as stop:
            self.__record_interrupted(action, iteration, phase, stop)
            raise

        if watchdog is not None and watchdog.stopped:
            self.__record_watchdog_stop(action, iteration, watchdog, started, remote=remote_run is not None)
        if remote_run is None and watchdog is not None and guard.cause == interrupt.WATCHDOG:
            produced = self.__watchdog_output(action, produced, watchdog, started)
        elif remote_run is None and (guard.fired or (isinstance(produced, ToolOutput)
                                                     and produced.status == DEADLINE_REACHED)):
            produced = self.__deadline_output(action, iteration, produced, deadline, which, started)
        outcome, status = Outcome.EXECUTED, "ok"
        raw: object
        findings: object
        if isinstance(produced, ToolOutput):
            raw, findings, status = produced.raw, produced.findings, produced.status
            if status != "ok":
                outcome = Outcome.TOOL_ERROR
        else:
            raw = findings = produced
        # Target health reads this result against what the run saw before it.
        seen = dict(self.__open_ports)
        signals = self.__health_signals(tool, findings)
        if watchdog is not None and watchdog.stopped:
            # The watchdog's rounds were the confirmation: a hard signal, no further probe.
            signals.append({"kind": KIND_WATCHDOG, "address": watchdog_address(scan_target),
                            "detail": clip(str(watchdog.stop_reason), 2_000)})
        try:
            seconds = max(0.0, (self.__gate.now() - started).total_seconds())
        except Exception:
            seconds = 0.0
        if outcome is Outcome.EXECUTED:
            self.__note_run_results(tool, findings, hostname)

        sanitized = sanitize_tool_output(
            findings, tool=action.tool, target=action.target,
            audit=self.__sink(action, iteration, EVENT_INJECTION_FLAG),
        )
        recorded = True
        executed_seq: int | None = None
        try:
            entry = self.__log.record_execution(
                tool=action.tool, target=action.target,
                parameters={"iteration": iteration, "params": self.redact(action)},
                status=status,
                detail=f"risk={risk.name} output={sanitized.original_length} chars "
                       f"sha256={sanitized.sha256} raw_sha256={sha256_of(raw)}"
                       + (f" scanned_ip={scan_target}" if hostname else "")
                       + (f" {inputs}" if inputs else "")
                       + remote_detail
                       + (f" {_audit_facts(tool)}" if _audit_facts(tool) else "")
                       + f" deadline={deadline.isoformat()} seconds_left={max(0, int(budget))}"
                       + _coverage_detail(findings)
                       + (" flagged" if sanitized.flagged else "")
                       + remote_error,
            )
            executed_seq = getattr(entry, "seq", None)
        except AuditError:
            recorded = False
        health = self.__judge_health(action, iteration, signals, seen, scan_target, seconds, executed_seq,
                                     not_after) if signals else ()
        return ExecutionResult(action, outcome, decision, True, raw, sanitized, status,
                               recorded, findings, risk, after_store, executed_seq=executed_seq, health=health)

    # -- target health -------------------------------------------------------------
    @staticmethod
    def __health_signals(tool: Tool, findings: object) -> list[dict[str, Any]]:
        """The tool's plugin's ``health_signals`` for this result, checked;
        none when it has no hook or the hook fails."""
        plugin = active_registry().get(tool.name)
        hook = plugin.health_signals if plugin is not None else None
        if hook is None:
            return []
        try:
            return checked_signals(hook(findings))
        except Exception:
            return []

    def __quarantine_refusal(self, action: ToolAction) -> str | None:
        """``deny: target_degraded: ...`` for an action whose pinned address
        is quarantined (or whose range holds one); None otherwise, and for a
        target the gate would deny (the gate decides that)."""
        degraded = self.quarantined()
        if not degraded or not isinstance(action, ToolAction) or not isinstance(action.target, str):
            return None
        decision = self.__gate.preview_decision(action.target)
        if not decision.allowed:
            return None
        hit = None
        if decision.resolved_ips:
            hit = next((a for a in degraded if a == str(decision.resolved_ips[0])), None)
        else:
            try:
                network = ipaddress.ip_network(action.target, strict=False)
                hit = next((a for a in degraded if ipaddress.ip_address(a) in network), None)
            except ValueError:
                hit = None
        if hit is None:
            return None
        e = self.__health[hit]
        return (f"deny: {TARGET_DEGRADED}: {hit} was found degraded at {e['at']} during {e['tool']} on "
                f"{e['target']} (step {e['iteration']}) and is quarantined for the rest of this run; re-assess "
                "it in a new run once the client confirms it has recovered")

    def __judge_health(self, action: ToolAction, iteration: int, signals: list[dict[str, Any]],
                       seen: dict[str, tuple[tuple[str, ...], frozenset[int]]], scan_target: str,
                       seconds: float, executed_seq: int | None,
                       not_after: datetime | None) -> tuple[dict[str, Any], ...]:
        """Per address the signals name: a hard signal, or a soft one on a
        suspect address, quarantines it as degraded; a soft one on a healthy
        address sends the confirmation probe: nothing answers, degraded;
        something answers (or the probe could not be sent), suspect. Each
        change is audited (target_degraded, target_suspect) and returned."""
        events: list[dict[str, Any]] = []
        default = scan_target if "/" not in scan_target else None
        for address, items in by_address(signals, default).items():
            try:
                key = str(ipaddress.ip_address(address))
            except ValueError:
                continue
            previous = self.__health.get(key)
            if previous is not None and previous["state"] == DEGRADED:
                continue
            _, ports = seen.get(key, ((), frozenset()))
            found = assess(items, tool=action.tool, seen_open=ports, seen_alive=bool(ports),
                           max_rps=self.__max_rps, seconds=seconds, rules=self.__health_rules)
            if not found:
                continue
            probe: dict[str, Any] | None = None
            if any(s.level == HARD for s in found) or previous is not None:
                state = DEGRADED
            else:
                probe = self.__confirm(action, iteration, key, ports, scan_target, not_after)
                answered = any(r.get("result") == PROBE_ANSWERED for r in probe.get("results") or [])
                state = SUSPECT if answered or not probe["sent"] else DEGRADED
            events.append(self.__record_health(action, iteration, key, state, found, probe, previous,
                                               executed_seq))
        return tuple(events)

    def __confirm(self, action: ToolAction, iteration: int, address: str, ports: frozenset[int],
                  scan_target: str, not_after: datetime | None) -> dict[str, Any]:
        """The confirmation probe, through the gate (scope, window, rate cap,
        audit): one TCP connect to each port this run saw open on ``address``
        (at most PROBE_MAX_PORTS), one try each, stopping at the first that
        answers; nothing after the action's deadline."""
        chosen = sorted(ports)[:PROBE_MAX_PORTS]
        target = action.target if address == scan_target else address
        sink = self.__log.sink(tool=HEALTH_PROBE, parameters={
            "iteration": iteration, "probe": "tcp_connect", "address": address, "ports": chosen})
        decision = self.__gate.check(target, audit=sink)
        if not decision.allowed and decision.stage == DENIED_RATE:
            # Wait for the rate cap once, then ask again: no extra traffic, only later.
            with contextlib.suppress(Exception):
                self.__sleep(max(0.0, min(decision.retry_after or 1.0, 2.0)))
            decision = self.__gate.check(target, audit=sink)
        out: dict[str, Any] = {"method": "tcp_connect", "ports": chosen, "timeout_s": PROBE_TIMEOUT_S}
        if not decision.allowed:
            return {**out, "sent": False, "why": clip(decision.reason, 300)}
        pinned = str(decision.resolved_ips[0]) if decision.resolved_ips else target
        if pinned != address:
            return {**out, "sent": False, "why": f"the gate pinned {pinned}, not {address}"}
        deadline, which, _ = self.__deadline(not_after)
        results: list[dict[str, Any]] = []
        for port in chosen:
            try:
                left = (deadline - self.__gate.now()).total_seconds()
            except Exception:
                left = 0.0
            timeout = min(PROBE_TIMEOUT_S, left)
            if timeout < 0.5:
                results.append({"port": port, "result": f"not sent: the {which} is too near"})
                continue
            try:
                result = self.__probe(address, port, timeout)
            except Exception as exc:
                result = f"error: {type(exc).__name__}"
            results.append({"port": port, "result": clip(str(result), 200)})
            if result == PROBE_ANSWERED:
                break
        return {**out, "sent": any(not str(r["result"]).startswith("not sent") for r in results),
                "results": results}

    # -- the watchdog ----------------------------------------------------------------
    def __watchdog_for(self, action: ToolAction, iteration: int, scan_target: str, hostname: str | None,
                       services: Iterable[tuple[str, int]] | None,
                       not_after: datetime | None) -> Watchdog | None:
        """The watchdog for one action on one pinned address this run saw open
        ports on (none for a range or an address with none): its rounds probe
        those ports and, when httpx confirmed one, a web service there: the
        action's own first (those it works on, else those confirmed for its
        host name), else any known on the address."""
        address = watchdog_address(scan_target)
        if address is None:
            return None
        _, ports = self.__open_ports.get(address, ((), frozenset()))
        if not ports:
            return None
        chosen = tuple(sorted(ports)[:PROBE_MAX_PORTS])
        _, named = self.__http_services.get((address, host_name_key(hostname)), ((), frozenset()))
        known = {s for (at, _), (_, found) in self.__http_services.items() if at == address for s in found}
        candidates = next((c for c in (sorted(s for s in group if s[1] in ports)
                                       for group in (services or (), named, known)) if c), [])
        service = candidates[0] if candidates else None
        rules = self.__health_rules
        return Watchdog(
            WatchdogRules(float(rules["watchdog_start_seconds"]), float(rules["watchdog_interval_seconds"]),
                          int(rules["watchdog_silent_rounds"])),
            functools.partial(self.__watchdog_round, action, iteration, address, chosen, service, hostname,
                              not_after))

    @contextlib.contextmanager
    def __watching(self, watchdog: Watchdog | None, guard: interrupt.DeadlineGuard,
                   started: datetime) -> Iterator[None]:
        """While a local tool runs: the watchdog's rounds on their own thread,
        which stops the tool through the deadline guard (cause ``watchdog``).
        The tool is never slowed or paused; at its end a round in flight is
        waited for (at most ``WATCHDOG_JOIN_S``)."""
        if watchdog is None:
            yield
            return
        ended = threading.Event()

        def elapsed() -> float:
            try:
                return max(0.0, (self.__gate.now() - started).total_seconds())
            except Exception:
                return 0.0

        thread = threading.Thread(
            target=watchdog.run_local, name="op06d-watchdog", daemon=True,
            args=(lambda seconds: self.__watchdog_wait(ended, seconds), elapsed,
                  lambda: guard.stop(interrupt.WATCHDOG)))
        thread.start()
        try:
            yield
        finally:
            ended.set()
            thread.join(WATCHDOG_JOIN_S)

    def __watchdog_round(self, action: ToolAction, iteration: int, address: str, ports: tuple[int, ...],
                         service: tuple[str, int] | None, hostname: str | None, not_after: datetime | None,
                         n: int, ran_s: float) -> dict[str, Any]:
        """One watchdog round, through the gate (scope, window, rate cap, audit):
        a TCP connect to each of ``ports`` and one HEAD to ``service``. A
        refused or rate-capped round is not sent and waits for the next one: the
        watchdog never waits on the tool's behalf. Audited as ``watchdog_round``."""
        url = f"{service[0]}://{_url_host(address)}:{service[1]}/" if service else None
        rnd: dict[str, Any] = {"n": n, "ran_s": int(ran_s), "address": address, "ports": list(ports)}
        sink = self.__log.sink(tool=WATCHDOG_PROBE, parameters={
            "iteration": iteration, "watchdog": True, "round": n, "address": address, "ports": list(ports),
            **({"head": url} if url else {})})
        decision = self.__gate.check(action.target, audit=sink)
        if not decision.allowed:
            return {**rnd, "sent": False, "why": clip(decision.reason, 300)}
        pinned = str(decision.resolved_ips[0]) if decision.resolved_ips else action.target
        if pinned != address:
            return {**rnd, "sent": False, "why": f"the gate pinned {pinned}, not {address}"}
        deadline, which, _ = self.__deadline(not_after)

        def left() -> float:
            try:
                return (deadline - self.__gate.now()).total_seconds()
            except Exception:
                return 0.0

        results: list[dict[str, Any]] = []
        for port in ports:
            timeout = min(PROBE_TIMEOUT_S, left())
            if timeout < 0.5:
                results.append({"port": port, "result": f"not sent: the {which} is too near"})
                continue
            try:
                result = self.__probe(address, port, timeout)
            except Exception as exc:
                result = f"error: {type(exc).__name__}"
            results.append({"port": port, "result": clip(str(result), 200)})
        head: dict[str, Any] | None = None
        if service is not None:
            timeout = min(HEAD_TIMEOUT_S, left())
            if timeout < 0.5:
                head = {"url": url, "result": f"not sent: the {which} is too near"}
            else:
                try:
                    said = self.__head(address, service[1], service[0], hostname, timeout)
                except Exception as exc:
                    said = f"error: {type(exc).__name__}"
                head = {"url": url, "result": clip(str(said), 200)}
        rnd.update(sent=True, results=results, **({"head": head} if head else {}))
        verdict = round_verdict(rnd)
        try:
            self.__log.record(EVENT_WATCHDOG_ROUND, target=action.target, tool=action.tool, parameters={
                "iteration": iteration, "round": n, "ran_s": int(ran_s), "address": address, "results": results,
                **({"head": head} if head else {}), "verdict": verdict}, reason=clip(round_text(rnd), 600))
        except AuditError:
            pass  # the action's own action_executed entry fails the same way and ends the run
        return rnd

    def __record_watchdog_stop(self, action: ToolAction, iteration: int, watchdog: Watchdog,
                               started: datetime, *, remote: bool) -> None:
        try:
            ran = max(0, int((self.__gate.now() - started).total_seconds()))
        except Exception:
            ran = 0
        kept = "its partial results are kept" if remote else "its partial output is not used"
        try:
            self.__log.record(EVENT_WATCHDOG_STOP, target=action.target, tool=action.tool, parameters={
                "iteration": iteration, "params": self.redact(action), "ran_s": ran, **watchdog.summary()},
                reason=clip(f"stopped after {ran}s: the target stopped answering ({watchdog.stop_reason}); "
                            f"{kept}", 2_000))
        except AuditError:
            pass  # the action_executed entry below fails the same way and ends the run

    def __watchdog_output(self, action: ToolAction, produced: object, watchdog: Watchdog,
                          started: datetime) -> ToolOutput:
        """A local tool the watchdog stopped: status ``target_unresponsive``, and
        no findings from its partial output (kept as raw evidence only)."""
        try:
            ran = max(0, int((self.__gate.now() - started).total_seconds()))
        except Exception:
            ran = 0
        message = (f"{action.tool} on {action.target} was stopped by the watchdog after {ran}s: the target "
                   f"stopped answering ({watchdog.stop_reason}). Its partial output is not used, so what this "
                   f"action would have assessed on {action.target} was not covered.")
        raw = produced.raw if isinstance(produced, ToolOutput) else produced
        return ToolOutput({"status": "error", "error": {"code": TARGET_UNRESPONSIVE, "message": clip(message, 2_000)}},
                          raw=raw, status=TARGET_UNRESPONSIVE)

    def __record_health(self, action: ToolAction, iteration: int, address: str, state: str,
                        found: list[Any], probe: dict[str, Any] | None, previous: dict[str, Any] | None,
                        executed_seq: int | None) -> dict[str, Any]:
        """Keep and audit one address's new health state."""
        try:
            at = self.__gate.now().astimezone(timezone.utc).isoformat()
        except Exception:
            at = datetime.now(timezone.utc).isoformat()
        named = f"{address} ({action.target})" if action.target != address else address
        event: dict[str, Any] = {
            "address": address, "state": state, "at": at, "tool": action.tool, "target": action.target,
            "iteration": iteration, "executed_seq": executed_seq,
            "signals": [s.as_dict() for s in found], "probe": probe,
            "thresholds": self.__health_rules.as_dict(),
        }
        if previous is not None:
            event["previously"] = {k: previous.get(k) for k in ("state", "at", "tool", "target", "iteration",
                                                                 "audit_seq")}
        what = signals_text(found)
        if state == DEGRADED:
            why = (f"{named} degraded during {action.tool} (step {iteration}): {what}"
                   + (f"; {probe_text(probe)}, nothing answered" if probe else "")
                   + ("; it was already suspect" if previous is not None else "")
                   + "; quarantined: no further action is sent to it in this run")
        else:
            why = (f"{named} suspect after {action.tool} (step {iteration}): {what}; {probe_text(probe)}; "
                   "testing continues, and the next such signal quarantines it")
        try:
            entry = self.__log.record(
                EVENT_TARGET_DEGRADED if state == DEGRADED else EVENT_TARGET_SUSPECT,
                target=action.target, tool=action.tool, parameters={**event}, reason=clip(why, 2_000))
            event["audit_seq"] = getattr(entry, "seq", None)
        except AuditError:
            event["audit_seq"] = None  # still quarantined: the next audit write ends the run
        event["reason"] = clip(why, 2_000)
        self.__health[address] = event
        return dict(event)

    @staticmethod
    def __deny_after_gate(action: ToolAction, sink, decision: GateDecision, reason: str,
                          risk: Risk) -> ExecutionResult:
        """An action the gate allowed, refused before its tool runs: audited and denied."""
        try:
            sink(decision.target, False, reason)
        except Exception:
            reason = "deny: audit logging failed"
        return ExecutionResult(
            action, Outcome.DENIED,
            GateDecision(decision.target, False, reason, STAGE_TOOL, decision.resolved_ips),
            executed=False, risk=risk,
        )

    @staticmethod
    def __tool_deadline(budget: float) -> datetime:
        """The deadline as the tool reads it: the same budget, on the system
        clock the wrappers size their timeouts by (in a run, the gate's clock
        is the system clock, so this is the window or wall-clock end)."""
        return datetime.now(timezone.utc) + timedelta(seconds=budget + DEADLINE_STOP_LEAD_S)

    def __deadline_output(self, action: ToolAction, iteration: int, produced: object,
                          deadline: datetime, which: str, started: datetime) -> ToolOutput:
        """The result of an action stopped at its deadline: status
        ``deadline_reached``, a ``deadline_reached`` audit entry, and no
        findings from its partial output (kept as raw evidence only)."""
        try:
            ran = max(0, int((self.__gate.now() - started).total_seconds()))
        except Exception:
            ran = 0
        message = (f"{action.tool} on {action.target} was stopped at the {which} "
                   f"({deadline.isoformat()}) after {ran}s, before it finished. Its partial output "
                   f"is not used, so what this action would have assessed on {action.target} was "
                   "not covered.")
        try:
            self.__log.record(
                EVENT_DEADLINE_REACHED, target=action.target, tool=action.tool,
                parameters={"iteration": iteration, "params": self.redact(action),
                            "deadline": deadline.isoformat(), "deadline_of": which, "ran_s": ran},
                reason=f"stopped at the {which} ({deadline.isoformat()}) after {ran}s",
            )
        except AuditError:
            pass  # the action_executed entry below fails the same way and ends the run
        raw = produced.raw if isinstance(produced, ToolOutput) else produced
        return ToolOutput(
            {"status": "error", "error": {"code": DEADLINE_REACHED, "message": message}},
            raw=raw, status=DEADLINE_REACHED,
        )

    def __record_interrupted(self, action: ToolAction, iteration: int, phase: str,
                             stop: interrupt.RunInterrupted) -> None:
        """The action in flight when the operator stopped the run: not executed,
        nothing stored for it, its partial output discarded."""
        stop.in_flight = {"tool": action.tool, "target": action.target, "iteration": iteration,
                          "phase": phase}
        what = "waiting for operator approval" if phase == "approval" else "running"
        try:
            self.__log.record(
                EVENT_ACTION_INTERRUPTED, target=action.target, tool=action.tool,
                parameters={"iteration": iteration, "params": self.redact(action), "phase": phase,
                            **stop.stop.as_dict()},
                reason=f"stopped by {stop.stop.name} while {what}; partial output discarded"
                       if phase == "tool" else f"stopped by {stop.stop.name} while {what}; not run",
            )
        except AuditError:
            pass  # stopping anyway; the run_interrupted entry follows if the log still works

    def __refuse(self, action: ToolAction, sink, reason: str) -> ExecutionResult:
        stage = STAGE_TOOL
        try:
            sink(action.target if isinstance(action.target, str) else repr(action.target), False, reason)
        except Exception:
            stage, reason = DENIED_AUDIT, "deny: audit logging failed"
        return ExecutionResult(
            action, Outcome.DENIED, _decision(action.target, reason, stage), executed=False
        )

    def __validate(self, action: ToolAction) -> str | None:
        if not isinstance(action, ToolAction):
            return "action is not a ToolAction"
        if not isinstance(action.tool, str) or action.tool not in self.__tools:
            return "unknown tool"
        t = action.target
        if (not isinstance(t, str) or not t or len(t) > MAX_TARGET_CHARS
                or t != t.strip() or not t.isprintable()):
            return "malformed target"
        params = action.parameters
        if not isinstance(params, dict) or not all(isinstance(k, str) for k in params):
            return "parameters must be an object with string keys"
        tool = self.__tools[action.tool]
        extra = set(params) - set(tool.allowed_parameters)
        if extra:
            return f"parameters not allowed for {action.tool}: {sorted(extra)}"
        if not all(_json_safe(v) for v in params.values()):
            return "parameter values must be strings, numbers, booleans or lists of those"
        if len(json.dumps(params, default=repr)) > MAX_PARAMETERS_CHARS:
            return "parameters too large"
        check = getattr(tool, "validate_parameters", None)
        if check is not None:
            try:
                why = check(dict(params))
            except Exception:
                why = "parameter validation failed"
            if why:
                return f"invalid parameters for {action.tool}: {why}"
        return None

    def __digest(self, action: ToolAction, risk: Risk, needs: tuple[str, ...], request_id: str) -> str:
        return request_digest(
            run_id=self.__log.run_id, request_id=request_id, tool=action.tool, target=action.target,
            parameters=self.redact(action), risk=risk, approval_reasons=needs, plan_sha256=self.__plan_sha256())

    def __approval_request(self, action: ToolAction, risk: Risk, needs: tuple[str, ...],
                           iteration: int) -> ApprovalRequest:
        request_id = uuid.uuid4().hex
        return ApprovalRequest(
            iteration, action.tool, action.target, self.redact(action), Risk(risk), action.reason, needs,
            request_id, self.__digest(action, risk, needs, request_id),
        )

    def __is_approved_action(self, action: ToolAction, asked_about: ToolAction, request: ApprovalRequest) -> bool:
        """Whether ``action`` is the one ``request`` asked about: the same
        digest, with its risk and reasons worked out again. The digest covers
        redacted parameters, so their values are also compared with the copy
        taken before the prompt (``asked_about``)."""
        try:
            tool = self.__tools[action.tool]
            risk = self.__invocation_risk(tool, action.parameters)
            needs = self.__approval_reasons(tool, action.parameters, risk)
            return (action == asked_about
                    and self.__digest(action, risk, needs, request.request_id) == request.request_digest)
        except Exception:
            return False

    def __approved(self, request: ApprovalRequest) -> bool:
        iteration, safe, risk, needs = (request.iteration, request.parameters, request.risk,
                                        request.approval_reasons)
        prompting = contextlib.nullcontext()
        if self.__activity is not None:
            try:
                self.__activity.approval_requested(
                    iteration=iteration, tool=request.tool, target=request.target, parameters=safe,
                    risk=Risk(risk).name, reason=request.reason, needs=needs,
                )
                prompting = self.__activity.prompting()
            except Exception:
                prompting = contextlib.nullcontext()
        try:
            # An operator stop ends the wait at once; the stream holds its lines meanwhile.
            with prompting, interrupt.interruptible():
                granted = self.__approver.approve(request) is True
        except Exception:
            granted = False
        interrupt.checkpoint()  # a stop wins over any answer, and is not recorded as one
        reason = (f"operator {'approved' if granted else 'declined'} {Risk(risk).name} action "
                  f"({approval_text(needs)})")
        parameters: dict[str, Any] = {
            "iteration": iteration, "params": safe, "approval": list(needs), "request_id": request.request_id,
            "request_digest": request.request_digest,
            **(getattr(self.__approver, "last_origin", None)
               or {"channel": interrupt.CHANNEL_CLI, "principal": interrupt.os_user()})}
        # A prompting approver keeps the answer as read (after Backspace/Delete): it is said back
        # on the console line and kept here, clipped; None when nothing was answered.
        answer = getattr(self.__approver, "last_answer", _NOT_ASKED)
        if answer is not _NOT_ASKED:
            parameters["answer_read"] = clip_answer(answer) if isinstance(answer, str) else None
        asked = getattr(self.__approver, "last_asked", None)
        if asked is not None and callable(getattr(asked, "audit", None)):
            parameters.update(asked.audit())  # typed-ahead input discarded, re-asks
        try:  # an approval that cannot be recorded does not count
            self.__log.record(
                EVENT_APPROVAL, target=request.target, tool=request.tool,
                parameters=parameters, allowed=granted, reason=reason,
            )
        except AuditError:
            return False
        return granted


def default_tools(
    engagement: Engagement,
    *,
    nuclei_template_dir: str | None = None,
    nuclei_templates_pin: str = "",
    nuclei_curated_ids: Mapping[str, Risk] | None = None,
    planner: str = "fixed",
) -> list[Tool]:
    """The tools of the registered plugins, configured from the engagement.
    Only delegates to ``op06d.registry.build_tools``, which constructs them;
    the keyword names are those of the run's template-directory options.
    nuclei is left out without a pinned template directory; with
    ``planner="llm"``, so is every fixed-plan-only tool."""
    from op06d.registry import build_tools

    options = {"nuclei": {"curated_ids": nuclei_curated_ids}} if nuclei_curated_ids is not None else None
    return build_tools(engagement, template_dir=nuclei_template_dir,
                       templates_pin=nuclei_templates_pin, options=options, planner=planner)
