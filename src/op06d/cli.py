# SPDX-License-Identifier: AGPL-3.0-or-later
"""The ``op06d`` CLI.

``op06d run --engagement <file> --out <dir>`` takes an engagement file to
a client report in one command, wiring together every finished piece of the
pipeline: the engagement loader, the guardrail gate (window, scope, rate,
resolve-once DNS), the registered tools (``op06d.registry``: nmap and nuclei,
via ``GatedToolbox`` only - this module imports no concrete tool class or
plugin module), the audit log, the normalizer,
the evidence store, and the report renderer.

**The run brief.** Before the first action, ``op06d run`` always prints the
same preview ``op06d plan`` prints (``op06d.preflight``), built on the run's
own gate (its resolve-once pins) and its own plan, then asks EXIT / RUN NOW.
EXIT is the default: only the answer ``run`` starts the actions; Enter, any
other answer, EOF, the timeout (``--approval-timeout``) or no terminal ends the
run as ``exited`` with nothing run (exit status 3). ``--run-now`` answers RUN NOW
in advance. Either answer is an audit entry (``run_brief``).

``op06d plan --engagement <file>`` is the preflight: what ``run`` would do
with the same engagement and planner options, computed by ``preflight_engagement``
(``op06d.preflight``) without running a tool, calling a model, taking a rate
slot or writing anything.

``op06d preflight`` and ``op06d postflight`` are the launch checks: a fixed
sequence of checks before and after a run (``op06d.launch_checks``, on the
core in ``op06d.launch``), each stopping at the first one that is not PASS.
This module only renders their events (text, or JSON lines with ``--json``);
bad arguments exit 3, not argparse's 2.

``op06d launcher`` prints the host launcher (``op06d.host_launcher``), a file
that runs on the host without OP-06D and drives those commands through
Docker, stamped with this version; ``op06d launch-info`` prints the facts
about an engagement file it asks for (``op06d.launch_info``). This module
never imports the launcher: it reads the file.

The console entry point (``pyproject.toml``: ``op06d = "op06d.entry:main"``)
starts ``op06d web`` itself (``op06d.web_command``), so the web UI's process
never loads this module, and passes every other command to ``main()`` below.

**The control folder.** ``--control DIR`` (``op06d.control``) lets another process
ask the run to stop. The run brief and every approval then ask for a one-time code
instead of ``run`` or ``y``. ``op06d worker`` (``op06d.worker``) calls ``run_engagement``
for the web UI, which then gives those answers through the same folder.

**Gate is the only door.** Every action here goes through
``GatedToolbox.execute`` - never a tool directly. ``--planner fixed`` (the
default) runs the deterministic ``plan_recon`` below.

``--planner llm`` runs the ``Orchestrator`` loop with a model adapter from
``op06d.llm`` against the same gated toolbox, evidence store and report.
See docs/llm-planner.md.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import posixpath
import sqlite3
import sys
import uuid
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

from op06d import __version__, children, reader, remote, web_command, writer_lock
from op06d.activity import MODES as ACTIVITY_MODES, ActivityStream, clip_answer, say_answer
from op06d.approval import (
    DIGEST_SHOWN, Asked, CodeAsked, ConsoleApprover, ask, ask_code, enable_line_editing,
)
from op06d.audit import (
    EVENT_FINDING_RERECORDED,
    EVENT_PLANNER_CONFIG,
    EVENT_REMOTE_TASKS_RECOVERED,
    EVENT_RUN_BRIEF,
    EVENT_RUN_FAILED,
    EVENT_RUN_INTERRUPTED,
    EVENT_RUN_RECOVERED,
    EVENT_RUN_STARTED,
    DAMAGE_DESCRIPTIONS,
    AuditError,
    AuditLog,
    AuditLogDamaged,
    NothingToRecover,
    inspect_log,
    read_log,
    recover_log,
    segment_name,
)
from op06d.closing import ClosedRun, close_run
from op06d.control import (
    BRIEF_COMMANDS, RUN_NOW, STATE_BRIEF, AnnouncingApprover, ControlError, ControlFolder, WebApprover, WebRun,
    prepare_control_dir,
)
from op06d.egress import (
    EVENT_EGRESS_ALLOWLIST_CLEARED,
    TOOL_GATEWAY,
    EgressGuard,
    GatewayClient,
    check_address,
    clear_recorded,
)
from op06d.engagement import Engagement, EngagementError, load_engagement, read_credential
from op06d.evidence import (
    STATUS_COMPLETED,
    STATUS_CRASHED,
    STATUS_EXITED,
    STATUS_FAILED,
    STATUS_INCOMPLETE,
    STATUS_INTERRUPTED,
    STATUS_REFUSED,
    STATUS_RUNNING,
    STATUS_TARGETS_DEGRADED,
    EvidenceError,
    EvidenceStore,
)
from op06d.gate import Gate
from op06d.interrupt import CHANNEL_CLI, RunInterrupted, Stop, StopController, os_user
from op06d.llm import (
    ANTHROPIC_PRICES_PER_MTOK,
    LOCAL_RUNTIMES,
    PROVIDERS,
    LLMConfigError,
    LLMSettings,
    action_reply,
    build_llm,
    check_settings,
)
from op06d.model_profiles import ModelProfile, ProfileError, load_model_profiles
from op06d.normalize import SeverityMapping, normalize_execution_result
from op06d.orchestrator import LLM, Orchestrator, RunLimits, CHARS_PER_TOKEN, status_for
from op06d.preflight import (
    Preflight, brief_plan, compute_preflight, llm_summary, plan_sha256, preflight_for, render_preflight,
)
from op06d.redaction import scrub_text
from op06d.report import SEVERITY_ORDER
from op06d.resolve import Resolver, system_resolver
from op06d.scope import evaluate_scope
from op06d.finding_merge import DEFAULT_FINDING_MERGE_PATH, FindingMergeError, MergeRules, load_finding_merge
from op06d.severity_mapping import DEFAULT_SEVERITY_MAPPING_PATH, SeverityMappingError, load_severity_mapping
from op06d.target_health import (
    DEFAULT_TARGET_HEALTH_PATH,
    DEGRADED,
    TARGETS_DEGRADED,
    TargetHealthError,
    load_target_health,
)
from op06d.targets import Preview, TargetPlan, opted_in_for, plan_targets
from op06d.toolplugin import active_registry
from op06d.toolchain import ToolchainError, load_toolchain, resolve_run_toolchain, version_text
from op06d.writer_lock import WriterLockError, WriterLockHeld, describe_holder
from op06d.tools import (
    ApprovalHook,
    DenyAllApprover,
    GatedToolbox,
    Outcome,
    Tool,
    ToolAction,
    default_tools,
    redact_parameters,
)

__all__ = [
    "plan_recon", "RunSummary", "run_engagement", "preflight_engagement", "build_parser", "main",
    "PlannerPolicyError",
    "PLANNERS", "DEFAULT_LLM_LIMITS", "EXIT_CODE_EXITED", "RUN_NOW_ANSWER", "BriefAnswer", "ask_run_now",
]

PLANNERS = ("fixed", "llm")
DEFAULT_LLM_LIMITS = dict(
    max_iterations=25, max_actions=20, max_wall_clock_seconds=3_600.0, max_tokens=1_000_000,
)
# The exit status of a run that ended with EXIT at the run brief (0 is a run that
# finished, 2 an error, 130/143 an operator stop).
EXIT_CODE_EXITED = 3
# The one answer at the run brief that starts the actions (case-insensitive).
RUN_NOW_ANSWER = "run"


class PlannerPolicyError(Exception):
    """The requested planner configuration is refused before the run starts."""


class OutputDirectoryError(Exception):
    """The output directory cannot safely hold the report, evidence and audit log."""


# Pseudo filesystems a container mounts that never persist anything.
_EPHEMERAL_MOUNT_ROOTS = ("/proc", "/sys", "/dev")


def mount_points(mountinfo: str) -> list[str]:
    """Mount points from /proc/self/mountinfo text (field 5, octal escapes decoded)."""
    points = []
    for line in mountinfo.splitlines():
        fields = line.split()
        if len(fields) > 4:
            points.append(fields[4].encode().decode("unicode_escape"))
    return points


def on_mounted_volume(path: str, points: Iterable[str]) -> bool:
    """True if ``path`` is on a mount other than the container's root
    filesystem and the pseudo filesystems, i.e. on a volume or bind mount
    that outlives the container."""
    path = posixpath.normpath(path)  # container paths are POSIX paths
    for point in points:
        if point == "/" or any(point == r or point.startswith(r + "/") for r in _EPHEMERAL_MOUNT_ROOTS):
            continue
        if path == point or path.startswith(point.rstrip("/") + "/"):
            return True
    return False


def prepare_output_dir(out_dir: Path, *, require_volume: bool = False, mountinfo: str | None = None) -> None:
    """Create ``out_dir`` and prove it is writable before any action runs: the
    audit log written there is the liability record. In the container image
    (``require_volume``) it must also be on a mounted volume, so a ``--rm``
    container cannot take the audit log with it."""
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        probe = out_dir / f".op06d-write-test-{os.getpid()}"
        with open(probe, "x", encoding="utf-8") as f:
            f.write("ok")
        probe.unlink()
    except OSError as exc:
        raise OutputDirectoryError(
            f"the output directory {out_dir} is not writable ({exc.strerror or exc}); nothing was run. "
            "In the container image, mount a host directory read-write and pass --user with its owner."
        ) from None
    if require_volume:
        if mountinfo is None:
            try:
                mountinfo = Path("/proc/self/mountinfo").read_text(encoding="utf-8")
            except OSError:
                mountinfo = ""
        if not on_mounted_volume(str(out_dir.resolve()), mount_points(mountinfo)):
            raise OutputDirectoryError(
                f"the output directory {out_dir} is inside the container, not on a mounted volume, "
                "so the report, evidence and audit log would be lost with the container; nothing "
                "was run. Mount a host directory (e.g. -v \"$PWD/out:/out\") and pass --out /out."
            )


def plan_recon(engagement: Engagement, preview: Preview | None = None) -> list[ToolAction]:
    """Deterministic recon plan, built from ``engagement.scope.in_scope``: each
    registered plugin's plan steps in plugin order (an nmap service scan per
    address or range, then httpx, ffuf and a nuclei default-tag scan per host by
    ``intensity.name_and_ip``; see ``op06d.targets``). Entries are grouped by
    address only with ``preview`` (``Gate.preview``, the gate's resolve-once
    pin); without it, every hostname and IP is planned on its own. A ``*.``
    wildcard entry is a scope *pattern*, not a concrete host, so it is not
    scanned; a per-entry step (httpx, ffuf, nuclei) cannot target a range.

    Kept as a standalone function (engagement in, actions out) so the LLM
    planner can replace it without touching the run wiring below."""
    return list(plan_targets(engagement, preview).actions)


@dataclass(frozen=True)
class RunSummary:
    run_id: str
    report_html_path: Path
    report_pdf_path: Path | None
    evidence_db_path: Path
    audit_log_path: Path
    executed: int
    denied: int
    declined: int
    tool_errors: int
    severity_counts: dict[str, int] = field(default_factory=dict)
    pdf_warning: str | None = None
    planner: str = "fixed"
    termination: str | None = None
    status: str = STATUS_COMPLETED
    interrupted: Stop | None = None  # the operator stop that ended the run, if any
    brief: dict | None = None  # the run brief's answer (the run_brief audit entry's parameters)
    # The operator stop received during the run, even one that came after the run
    # was closed (then the status is the run's own and the exit status the stop's).
    stop_requested: Stop | None = None

    @property
    def exit_code(self) -> int:
        stop = self.interrupted or self.stop_requested
        if stop is not None:
            return stop.exit_code
        return EXIT_CODE_EXITED if self.status == STATUS_EXITED else 0


_ERROR_CHARS = 300


def _one_line(exc: BaseException) -> str:
    """An exception as one scrubbed line: its class and message, clipped."""
    text = " ".join(scrub_text(str(exc)).split())
    text = f"{type(exc).__name__}: {text}" if text else type(exc).__name__
    return text if len(text) <= _ERROR_CHARS else text[:_ERROR_CHARS - 3] + "..."


def _annotate(exc: BaseException, run_id: str, report: Path | None, *, closed: bool) -> None:
    """Attach the run to an exception leaving run_engagement, for the error line."""
    try:
        exc.op06d_run = (run_id, report, closed)  # type: ignore[attr-defined]
    except (AttributeError, TypeError):
        pass


def _close_command(db: Path | str, run_id: str) -> str:
    return f"op06d runs --db {db} --close {run_id}"


def _select_approver(
    *, non_interactive: bool, stdin_isatty: bool, stdout_isatty: bool, timeout: float,
    code: bool = False, print_fn: Callable[[str], None] = print,
) -> ApprovalHook:
    """SAFETY: an unattended, piped, or explicitly non-interactive run must
    NEVER auto-approve an intrusive action. ``ConsoleApprover`` is reachable
    only when both stdin and stdout are real terminals and the operator did
    not ask for ``--non-interactive``; every other case gets
    ``DenyAllApprover``. ``code``: each approval needs its one-time code."""
    if non_interactive or not stdin_isatty or not stdout_isatty:
        return DenyAllApprover()
    return ConsoleApprover(timeout=timeout, code=code, print_fn=print_fn)


def _code_printer(activity: ActivityStream | None) -> Callable[[str], None]:
    """Where a prompt with a one-time code is printed: stdout, which is a
    terminal in such a run; in jsonl mode stderr, if that is one too."""
    def write(text: str) -> None:
        aside = activity is not None and activity.mode == "jsonl" and sys.stderr.isatty()
        print(text, file=sys.stderr if aside else sys.stdout, flush=True)
    return write


def _planner_settings(eng: Engagement, planner_mode: str,
                      llm_settings: LLMSettings | None) -> LLMSettings | None:
    """The resolved LLM settings for ``--planner llm`` (None for the fixed
    planner), refused when the engagement does not allow the provider. Shared
    by ``run`` and ``plan`` so both refuse the same settings the same way."""
    if planner_mode != "llm":
        return None
    if llm_settings is None:
        raise PlannerPolicyError("--planner llm needs an LLM provider (--llm-provider or --planner-profile)")
    refusal = eng.provider_refusal(llm_settings.provider, "planner")
    if refusal is not None:
        raise PlannerPolicyError(refusal)
    try:
        resolved = llm_settings.resolved()
        check_settings(resolved)
    except LLMConfigError as exc:
        raise PlannerPolicyError(scrub_text(str(exc))) from None
    return resolved


@dataclass(frozen=True)
class BriefAnswer:
    """The answer at the run brief. ``source``: ``prompt``, ``--run-now``, ``web`` or
    ``no terminal``; ``answer``: ``run``, ``exit``, ``empty`` (Enter), ``eof``,
    ``timeout``, or ``-`` when nothing was asked; with a one-time code ``code``
    (the right one was typed) or ``wrong_codes`` instead of ``run``. ``read``: the answer as read,
    after Backspace/Delete (None when nothing was read). ``asked``: how the
    prompt ended (re-asks, typed-ahead input discarded); None when not asked.
    ``request``: the ``request_id`` and ``request_digest`` of a prompt with a code, or
    of a question to the web UI. ``origin``: who answered there (``WebAnswer.origin``)."""
    run_now: bool
    source: str
    answer: str
    read: str | None = None
    asked: Asked | CodeAsked | None = None
    request: dict[str, str] = field(default_factory=dict)
    origin: dict[str, Any] = field(default_factory=dict)

    def why(self, timeout: float) -> str:
        """Why the run ended with EXIT, as the audit entry and the report say it."""
        return {
            "exit": "the operator answered exit",
            "empty": "the operator pressed Enter (EXIT is the default)",
            "eof": "the prompt's input ended (EOF)",
            "timeout": f"no answer within {timeout:.0f}s",
            "wrong_codes": "three wrong codes were typed",
        }.get(self.answer, "there was no terminal to answer and --run-now was not given")


BRIEF_ANSWERS = (RUN_NOW_ANSWER, "exit")


def ask_run_now(*, timeout: float, input_fn: Callable[..., str] | None = None,
                prompt: Callable[[str], None] | None = None, prompt_in_input: bool = False) -> BriefAnswer:
    """Ask EXIT / RUN NOW with the prompts' timed read (``op06d.approval.ask``).
    Only ``run`` answers RUN NOW; ``exit``, Enter, EOF and no answer are EXIT;
    any other answer is asked again. ``input_fn`` None reads the terminal. With
    ``prompt_in_input`` the prompt is passed to the read (``input``), so that
    line editing (``readline``) knows where the answer starts."""
    text = (f"EXIT / RUN NOW? Type {RUN_NOW_ANSWER} and press Enter to RUN NOW. exit, Enter, "
            f"or no answer within {timeout:.0f}s EXITs, and nothing is run. [EXIT]: ")
    write = prompt or (lambda message: print(message, end="", flush=True))
    asked = ask(text, accepted=BRIEF_ANSWERS, again=f"type {RUN_NOW_ANSWER} to RUN NOW or exit (Enter EXITs). "
                                                     "[EXIT]: ",
                timeout=timeout, write=write, input_fn=input_fn, prompt_in_input=prompt_in_input)
    answer = asked.word if asked.outcome == "accepted" else asked.outcome
    return BriefAnswer(answer == RUN_NOW_ANSWER, "prompt", answer, asked.line, asked)


def ask_brief_code(what: str, digest: str, *, timeout: float, input_fn: Callable[..., str] | None = None,
                   prompt: Callable[[str], None] | None = None, prompt_in_input: bool = False) -> BriefAnswer:
    """``ask_run_now`` for a run with a control folder: only the one-time code
    the prompt shows answers RUN NOW (``op06d.approval.ask_code``). ``what`` says
    what the brief covers."""
    asked = ask_code(
        lambda code: (f"brief : {what}\ndigest: {digest[:DIGEST_SHOWN]}\ncode  : {code}\n"
                      f"EXIT / RUN NOW? No answer within {timeout:.0f}s EXITs. After EXIT nothing is run.\n"
                      "Type the code to RUN NOW (Enter, n or exit: EXIT) [EXIT]: "),
        again="type the code shown above to RUN NOW or exit (Enter EXITs). [EXIT]: ", timeout=timeout,
        write=prompt or (lambda message: print(message, end="", flush=True)), input_fn=input_fn,
        prompt_in_input=prompt_in_input)
    answer = {"accepted": "code", "declined": "exit"}.get(asked.outcome, asked.outcome)
    return BriefAnswer(asked.code_ok, "prompt", answer, None, asked)


def _brief_digest(request_id: str, run_id: str, preview: Preflight) -> str:
    """The digest of the run brief's request: the run, the request and what the
    brief showed (the fixed planner's plan, or the LLM planner's settings)."""
    shown = ({"plan_sha256": plan_sha256(preview)} if preview.planner == "fixed" else {"llm": preview.llm})
    body = {"kind": "run_brief", "run_id": run_id, "request_id": request_id, "planner": preview.planner, **shown}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                                     default=str).encode("ascii")).hexdigest()


def _check_control(*, run_now: bool, non_interactive: bool, terminal: bool) -> None:
    if run_now or non_interactive:
        raise ControlError(f"--control cannot be used with {'--run-now' if run_now else '--non-interactive'}: the "
                           "operator answers with one-time codes in this terminal. Nothing was run")
    if not terminal:
        raise ControlError("--control needs a terminal on stdin and stdout: the operator answers with one-time "
                           "codes there. Nothing was run")


def preflight_engagement(
    engagement_path: str | Path,
    *,
    planner_mode: str = "fixed",
    template_dir: str | None = None,
    templates_pin: str = "",
    tools: Iterable[Tool] | None = None,
    llm_settings: LLMSettings | None = None,
    limits: RunLimits | None = None,
    max_iterations: int = DEFAULT_LLM_LIMITS["max_iterations"],
    resolver: Resolver | None = None,
    clock: Callable[[], datetime] | None = None,
) -> Preflight:
    """What ``run_engagement`` would do with these arguments, without doing it:
    the same engagement validation, planner settings, tools, gate and plan, and
    for each planned action the decision the run would make before its tool
    runs (``op06d.preflight``). No tool runs, no model is built or called, no
    rate slot is taken and nothing is written. ``tools``, ``resolver`` and
    ``clock`` are injection points for tests."""
    if planner_mode not in PLANNERS:
        raise PlannerPolicyError(f"planner must be one of {PLANNERS}")
    eng = load_engagement(engagement_path)
    settings = _planner_settings(eng, planner_mode, llm_settings)
    toolset = list(tools) if tools is not None else default_tools(
        eng, nuclei_template_dir=template_dir, nuclei_templates_pin=templates_pin, planner=planner_mode,
    )
    run_limits = None
    if settings is not None:
        run_limits = limits or RunLimits(
            max_actions=DEFAULT_LLM_LIMITS["max_actions"],
            max_wall_clock_seconds=DEFAULT_LLM_LIMITS["max_wall_clock_seconds"],
            max_tokens=DEFAULT_LLM_LIMITS["max_tokens"],
            max_output_tokens=settings.max_output_tokens,
        )
    kwargs: dict = {}
    if clock is not None:
        kwargs["now"] = clock
    try:
        return compute_preflight(
            eng,
            # The toolbox the run builds, on the preview's gate and a log that refuses every
            # write; its approver never says yes, and only preview/describe are called on it.
            lambda gate, log: GatedToolbox(eng, gate, log, toolset, approver=DenyAllApprover(),
                                           egress=_egress_guard(eng, _egress_tools([t.name for t in toolset]))),
            resolver=resolver or system_resolver, planner=planner_mode, llm_settings=settings,
            limits=run_limits, max_iterations=max_iterations, **kwargs,
        )
    except ValueError as exc:  # the run's own settings checks (e.g. context too small)
        raise PlannerPolicyError(str(exc)) from None


def _egress_tools(names: Iterable[str]) -> frozenset[str]:
    """The tools whose packets leave only through the egress gateway (their plugin's ``egress_gateway``)."""
    registry = active_registry()
    return frozenset(name for name in names
                     if (plugin := registry.get(name)) is not None and plugin.egress_gateway)


def _egress_guard(eng: Engagement, names: frozenset[str]) -> EgressGuard | None:
    """The run's egress guard, from the first such tool's ``tool_options``; None without one."""
    if not names:
        return None
    return EgressGuard.from_options(eng.tool_options_for(min(names)))


def _egress_addresses(actions: Iterable[ToolAction], names: frozenset[str], gate: Gate) -> list[str]:
    """The addresses the egress tools' planned actions scan: the gate's pin of a
    hostname, or the IP itself; a target the gate would deny, or a range, adds none."""
    out: list[str] = []
    for action in actions:
        if action.tool not in names:
            continue
        decision = gate.preview_decision(action.target)
        if not decision.allowed:
            continue
        address = decision.resolved_ips[0] if decision.resolved_ips else action.target
        try:
            out.append(check_address(address))
        except ValueError:
            continue  # a range: refused as no_open_ports, never loaded
    return out


def run_engagement(
    engagement_path: str | Path,
    out_dir: str | Path,
    *,
    template_dir: str | None = None,
    templates_pin: str = "",
    tool_versions: dict[str, str] | None = None,
    formats: Sequence[str] = ("html",),
    non_interactive: bool = False,
    approval_timeout: float = 120.0,
    tools: Iterable[Tool] | None = None,
    approver: ApprovalHook | None = None,
    planner: Callable[[Engagement], list[ToolAction]] | None = None,
    clock: Callable[[], datetime] | None = None,
    resolver: Resolver | None = None,
    stdin_isatty: bool | None = None,
    stdout_isatty: bool | None = None,
    planner_mode: str = "fixed",
    llm_settings: LLMSettings | None = None,
    llm: LLM | None = None,
    limits: RunLimits | None = None,
    max_iterations: int = DEFAULT_LLM_LIMITS["max_iterations"],
    orchestrator_options: dict | None = None,
    require_output_volume: bool = False,
    notice: Callable[[str], None] | None = None,
    stop_controller: StopController | None = None,
    activity: ActivityStream | None = None,
    run_now: bool = False,
    brief_input: Callable[[], str] | None = None,
    brief_prompt: Callable[[str], None] | None = None,
    severity_mapping_path: str = DEFAULT_SEVERITY_MAPPING_PATH,
    finding_merge_path: str = DEFAULT_FINDING_MERGE_PATH,
    target_health_path: str = DEFAULT_TARGET_HEALTH_PATH,
    egress: EgressGuard | None = None,
    control: str | Path | None = None,
    web: WebRun | None = None,
    engagement_sha256: str | None = None,
) -> RunSummary:
    """One engagement file to a client report.

    ``tools``, ``approver``, ``clock``, ``resolver``, ``stdin_isatty``/
    ``stdout_isatty`` are injection points for tests: a fake tool list
    removes the need for any real subprocess or network access, a fake
    resolver removes the need for a real DNS lookup (so a hostname-in-scope
    test can still exercise the resolve-once ``dns_pinned`` audit entry
    deterministically), a fake approver or clock makes the approval/timing
    behavior deterministic, and the tty overrides let a test exercise the
    interactive-vs-unattended selection without a real terminal. Production
    callers (the CLI) leave all of them ``None`` for the real wiring.

    ``planner`` (fixed mode, tests only) replaces the fixed plan; left
    ``None``, the run plans with ``op06d.targets.plan_targets`` against the
    gate's pins and reports each merged address group before any action.
    ``notice`` receives the ``run_id:`` line (both planners, before any
    action), those start-up lines and the ``plan:`` line (default: printed to
    stdout).

    Once the run exists, SIGINT and SIGTERM stop it cleanly
    (``op06d.interrupt``): the tool in flight is terminated, the run is closed
    as ``interrupted`` with the audit log hash, and the partial report is
    written; the summary's ``interrupted`` carries the signal. ``stop_controller``
    (tests) replaces the default controller.

    ``activity`` (``op06d.activity.ActivityStream``) receives every audit entry
    from the run's start as it is written, and the console-only events (plan,
    approval requests, action starts, finding counts, report paths); with it,
    the start-up lines are stream lines instead of plain ones. The caller
    closes it.

    The run brief: after those lines and before the first action, the run
    prints the same preview as ``op06d plan`` (on this run's gate and plan) and
    asks EXIT / RUN NOW, waiting ``approval_timeout`` seconds. ``run_now``
    answers RUN NOW in advance. Without it, a run with no terminal on stdin and
    stdout ends with EXIT. On EXIT nothing runs and the run is closed as
    ``exited``. ``brief_input`` and ``brief_prompt`` (tests) replace ``input``
    and the prompt's output.

    ``control`` is the control folder (``op06d.control``): another process can ask
    the run to stop there, and the run brief and every approval ask for a one-time
    code. It needs a terminal and refuses ``run_now`` and ``non_interactive``
    (``ControlError``, before anything is written). Without it there is no folder
    and no thread. With ``web`` (only ``op06d.worker`` passes it) the run brief and the
    approvals are answered through that folder instead, and no terminal is needed.

    ``engagement_sha256``: the file must have this SHA-256, or nothing runs
    (``EngagementError``).

    The output directory must be writable (and, with ``require_output_volume``,
    on a mounted volume), or nothing runs (``OutputDirectoryError``).

    The severity mapping (``severity_mapping_path``, default the bundled
    ``severity_mapping.json``) is loaded first; if it cannot be loaded or is
    invalid, nothing runs (``SeverityMappingError``). So are the finding merge
    rules (``finding_merge_path``, default the bundled ``finding_merge.json``;
    ``FindingMergeError``), and the target health thresholds
    (``target_health_path``, default the bundled ``target_health.json``,
    tightened by the engagement's ``target_health``; ``TargetHealthError``).

    Target health (``op06d.target_health``): an address the toolbox finds
    degraded is quarantined for the rest of the run; the findings of the action
    that showed it are marked in the store, and the report leaves them out of
    its counts. When every in-scope address is quarantined, the run ends with
    status and termination ``targets_degraded``.
    """
    if planner_mode not in PLANNERS:
        raise PlannerPolicyError(f"planner must be one of {PLANNERS}")
    is_tty_in = sys.stdin.isatty() if stdin_isatty is None else stdin_isatty
    is_tty_out = sys.stdout.isatty() if stdout_isatty is None else stdout_isatty
    control_dir: Path | None = None
    if web is not None and (control is None or run_now or approver is not None):
        raise ControlError("a run for the web UI needs the control folder, and its answers come only from there. "
                           "Nothing was run")
    if control is not None:
        if web is None:
            _check_control(run_now=run_now, non_interactive=non_interactive, terminal=is_tty_in and is_tty_out)
        control_dir = prepare_control_dir(control, out_dir)
    severity_mapping: SeverityMapping = load_severity_mapping(severity_mapping_path)
    merge_rules: MergeRules = load_finding_merge(finding_merge_path)
    out_dir = Path(out_dir)
    if planner_mode == "fixed":
        prepare_output_dir(out_dir, require_volume=require_output_volume)
    eng = load_engagement(engagement_path, sha256=engagement_sha256)
    health_rules = load_target_health(target_health_path).tightened(
        eng.target_health.values() if eng.target_health is not None else None)

    settings = _planner_settings(eng, planner_mode, llm_settings)

    toolset = list(tools) if tools is not None else default_tools(
        eng, nuclei_template_dir=template_dir, nuclei_templates_pin=templates_pin, planner=planner_mode,
    )
    if settings is not None and llm is None:
        try:
            llm = build_llm(settings, tool_names=[t.name for t in toolset])
        except LLMConfigError as exc:
            raise PlannerPolicyError(scrub_text(str(exc))) from None

    prepare_output_dir(out_dir, require_volume=require_output_volume)
    # One writer per output folder (op06d.writer_lock): taken before the audit log is
    # opened, so a second run on this folder sends and writes nothing; held until the
    # run is closed and its report written, and released on every way out.
    writer = writer_lock.acquire(out_dir, command="op06d run", engagement=eng.engagement)
    try:
        try:
            log = AuditLog.for_engagement(eng, out_dir / "audit", clock=clock)
        except AuditLogDamaged as exc:
            exc.op06d_recover = (out_dir, eng.engagement)  # type: ignore[attr-defined]
            raise
        # Resolve-once DNS, wired in via audit_pin. The run brief shows the pins taken so far.
        pins: list[tuple[str, tuple[str, ...]]] = []

        def pin(hostname: str, resolved_ips) -> None:
            pins.append((hostname, tuple(resolved_ips)))
            log.record_dns_pin(hostname, resolved_ips)

        gate = Gate(eng, resolver=resolver or system_resolver, audit_pin=pin)

        line_editing = False
        if is_tty_in and is_tty_out and brief_input is None and web is None:
            line_editing = enable_line_editing()  # visible Backspace, Delete and cursor keys at both prompts
        hook = approver if approver is not None else _select_approver(
            non_interactive=non_interactive, stdin_isatty=is_tty_in, stdout_isatty=is_tty_out,
            timeout=approval_timeout, code=control_dir is not None,
            print_fn=_code_printer(activity) if control_dir is not None else print,
        )
        stop = stop_controller or StopController()
        folder: ControlFolder | None = None
        if web is not None:
            hook = announcer = WebApprover(approval_timeout)
        elif control_dir is not None:
            hook = announcer = AnnouncingApprover(hook, approval_timeout)
        # The OpenVAS egress gateway (op06d.egress): loaded and checked before the brief,
        # cleared when the run closes. ``egress`` is a test's guard with fake sockets.
        egress_names = _egress_tools([t.name for t in toolset])
        if egress is None:
            egress = _egress_guard(eng, egress_names)
        elif not egress_names:
            egress = None
        shown_plan: str | None = None  # the SHA-256 of the plan the brief showed (fixed planner)
        box = GatedToolbox(eng, gate, log, toolset, approver=hook, activity=activity, egress=egress,
                           health=health_rules, plan_sha256=lambda: shown_plan)
        if hasattr(llm, "set_reply_format"):
            # The same description the planner prompt is built from. The toolbox is the only
            # reader of the tools, so the model adapter gets their parameter schemas from it.
            try:
                parameters = {t["name"]: t["parameter_schema"] for t in box.describe()}
                llm.set_reply_format(action_reply(list(parameters), parameters))
            except LLMConfigError as exc:
                raise PlannerPolicyError(scrub_text(str(exc))) from None

        db_path = out_dir / "evidence.db"
        store = EvidenceStore(db_path)
        print_line = notice or (lambda line: print(line, flush=True))
        # A run still recorded as running is another run in progress, or one whose process
        # died before closing it. Nothing is done to it here: the operator decides.
        for other in store.list_runs():
            if other.status == STATUS_RUNNING:
                line = (f"notice: run {other.run_id} (started {other.started_at}) is recorded as running in "
                        f"{db_path}. If no op06d process is still using it, close it with: "
                        f"{_close_command(db_path, other.run_id)}")
                if activity is not None and activity.mode == "jsonl":
                    print(line, file=sys.stderr, flush=True)  # stdout stays one JSON object per line
                else:
                    print_line(line)
        versions = dict(tool_versions or {})
        if templates_pin:
            versions.setdefault("templates_pin", templates_pin)
        run_limits: RunLimits | None = None
        if settings is not None:
            run_limits = limits or RunLimits(
                max_actions=DEFAULT_LLM_LIMITS["max_actions"],
                max_wall_clock_seconds=DEFAULT_LLM_LIMITS["max_wall_clock_seconds"],
                max_tokens=DEFAULT_LLM_LIMITS["max_tokens"],
                max_output_tokens=settings.max_output_tokens,
            )
        if activity is not None:
            # From here every audit entry is also a line of the live activity stream.
            activity.run_info = {
                "engagement": eng.engagement,
                "window_end": eng.authorization.window[1].isoformat(),
                "provider": settings.provider if settings else None,
                "model": settings.model if settings else None,
                "limits": ({"max_iterations": max_iterations, **run_limits.as_dict()} if run_limits
                           else {"max_rps": eng.intensity.max_rps}),
            }
            log.add_observer(activity.on_audit)
        run_id = store.start_run(eng, audit_log_path=str(log.path), tool_versions=versions, clock=clock)
        writer.update(run_id=run_id)
        log.set_run(run_id)  # from here every audit entry carries parameters.run_id, until the run is closed
        if egress is not None:
            egress.bind(record=log.record, store=lambda record: store.record_egress(run_id, record))
        try:
            log.record(EVENT_RUN_STARTED, parameters={
                           "run_id": run_id, "planner": planner_mode,
                           "console_allowed_providers": list(eng.allowed_providers("console"))},
                       reason=f"run {run_id} started ({planner_mode} planner)")
        except AuditError:
            pass  # the log is now unusable, so the gate refuses every action below

        def say(line: str, kind: str = "") -> None:
            """Start-up lines. With the activity stream, the run_id and scope lines
            come from their audit entries and the plan line is a stream line."""
            if activity is None:
                print_line(line)
            elif kind == "plan":
                activity.plan(line)

        say(f"run_id: {run_id}")

        if control_dir is not None:
            stop.outside = True
            folder = ControlFolder(
                control_dir, run_id, engagement=eng.engagement, stop=stop, record=log.record,
                say=activity.control if activity is not None else (lambda line: print(f"control: {line}",
                                                                                       file=sys.stderr, flush=True)),
                web=web is not None)
            announcer.control = folder
            if web is not None:
                web.started(run_id)

        def show(lines: Sequence[str]) -> None:
            """The run brief's lines: stream events with the activity stream (JSON
            objects in jsonl mode), plain lines otherwise (also with --quiet)."""
            if activity is not None:
                activity.brief(lines)
            else:
                for line in lines:
                    print_line(line)

        def brief_answer(preview: Preflight) -> BriefAnswer:
            """Show the brief and get the answer. The prompt goes to stdout, or to
            stderr in jsonl mode, so stdout stays one JSON object per line."""
            lines = render_preflight(preview, run=True)
            show(lines)
            if web is not None:
                return web_answer(preview, lines)
            if run_now:
                return BriefAnswer(True, "--run-now", "-")
            if not (is_tty_in and is_tty_out):
                show(["nothing was run: EXIT / RUN NOW needs a terminal on stdin and stdout; "
                      "add --run-now to run unattended"])
                return BriefAnswer(False, "no terminal", "-")
            to_stderr = activity is not None and activity.mode == "jsonl"
            if folder is not None:  # the code goes to a terminal only, and stderr may not be one
                to_stderr = to_stderr and sys.stderr.isatty()
            write = brief_prompt or (lambda text: print(text, end="", flush=True,
                                                         file=sys.stderr if to_stderr else sys.stdout))
            held = activity.prompting() if activity is not None else contextlib.nullcontext()
            # With line editing on stdout, readline writes the prompt itself, so it knows
            # where the answer starts and redraws it correctly (not in jsonl mode: there
            # the prompt goes to stderr).
            prompt_in_input = line_editing and not to_stderr and brief_prompt is None
            # An operator stop (Ctrl+C, SIGTERM) ends the wait at once: the run is
            # closed as interrupted, with every planned action listed as not run.
            with held, stop.interruptible():
                if folder is None:
                    answer = ask_run_now(timeout=approval_timeout, input_fn=brief_input, prompt=write,
                                         prompt_in_input=prompt_in_input)
                else:
                    request_id = uuid.uuid4().hex
                    digest = _brief_digest(request_id, run_id, preview)
                    pending = {"kind": "run_brief", "request_id": request_id, "digest": digest, "tool": None,
                               "target": None, "risk": None, "reasons": ["the run brief: EXIT or RUN NOW"]}
                    what = (f"{len(preview.actions)} action(s), plan sha256 {plan_sha256(preview)[:DIGEST_SHOWN]}"
                            if preview.planner == "fixed" else "the LLM planner, within the limits above")
                    with folder.waiting(STATE_BRIEF, pending, approval_timeout):
                        answer = ask_brief_code(what, digest, timeout=approval_timeout, input_fn=brief_input, prompt=write,
                                                prompt_in_input=prompt_in_input)
                    answer = replace(answer, request={"request_id": request_id, "request_digest": digest})
            stop.check()  # a stop wins over the answer
            return answer

        def web_answer(preview: Preflight, lines: Sequence[str]) -> BriefAnswer:
            """Wait for RUN NOW or EXIT from the web UI, which shows ``lines``."""
            assert folder is not None
            request_id = uuid.uuid4().hex
            digest = _brief_digest(request_id, run_id, preview)
            folder.show_brief(request_id, digest, lines)
            show([f"waiting for RUN NOW or Exit in the web UI, for {approval_timeout:.0f}s at most"])
            with stop.interruptible():
                given = folder.ask(STATE_BRIEF, {"kind": "run_brief", "request_id": request_id, "digest": digest},
                                   BRIEF_COMMANDS, approval_timeout)
            return BriefAnswer(given.command == RUN_NOW, "web", given.command,
                               request={"request_id": request_id, "request_digest": digest}, origin=given.origin())

        def record_brief(answer: BriefAnswer, preview: Preflight) -> dict:
            nonlocal shown_plan
            entry = {"run_id": run_id, "decision": "run_now" if answer.run_now else "exit",
                     "source": answer.source, "answer": answer.answer, "planner": planner_mode,
                     "channel": CHANNEL_CLI, "principal": os_user(), **answer.request, **answer.origin}
            if answer.source == "prompt":
                entry["answer_read"] = clip_answer(answer.read) if answer.read is not None else None
                if answer.asked is not None:
                    entry.update(answer.asked.audit())
            if preview.planner == "fixed":
                plan = brief_plan(preview)
                shown_plan = plan_sha256(preview)
                entry.update(actions=len(plan), plan_sha256=shown_plan, plan=plan)
            else:
                entry.update(actions=None, llm=preview.llm)
            said = say_answer(answer.read)
            why = (f"RUN NOW from {answer.source}{said}" if answer.run_now
                   else f"EXIT: {answer.why(approval_timeout)}; nothing was run{said}")
            try:
                log.record(EVENT_RUN_BRIEF, tool="operator", parameters=entry, allowed=answer.run_now,
                           reason=why)
            except AuditError:
                pass  # the log is now unusable, so the gate refuses every action below
            if activity is None:
                print_line(f"brief: {why}")
            return entry

        def exited(answer: BriefAnswer, not_run: Sequence[ToolAction]) -> None:
            store.record_interruption(run_id, {
                "brief": "exit", "source": answer.source, "answer": answer.answer,
                "answer_read": clip_answer(answer.read) if answer.read is not None else None,
                **(answer.asked.audit() if answer.asked is not None else {}),
                "why": answer.why(approval_timeout), "at": datetime.now(timezone.utc).isoformat(),
                "planner": planner_mode,
                "not_run": [{"tool": a.tool, "target": a.target, "parameters": redact_parameters(a.parameters)}
                            for a in not_run],
            })

        executed = denied = declined = tool_errors = 0

        def record(result, i: int) -> None:
            nonlocal executed, denied, declined, tool_errors
            action_id = store.record_action(run_id, result, iteration=i)

            if result.outcome is Outcome.TOOL_ERROR:
                tool_errors += 1
            elif result.outcome is Outcome.EXECUTED:
                executed += 1
            elif result.outcome in (Outcome.DENIED, Outcome.RATE_LIMITED):
                denied += 1
            elif result.outcome is Outcome.DECLINED:
                declined += 1

            if result.executed:
                normalized = normalize_execution_result(result, engagement=eng.engagement, scope=eng.scope,
                                                        severity_mapping=severity_mapping)
                first = store.record_findings(run_id, action_id, normalized, on_rerecorded=lambda change: log.record(
                    EVENT_FINDING_RERECORDED, tool=result.action.tool, target=result.action.target,
                    parameters={"iteration": i, **change},
                    reason=f"{change['title']} ({change['finding_id']}) recorded again by a later action; "
                           f"changed: {', '.join(change['changed'])}").seq)
                for event in result.health:
                    # Target health: kept as it happened. The findings this action recorded first are
                    # marked when it showed its address degraded; the findings rows stay as they are.
                    store.record_health_event(run_id, action_id, event)
                    if event.get("state") == DEGRADED:
                        store.mark_degraded_findings(
                            run_id, [f for f in first if _finding_address(normalized, f) in
                                     (event.get("address"), None)],
                            reason=f"collected by {result.action.tool} on {result.action.target} (step {i}), "
                                   f"the action that showed {event.get('address')} degraded",
                            audit_seq=event.get("audit_seq"))
                if result.after_store is not None:
                    result.after_store()  # a remote tool's cleanup on its service, now that it is stored
                if activity is not None:
                    counts: dict[str, int] = {}
                    for f in {f.finding_id: f for f in normalized.findings}.values():  # as stored: one per ID
                        counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
                    ordered = {s: counts[s] for s in SEVERITY_ORDER if s in counts}
                    activity.action_recorded(iteration=i, outcome=result.outcome.value,
                                             status=result.status, severity_counts=ordered)

        def planner_row(outcome) -> dict:
            return {
                **planner_info, "iterations": outcome.iterations, "actions": outcome.actions,
                "termination": outcome.termination.value, "input_tokens": outcome.input_tokens,
                "output_tokens": outcome.output_tokens,
                **({"failure_cause": outcome.failure} if outcome.failure else {}),
                **({"output_mode": llm.output_mode} if hasattr(llm, "output_mode") else {}),
            }

        termination: str | None = None
        brief_record: dict | None = None
        planner_info: dict = {}
        planned: tuple[ToolAction, ...] = ()
        done = 0  # fixed planner: actions that finished
        interrupted: RunInterrupted | None = None
        status = STATUS_COMPLETED
        error: BaseException | None = None
        exiting = False
        closed: ClosedRun | None = None

        def record_stop(exc: RunInterrupted, in_flight: dict | None, not_run: Sequence[ToolAction]) -> None:
            interruption = {
                **exc.stop.as_dict(), "planner": planner_mode, "in_flight": in_flight,
                "not_run": [{"tool": a.tool, "target": a.target,
                             "parameters": redact_parameters(a.parameters)} for a in not_run],
            }
            try:
                log.record(
                    EVENT_RUN_INTERRUPTED, tool="orchestrator",
                    parameters={"run_id": run_id, **interruption},
                    reason=(f"run stopped by {exc.stop.name}; closed as interrupted" if exc.stop.outside else
                            f"run stopped by the operator ({exc.stop.name}); closed as interrupted"),
                )
            except AuditError:
                pass  # the run is still closed below; the log hash records what was written
            store.record_interruption(run_id, interruption)

        def settle(current: str) -> str:
            """A stop that came after the last check, during the closing steps,
            still closes a finished run as interrupted."""
            nonlocal interrupted
            if folder is not None:
                folder.end()  # from here nothing more is recorded: the log's hash is taken next
            if stop.requested is None or current not in (STATUS_COMPLETED, STATUS_INCOMPLETE):
                return current
            interrupted = RunInterrupted(stop.requested)
            record_stop(interrupted, None, planned[done:])
            return STATUS_INTERRUPTED

        def record_failure(exc: BaseException) -> None:
            failure = {"failed": True, "error": type(exc).__name__, "message": _one_line(exc),
                       "at": datetime.now(timezone.utc).isoformat(), "planner": planner_mode}
            try:
                log.record(EVENT_RUN_FAILED, tool="op06d", parameters={"run_id": run_id, **failure},
                           reason=f"internal error ({type(exc).__name__}); run closed as failed")
            except AuditError:
                pass  # the log no longer accepts writes; the store still records the failure
            try:
                store.record_interruption(run_id, failure)
            except Exception:
                pass  # closing the run below reports what cannot be written

        # From here SIGINT and SIGTERM stop the run cleanly (op06d.interrupt); a second
        # one during the shutdown below exits at once. Every tool process started from
        # here is recorded for the run until it exits (op06d.children), and every
        # remote task until its scan ends (op06d.remote).
        with stop.active(), children.recording(
            lambda **kw: store.record_child(run_id, **kw), store.clear_child,
        ), remote.recording(
            lambda **kw: store.record_remote_task(run_id, **kw), store.clear_remote_task,
        ):
            try:
                if folder is not None:
                    folder.start()
                if settings is None:
                    if planner is None:
                        target_plan = plan_targets(eng, gate.preview)
                        store.record_address_plan(run_id, target_plan.as_dict())
                        for group in target_plan.groups:
                            say(group.notice())
                            try:
                                log.record_address_group(group.as_dict(), mode=target_plan.mode,
                                                         notice=group.notice())
                            except AuditError:
                                pass  # the log is now unusable, so the gate refuses every action below
                    else:
                        target_plan = TargetPlan(eng.intensity.name_and_ip, tuple(planner(eng)), (), opted_in_for(eng))
                    say(target_plan.plan_line(), "plan")
                    planned = target_plan.actions
                    # The egress gateway: this run's allowlist (the egress tools' pinned addresses) and
                    # the out-of-scope check, before the brief, so the brief shows their outcome.
                    egress_lines: list[str] = []
                    if egress is not None:
                        egress_lines = egress.open(
                            run_id, _egress_addresses(planned, egress_names, gate), eng.authorization.window[1],
                            in_scope=lambda address: evaluate_scope(address, eng.scope).allowed)
                    # The run brief: this plan, on this gate's pins, decided as box.execute will decide it.
                    preview = preflight_for(eng, box, at=datetime.now(timezone.utc), pins=pins, plan=target_plan,
                                            egress=egress_lines)
                    answer = brief_answer(preview)
                    brief_record = record_brief(answer, preview)
                    if not answer.run_now:
                        status = STATUS_EXITED
                        exited(answer, planned)
                        planned = ()
                    if folder is not None and answer.run_now:
                        folder.running()
                    if activity is not None and planned:
                        activity.set_total(len(planned))
                    for i, action in enumerate(planned, start=1):
                        stop.check()
                        record(box.execute(action, iteration=i), i)
                        done = i
                        if box.all_quarantined():
                            # Every in-scope address is quarantined: nothing left may be sent.
                            termination, status = TARGETS_DEGRADED, STATUS_TARGETS_DEGRADED
                            store.record_interruption(run_id, {
                                TARGETS_DEGRADED: True, "at": datetime.now(timezone.utc).isoformat(),
                                "planner": planner_mode, "quarantined": list(box.quarantined()),
                                "not_run": [{"tool": a.tool, "target": a.target,
                                             "parameters": redact_parameters(a.parameters)}
                                            for a in planned[i:]],
                            })
                            break
                else:
                    assert llm is not None and run_limits is not None
                    planner_info = {
                        "planner": "llm", **settings.identity("planner"), "context_tokens": settings.context_tokens,
                        "limits": {"max_iterations": max_iterations, **run_limits.as_dict()},
                    }
                    if settings.provider == "local" and settings.profile is None:
                        planner_info["runtime"] = settings.runtime
                    # Stored now, so the store names the planner and model while the run goes on and
                    # however it ends; planner_row replaces it, with a termination, when the planner ends.
                    store.record_planner(run_id, planner_info)
                    log.record(EVENT_PLANNER_CONFIG, tool="orchestrator", parameters=planner_info,
                               reason=f"llm planner: {settings.provider} ({settings.endpoint_class})")
                    try:
                        orch = Orchestrator(
                            eng, llm, box, log, max_iterations=max_iterations, limits=run_limits,
                            context_budget_chars=settings.context_tokens * CHARS_PER_TOKEN,
                            on_step=lambda step: record(step.result, step.iteration),
                            **(orchestrator_options or {}),
                        )
                    except ValueError as exc:
                        status = STATUS_REFUSED
                        store.finish_run(run_id, status=STATUS_REFUSED)
                        raise PlannerPolicyError(str(exc)) from None
                    preview = preflight_for(eng, box, at=datetime.now(timezone.utc),
                                            llm=llm_summary(settings, run_limits, max_iterations))
                    answer = brief_answer(preview)
                    brief_record = record_brief(answer, preview)
                    if answer.run_now:
                        if folder is not None:
                            folder.running()
                        outcome = orch.run()
                        termination = outcome.termination.value
                        status = status_for(outcome.termination)
                        store.record_planner(run_id, planner_row(outcome))
                    else:
                        status = STATUS_EXITED
                        exited(answer, ())
                if status != STATUS_EXITED:
                    stop.check()  # a stop that came after the last action still closes the run as stopped
            except RunInterrupted as exc:
                try:
                    interrupted = exc
                    status = STATUS_INTERRUPTED
                    if exc.planner_result is not None:
                        termination = exc.planner_result.termination.value
                        store.record_planner(run_id, planner_row(exc.planner_result))
                    record_stop(exc, exc.in_flight, planned[done + (1 if exc.in_flight else 0):])
                except Exception as failure:  # recording the stop failed: OP-06D's own error
                    error, status = failure, STATUS_FAILED
                    record_failure(failure)
                except BaseException:
                    exiting = True  # a second stop signal while recording the first: exit at once
                    raise
            except Exception as exc:  # OP-06D's own error (or the refused planner settings)
                error = exc
                try:
                    if status != STATUS_REFUSED:
                        status = STATUS_FAILED
                        record_failure(exc)
                except BaseException:
                    exiting = True  # a second stop signal while recording the failure: exit at once
                    raise
            except BaseException:
                # The process is exiting (a second stop signal, SystemExit): the evidence
                # store is left as it is, and op06d runs --close closes the run later.
                exiting = True
                raise
            finally:
                # Every exit path clears the run's egress allowlist on the gateway (the guard
                # catches its own failures); every one that keeps the process alive also closes
                # the run here: the nmap rules, the audit log hash, the run's end and the report.
                if egress is not None:
                    egress.close()
                try:
                    if not exiting:
                        closed = close_run(store, run_id, log=log, severity_mapping=severity_mapping,
                                           status=status, out_dir=out_dir, formats=formats, activity=activity,
                                           settle=settle, merge_rules=merge_rules)
                except Exception as close_error:
                    log.clear_run()
                    print(f"error: run {run_id} could not be closed ({_one_line(close_error)}); it is still "
                          f"recorded as running. Close it with: {_close_command(db_path, run_id)}",
                          file=sys.stderr, flush=True)
                    if error is None:
                        error = close_error
                    _annotate(error, run_id, None, closed=False)
                    raise error
                finally:
                    if folder is not None:
                        folder.end()
                        if closed is not None:
                            folder.closed()
        log.clear_run()
        if error is not None:
            assert closed is not None
            _annotate(error, run_id, closed.report_html_path, closed=True)
            raise error

        assert closed is not None
        return RunSummary(
            run_id=run_id, report_html_path=closed.report_html_path or out_dir, report_pdf_path=closed.report_pdf_path,
            evidence_db_path=db_path, audit_log_path=Path(log.path),
            executed=executed, denied=denied, declined=declined, tool_errors=tool_errors,
            severity_counts=closed.severity_counts, pdf_warning=closed.pdf_warning,
            planner=planner_mode, termination=termination, status=closed.status,
            interrupted=interrupted.stop if interrupted else None, brief=brief_record,
            stop_requested=stop.requested,
        )
    finally:
        writer.release()


def _finding_address(normalized, finding_id: str) -> str | None:
    """The IP of the normalized finding ``finding_id`` (None when it has none)."""
    for f in normalized.findings:
        if f.finding_id == finding_id:
            return f.asset.ip
    return None


def _print_summary(summary: RunSummary, *, out=None) -> None:
    out = sys.stdout if out is None else out  # resolved at call time, not import time
    print(f"run_id: {summary.run_id}", file=out)
    if summary.interrupted:
        stop = summary.interrupted
        print(f"status: {summary.status} (stopped by {stop.name} at {stop.as_dict()['at']}; "
              "partial report)", file=out)
    elif summary.status == STATUS_EXITED:
        print(f"status: {summary.status} (EXIT at the run brief; nothing was run)", file=out)
    elif summary.status == STATUS_INCOMPLETE:
        print(f"status: {summary.status} (the planner ended before its objective: "
              f"{summary.termination})", file=out)
    elif summary.status == STATUS_TARGETS_DEGRADED:
        print(f"status: {summary.status} (every in-scope address was quarantined as degraded; the run "
              "ended. Read Target disruption in the report)", file=out)
    else:
        print(f"status: {summary.status}", file=out)
    if summary.termination:
        print(f"planner: {summary.planner} (termination: {summary.termination})", file=out)
    print(
        f"actions: executed={summary.executed} denied={summary.denied} "
        f"declined={summary.declined} tool_errors={summary.tool_errors}",
        file=out,
    )
    if summary.severity_counts:
        counts = ", ".join(f"{k}={v}" for k, v in sorted(summary.severity_counts.items()))
        print(f"findings by severity: {counts}", file=out)
    else:
        print("findings: none", file=out)
    print(f"report (html): {summary.report_html_path}", file=out)
    if summary.report_pdf_path:
        print(f"report (pdf):  {summary.report_pdf_path}", file=out)
    elif summary.pdf_warning:
        print(f"report (pdf):  not generated - {summary.pdf_warning}", file=out)
    print(f"evidence store: {summary.evidence_db_path}", file=out)
    print(f"audit log:      {summary.audit_log_path}", file=out)


def recover_command(out: Path | str, engagement: str) -> str:
    """The recovery command for a damaged log, as the refusal prints it."""
    return f'op06d audit recover --out {out} --engagement {engagement} --reason "<why>"'


def _say_lock_held(exc: WriterLockHeld, then: str) -> None:
    print(f"error: another op06d process is writing to {exc.folder}: {describe_holder(exc.holder)} (from "
          f"{exc.lock_path}). One writer per output folder: {then}", file=sys.stderr)


def _say_damaged(exc: AuditLogDamaged, out: Path | str | None, engagement: str | None, nothing: str) -> None:
    lines = [f"error: the audit log does not verify; {nothing}",
             f"  file:   {exc.path}"]
    if exc.line:
        lines.append(f"  line:   {exc.line}")
    lines.append(f"  damage: {DAMAGE_DESCRIPTIONS.get(exc.kind, exc.kind)}: {scrub_text(exc.detail)}")
    if exc.recoverable and out is not None and engagement:
        lines += ["The damaged file stays as it is. To go on, start a new segment of the log beside it:",
                  f"  {recover_command(out, engagement)}"]
    elif not exc.recoverable:
        lines.append("A recovery cannot seal this: a segment of the log was changed or removed after it was "
                     "written. Keep this folder as evidence and give the next run another --out.")
    print("\n".join(lines), file=sys.stderr)


def _cmd_run(args: argparse.Namespace) -> int:
    formats: tuple[str, ...] = ("html", "pdf") if args.format == "both" else (args.format,)
    llm_kwargs: dict = {}
    try:
        baked = load_toolchain()
        chain = resolve_run_toolchain(
            baked, template_dir=args.template_dir, templates_pin=args.templates_pin,
            **{f"{k}_version": getattr(args, f"{k}_version") for k in active_registry().version_keys()},
        )
        if args.planner == "llm":
            llm_kwargs = _llm_options(args)
        elif any(getattr(args, a) is not None for a in _LLM_ONLY_ARGS):
            raise PlannerPolicyError("LLM options need --planner llm")
        activity = None if args.quiet else ActivityStream(sys.stdout, mode=args.activity)
        try:
            summary = run_engagement(
                args.engagement, args.out,
                template_dir=chain.template_dir, templates_pin=chain.templates_pin,
                tool_versions=chain.tool_versions, formats=formats, non_interactive=args.non_interactive,
                approval_timeout=args.approval_timeout, planner_mode=args.planner,
                require_output_volume=baked is not None, activity=activity, run_now=args.run_now,
                control=args.control, **llm_kwargs,
            )
        finally:
            if activity is not None:
                activity.close()
    except (EngagementError, PlannerPolicyError, ToolchainError, OutputDirectoryError,
            SeverityMappingError, FindingMergeError, TargetHealthError, ControlError) as exc:
        print(f"error: {scrub_text(str(exc))}", file=sys.stderr)
        return 2
    except WriterLockHeld as exc:
        _say_lock_held(exc, "wait for it to finish, or give this run another --out. Nothing was sent and "
                            "nothing was written.")
        return 2
    except WriterLockError as exc:
        print(f"error: {exc}. Nothing was sent and nothing was written.", file=sys.stderr)
        return 2
    except AuditLogDamaged as exc:
        out, engagement = getattr(exc, "op06d_recover", (args.out, None))
        _say_damaged(exc, out, engagement, "nothing was sent and nothing was written to it.")
        return 2
    except AuditError as exc:
        if getattr(exc, "op06d_run", None) is None:  # before the run existed: the log could not be opened
            print(f"error: {scrub_text(str(exc))}. Nothing was sent.", file=sys.stderr)
            return 2
        return _run_failed(exc)
    except Exception as exc:  # EvidenceError, sqlite3.Error, OSError, anything else
        if getattr(exc, "op06d_run", None) is None and isinstance(exc, OSError):
            print(f"error: {scrub_text(str(exc))}", file=sys.stderr)  # before the run existed: input or setup
            return 2
        return _run_failed(exc)
    _print_summary(summary)
    return summary.exit_code


def _run_failed(exc: BaseException) -> int:
    run = getattr(exc, "op06d_run", None)
    if run is None:
        print(f"error: internal error: {_one_line(exc)}", file=sys.stderr)
        return 1
    run_id, report, closed = run
    if closed:
        where = f"; report: {report}" if report else ""
        print(f"error: internal error: {_one_line(exc)}; run {run_id} was closed as {STATUS_FAILED}{where}",
              file=sys.stderr)
    else:  # the line saying how to close it was printed when closing failed
        print(f"error: internal error: {_one_line(exc)}; run {run_id} is still recorded as running",
              file=sys.stderr)
    return 1


def _cmd_plan(args: argparse.Namespace) -> int:
    """The preflight: what ``run`` would do, printed; nothing is sent or written."""
    llm_kwargs: dict = {}
    try:
        chain = resolve_run_toolchain(
            load_toolchain(), template_dir=args.template_dir, templates_pin=args.templates_pin,
        )
        if args.planner == "llm":
            llm_kwargs = _llm_options(args)
        elif any(getattr(args, a) is not None for a in _LLM_ONLY_ARGS):
            raise PlannerPolicyError("LLM options need --planner llm")
        preflight = preflight_engagement(
            args.engagement, planner_mode=args.planner,
            template_dir=chain.template_dir, templates_pin=chain.templates_pin, **llm_kwargs,
        )
    except (EngagementError, PlannerPolicyError, ToolchainError, TargetHealthError, OSError) as exc:
        print(f"error: {scrub_text(str(exc))}", file=sys.stderr)
        return 2
    for line in render_preflight(preflight):
        print(line)
    return 0


def _launch_printer(as_json: bool) -> Callable[[dict], None]:
    """The CLI's rendering of the launch events (``op06d.launch``): text lines,
    or one JSON object per line (then stdout holds nothing else)."""
    from op06d import launch

    def text(event: dict) -> None:
        kind = event.get("event")
        where = f"[{event.get('n')}/{event.get('total')}] {event.get('id')}"
        if kind == launch.EVENT_SEQUENCE_STARTED:
            n = len(event.get("checks") or [])
            print(f"{event.get('sequence')}: {n} checks, in order; the first that is not PASS stops the sequence")
        elif kind == launch.EVENT_STARTED:
            print(f"{where}: {event.get('title')}")
        elif kind == launch.EVENT_VERDICT:
            print(f"  {event.get('verdict')}")
            for line in event.get("detail") or []:
                print(f"  {line}")
            for line in event.get("next") or []:
                print(f"  next: {line}")
        elif kind == launch.EVENT_NOT_APPLICABLE:
            print(f"{where}: not applicable: {event.get('why')}")
        elif kind == launch.EVENT_NOT_RUN:
            print(f"{where}: not run")
        elif kind == launch.EVENT_SEQUENCE_ENDED:
            at = f" at {event.get('stopped_at')}" if event.get("stopped_at") else ""
            print(f"result: {event.get('verdict')}{at} (exit {event.get('exit_code')})")
        sys.stdout.flush()

    def as_line(event: dict) -> None:
        print(json.dumps(event, sort_keys=True, separators=(",", ":")), flush=True)

    return as_line if as_json else text


def _say_record(outcome, as_json: bool) -> None:
    from op06d.launch import sanitize

    if as_json:
        event = ({"event": "record_saved", "path": str(outcome.record_path)} if outcome.record_path
                 else {"event": "record_not_saved", "why": outcome.record_error})
        print(json.dumps(sanitize(event), sort_keys=True, separators=(",", ":")), flush=True)
    elif outcome.record_path:
        print(f"record: {outcome.record_path}")
    else:
        print(f"no record was saved: {scrub_text(str(outcome.record_error))}")


def _not_started(message: str) -> int:
    from op06d.launch import EXIT_NOT_STARTED

    print(f"error: {scrub_text(message)}; no check was run", file=sys.stderr)
    return EXIT_NOT_STARTED


def _cmd_preflight(args: argparse.Namespace) -> int:
    """``op06d preflight``: the pre-run checks (``op06d.launch_checks``)."""
    from op06d.launch_checks import PreflightOptions, run_preflight

    llm_kwargs: dict = {}
    try:
        baked = load_toolchain()
        chain = resolve_run_toolchain(baked, template_dir=args.template_dir, templates_pin=args.templates_pin)
        if args.planner == "llm":
            llm_kwargs = _llm_options(args)
        elif any(getattr(args, a) is not None for a in _LLM_ONLY_ARGS):
            raise PlannerPolicyError("LLM options need --planner llm")
    except (PlannerPolicyError, ToolchainError) as exc:
        return _not_started(str(exc))
    opts = PreflightOptions(
        engagement=args.engagement, out=args.out, planner_mode=args.planner, template_dir=chain.template_dir,
        templates_pin=chain.templates_pin, accept_refused=args.accept_refused, require_volume=baked is not None,
        **llm_kwargs,
    )
    outcome = run_preflight(opts, _launch_printer(args.json))
    _say_record(outcome, args.json)
    return outcome.exit_code


def _cmd_postflight(args: argparse.Namespace) -> int:
    """``op06d postflight``: the post-run checks (``op06d.launch_checks``)."""
    from op06d.launch_checks import PostflightOptions, run_postflight

    try:
        baked = load_toolchain()
    except ToolchainError as exc:
        return _not_started(str(exc))
    if args.run is not None and not args.run.strip():
        return _not_started("--run needs a run id")
    opts = PostflightOptions(engagement=args.engagement, out=args.out, run_id=args.run,
                             require_volume=baked is not None)
    outcome = run_postflight(opts, _launch_printer(args.json))
    _say_record(outcome, args.json)
    return outcome.exit_code


def _cmd_launch_info(args: argparse.Namespace) -> int:
    """``op06d launch-info``: the facts the host launcher needs (``op06d.launch_info``)."""
    from op06d.launch_info import info_lines, launch_info

    try:
        info = launch_info(args.engagement, egress_status=args.egress_status,
                           model_profiles=args.model_profiles, planner_profile=args.planner_profile)
    except (EngagementError, ProfileError) as exc:
        print(f"error: {scrub_text(str(exc))}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(info, sort_keys=True, separators=(",", ":")))
    else:
        print("\n".join(info_lines(info)))
    return 0


LAUNCHER_FILE = Path(__file__).with_name("host_launcher.py")
LAUNCHER_STAMP = b'\nSTAMP = "unstamped"\n'


def stamped_launcher() -> bytes:
    """The host launcher's source, stamped with this OP-06D's version, with LF line ends."""
    source = LAUNCHER_FILE.read_bytes().replace(b"\r\n", b"\n")
    if source.count(LAUNCHER_STAMP) != 1:
        raise RuntimeError(f"{LAUNCHER_FILE.name} holds no single version stamp")
    source = source.replace(LAUNCHER_STAMP, f'\nSTAMP = "{__version__}"\n'.encode("ascii"))
    source.decode("ascii")  # it is redirected through shells: ASCII only
    return source


def _cmd_launcher(args: argparse.Namespace) -> int:
    """``op06d launcher``: print the host launcher, byte for byte (no line-end conversion)."""
    sys.stdout.flush()
    sys.stdout.buffer.write(stamped_launcher())
    sys.stdout.buffer.flush()
    return 0


_PROFILE_ARGS = ("model_profiles", "planner_profile")
# A profile gives these, so they are refused beside one.
_ENDPOINT_ARGS = (
    "llm_provider", "model", "llm_endpoint", "llm_runtime", "llm_allow_private", "context_tokens",
    "max_output_tokens", "llm_timeout", "price_input_per_mtok", "price_output_per_mtok",
)
_LLM_ONLY_ARGS = (
    *_PROFILE_ARGS,
    "llm_provider", "model", "llm_endpoint", "llm_runtime", "llm_allow_private", "context_tokens",
    "max_output_tokens", "llm_timeout", "max_iterations", "max_actions", "max_wall_clock",
    "max_tokens", "max_cost_usd", "price_input_per_mtok", "price_output_per_mtok",
)


def _chosen_profile(args: argparse.Namespace) -> ModelProfile | None:
    """The profile the options name, from its validated file; None without one."""
    if all(getattr(args, a) is None for a in _PROFILE_ARGS):
        return None
    if any(getattr(args, a) is None for a in _PROFILE_ARGS):
        raise PlannerPolicyError("--model-profiles and --planner-profile go together")
    given = [f"--{a.replace('_', '-')}" for a in _ENDPOINT_ARGS if getattr(args, a) is not None]
    if given:
        raise PlannerPolicyError(f"{', '.join(given)} cannot be used with --planner-profile: set it in the profile")
    try:
        return load_model_profiles(args.model_profiles).get(args.planner_profile)
    except ProfileError as exc:
        raise PlannerPolicyError(str(exc)) from None


def _llm_options(args: argparse.Namespace) -> dict:
    profile = _chosen_profile(args)
    if profile is None and args.llm_provider is None:
        raise PlannerPolicyError("--planner llm needs --llm-provider {anthropic,local}, or --model-profiles and "
                                 "--planner-profile")
    if args.llm_provider == "anthropic" and (args.llm_runtime or args.llm_allow_private):
        raise PlannerPolicyError("--llm-runtime/--llm-allow-private apply to the local provider only")
    settings = LLMSettings.from_profile(profile) if profile is not None else LLMSettings(
        provider=args.llm_provider, model=args.model, endpoint=args.llm_endpoint,
        runtime=args.llm_runtime or "ollama", context_tokens=args.context_tokens,
        max_output_tokens=args.max_output_tokens, timeout=args.llm_timeout,
        allowed_private=tuple(args.llm_allow_private or ()),
    )
    try:
        resolved = settings.resolved()
    except LLMConfigError as exc:
        raise PlannerPolicyError(str(exc)) from None
    prices = args if profile is None else profile
    price_in, price_out = prices.price_input_per_mtok, prices.price_output_per_mtok
    if resolved.provider == "local":
        price_in = 0.0 if price_in is None else price_in
        price_out = 0.0 if price_out is None else price_out
    elif resolved.provider == "anthropic" and price_in is None and price_out is None and resolved.model in ANTHROPIC_PRICES_PER_MTOK:
        price_in, price_out = ANTHROPIC_PRICES_PER_MTOK[resolved.model]
    try:
        limits = RunLimits(
            max_actions=args.max_actions or DEFAULT_LLM_LIMITS["max_actions"],
            max_wall_clock_seconds=args.max_wall_clock or DEFAULT_LLM_LIMITS["max_wall_clock_seconds"],
            max_tokens=args.max_tokens or DEFAULT_LLM_LIMITS["max_tokens"],
            max_cost_usd=args.max_cost_usd,
            price_input_per_mtok=price_in, price_output_per_mtok=price_out,
            max_output_tokens=resolved.max_output_tokens,
        )
    except ValueError as exc:
        raise PlannerPolicyError(str(exc)) from None
    max_iterations = args.max_iterations or DEFAULT_LLM_LIMITS["max_iterations"]
    return dict(llm_settings=settings, limits=limits, max_iterations=max_iterations)


def _cmd_version(args: argparse.Namespace) -> int:
    try:
        print(version_text(load_toolchain()))
    except ToolchainError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


class _VersionAction(argparse.Action):
    def __init__(self, option_strings, dest, **kwargs):
        super().__init__(option_strings, dest, nargs=0, help="print the OP-06D version and the tool pins")

    def __call__(self, parser, namespace, values, option_string=None):
        parser.exit(_cmd_version(namespace))


def _cmd_report(args: argparse.Namespace) -> int:
    from op06d.report_render import main as render_main

    return render_main(["--db", args.db, "--run", args.run, "--out", args.out, "--format", args.format])


CLOSE_ANSWER = "close"
CLOSE_TIMEOUT_S = 120.0


def _audit_log_of(run_audit_path: str | None, db: Path) -> Path | None:
    """The run's audit log: the recorded path, or the file of that name in the
    store's ``audit`` directory (a container's /out is the host's directory)."""
    if not run_audit_path:
        return None
    recorded = Path(run_audit_path)
    if recorded.is_file():
        return recorded
    beside = db.parent / "audit" / Path(run_audit_path.replace("\\", "/")).name
    return beside if beside.is_file() else recorded


def _confirm_close(args: argparse.Namespace, prompt: str, *, input_fn: Callable[..., str] | None,
                   stdin_isatty: bool | None, stdout_isatty: bool | None
                   ) -> tuple[str, str | None, dict[str, Any]] | int:
    """``(source, answer read, the prompt's audit fields)`` once the operator
    typed ``close`` (or gave --yes); otherwise the exit code, with the reason
    printed. Any other non-empty answer is asked again."""
    if args.yes:
        return "--yes", None, {}
    tty_in = sys.stdin.isatty() if stdin_isatty is None else stdin_isatty
    tty_out = sys.stdout.isatty() if stdout_isatty is None else stdout_isatty
    if not (tty_in and tty_out):
        print("error: closing a run asks for confirmation on a terminal; add --yes to close it "
              "without asking. Nothing was changed.", file=sys.stderr)
        return 2
    line_editing = input_fn is None and enable_line_editing()
    asked = ask(prompt, accepted=(CLOSE_ANSWER,), again=f"type {CLOSE_ANSWER} and press Enter, or press "
                                                         "Enter alone to leave it as it is: ",
                timeout=CLOSE_TIMEOUT_S, write=lambda text: print(text, end="", flush=True),
                input_fn=input_fn, prompt_in_input=line_editing)
    if asked.outcome != "accepted":
        print(f"decision: not closed; nothing was changed{say_answer(asked.line)}")
        return EXIT_CODE_EXITED
    return "prompt", asked.line, asked.audit()


def _recover_remote(tasks: list) -> list[dict]:
    """Ask each recorded remote task to stop; print and return the outcomes.
    The record of a task that stopped is cleared; one that did not stays, so
    ``op06d runs --close`` can ask again."""
    recovered = remote.recover(tasks, read_credential=read_credential)
    for entry in recovered:
        print(f"remote task {entry['plugin']} {entry['task_id']}: "
              + (entry["stopped"] if entry["stopped"] != "no" else f"not stopped: {entry['why']}"))
    return recovered


def _clear_stopped(store: EvidenceStore, tasks: list, recovered: list[dict]) -> None:
    for task, entry in zip(tasks, recovered):
        if entry.get("stopped") != "no":
            store.clear_remote_task(task.remote_pk)


def _close_remote_tasks(args: argparse.Namespace, store: EvidenceStore, run, tasks: list, log_path: Path, *,
                        input_fn: Callable[..., str] | None, stdin_isatty: bool | None,
                        stdout_isatty: bool | None) -> int:
    """``op06d runs --close`` on a closed run that still has remote tasks
    recorded (their stop was not confirmed): ask them to stop again, after the
    same typed confirmation. The run's status and report stay as they are."""
    print(f"run:        {run.run_id}")
    print(f"engagement: {run.engagement}")
    print(f"status:     {run.status}")
    print(f"audit log:  {log_path}")
    print(f"remote tasks still recorded (their stop was not confirmed): {len(tasks)}")
    for task in tasks:
        print(f"  {task.plugin} task {task.task_id} at {task.endpoint_ref} (started {task.started_at})")
    print(f"Closing them asks each remote task to stop again. The run stays {run.status}.")
    answer = _confirm_close(args, f"Type {CLOSE_ANSWER} and press Enter to ask the remote task(s) of run "
                                  f"{run.run_id} to stop. Enter alone leaves them as they are: ",
                            input_fn=input_fn, stdin_isatty=stdin_isatty, stdout_isatty=stdout_isatty)
    if isinstance(answer, int):
        return answer
    source, read, prompted = answer
    print(f"decision: ask the remote task(s) of run {run.run_id} to stop (from {source}){say_answer(read)}")
    recovered = _recover_remote(tasks)
    stopped = sum(1 for e in recovered if e.get("stopped") != "no")
    try:
        log = AuditLog(log_path, run.engagement)
        log.set_run(run.run_id)
        log.record(
            EVENT_REMOTE_TASKS_RECOVERED, tool="operator",
            parameters={"run_id": run.run_id, "source": source,
                        "answer_read": clip_answer(read) if read is not None else None, **prompted,
                        "run_status": run.status, "remote_tasks": recovered},
            reason=f"op06d runs --close asked {len(recovered)} remote task(s) of run {run.run_id} to stop; "
                   f"{stopped} stopped; the run stays {run.status}",
        )
        _clear_stopped(store, tasks, recovered)
    except (AuditError, EvidenceError, sqlite3.Error, OSError) as exc:
        print(f"error: the outcome could not be recorded: {_one_line(exc)}", file=sys.stderr)
        return 1
    left = len(recovered) - stopped
    print(f"remote tasks stopped: {stopped}; still recorded: {left}"
          + ("; stop those on the service itself, or run op06d runs --close again" if left else ""))
    return 0 if not left else 1


def _egress_to_clear(record: dict | None) -> dict | None:
    """A run's egress record when its allowlist was loaded and not cleared, else None."""
    if not isinstance(record, dict) or not record.get("loaded") or record.get("cleared"):
        return None
    return record if record.get("gateway_socket") else None


def _clear_egress(run_id: str, record: dict | None) -> tuple[bool, str] | None:
    """Clear a crashed run's egress allowlist when the gateway still holds it; print the outcome."""
    loaded = _egress_to_clear(record)
    if loaded is None:
        return None
    ok, note = clear_recorded(GatewayClient(str(loaded["gateway_socket"])), run_id, loaded.get("sha256"))
    print(f"egress allowlist: {note}")
    return ok, note


def _cmd_close(args: argparse.Namespace, *, input_fn: Callable[..., str] | None = None,
               stdin_isatty: bool | None = None, stdout_isatty: bool | None = None) -> int:
    """``op06d runs --db <db> --close <run_id>``: close a run whose process died
    without closing it, as ``crashed``, after the operator types ``close``. On
    a closed run that still has remote tasks recorded, ask those to stop again
    (``_close_remote_tasks``)."""
    db = Path(args.db)
    run_id = args.close
    if not db.is_file():
        print(f"error: no evidence store at {db}", file=sys.stderr)
        return 2
    try:
        store = EvidenceStore(db)
        run = store.get_run(run_id)
    except (EvidenceError, sqlite3.Error) as exc:
        print(f"error: cannot open the evidence store {db}: {_one_line(exc)}", file=sys.stderr)
        return 2
    if run is None:
        print(f"error: no run {run_id} in {db}", file=sys.stderr)
        return 2
    leftover = store.list_remote_tasks(run_id) if run.status != STATUS_RUNNING else []
    if run.status != STATUS_RUNNING and not leftover:
        print(f"error: run {run_id} is {run.status}, not {STATUS_RUNNING}", file=sys.stderr)
        return 2
    log_path = _audit_log_of(run.audit_log_path, db)
    if log_path is None:
        print(f"error: run {run_id} has no audit log recorded; nothing was changed", file=sys.stderr)
        return 2
    folder = _out_folder(log_path)
    try:
        writer = writer_lock.acquire(folder, command="op06d runs --close", engagement=run.engagement,
                                     run_id=run_id)
    except WriterLockHeld as exc:
        _say_lock_held(exc, f"if it is run {run_id}, it is still running; otherwise wait for it to finish. "
                            "Nothing was changed.")
        return 2
    except WriterLockError as exc:
        print(f"error: {exc}. Nothing was changed.", file=sys.stderr)
        return 2
    try:
        return _close_held(args, store, run, leftover, log_path, folder, input_fn=input_fn,
                           stdin_isatty=stdin_isatty, stdout_isatty=stdout_isatty)
    finally:
        writer.release()


def _out_folder(log_path: Path) -> Path:
    """The output folder an audit log belongs to: the folder holding its ``audit`` directory."""
    return log_path.parent.parent if log_path.parent.name == "audit" else log_path.parent


def _close_held(args: argparse.Namespace, store: EvidenceStore, run, leftover: list, log_path: Path, folder: Path,
                *, input_fn: Callable[..., str] | None, stdin_isatty: bool | None,
                stdout_isatty: bool | None) -> int:
    """``_cmd_close`` with the output folder's writer lock held."""
    db = Path(args.db)
    run_id = run.run_id
    try:
        read_log(log_path)  # the hash chain must verify before anything is added to it
    except AuditLogDamaged as exc:
        _say_damaged(exc, folder, run.engagement, f"run {run_id} was not closed and nothing was changed.")
        return 2
    except AuditError as exc:
        print(f"error: the audit log of run {run_id} cannot be read ({scrub_text(str(exc))}); "
              "nothing was changed", file=sys.stderr)
        return 2
    if leftover:
        return _close_remote_tasks(args, store, run, leftover, log_path, input_fn=input_fn,
                                   stdin_isatty=stdin_isatty, stdout_isatty=stdout_isatty)
    actions = store.list_actions(run_id)
    recorded = store.list_children(run_id)
    remote_tasks = store.list_remote_tasks(run_id)
    print(f"run:        {run.run_id}")
    print(f"engagement: {run.engagement}")
    print(f"started:    {run.started_at}")
    print(f"status:     {run.status} (no end time)")
    print(f"audit log:  {log_path}")
    print(f"actions stored: {len(actions)}")
    print(f"tool processes recorded as running: {len(recorded)}")
    if remote_tasks:
        print(f"remote tasks recorded as running: {len(remote_tasks)}")
        for task in remote_tasks:
            print(f"  {task.plugin} task {task.task_id} at {task.endpoint_ref} (started {task.started_at})")
    egress_loaded = _egress_to_clear(store.get_egress(run_id))
    if egress_loaded is not None:
        print(f"egress allowlist loaded on the gateway at {egress_loaded.get('gateway_socket')}: "
              f"{', '.join(map(str, egress_loaded.get('addresses') or []))} "
              f"(sha256 {str(egress_loaded.get('sha256'))[:12]})")
    print(f"Closing it stops those tool processes that are still alive, "
          + ("asks each remote task to stop, " if remote_tasks else "")
          + ("clears the run's egress allowlist if the gateway still holds it, " if egress_loaded else "")
          + f"closes the run as {STATUS_CRASHED} and writes its report. Check first that no op06d process "
          "(no op06d container: docker ps) is still using this evidence store.")

    answer = _confirm_close(args, f"Type {CLOSE_ANSWER} and press Enter to close run {run_id} as "
                                  f"{STATUS_CRASHED}. Enter alone leaves it as it is: ",
                            input_fn=input_fn, stdin_isatty=stdin_isatty, stdout_isatty=stdout_isatty)
    if isinstance(answer, int):
        return answer
    source, read, prompted = answer
    print(f"decision: close run {run_id} as {STATUS_CRASHED} (from {source}){say_answer(read)}")

    stopped: list[dict] = []
    for child in recorded:
        same, why = children.matches(pid=child.pid, tool=child.tool, recorded_starttime=child.proc_starttime)
        entry = {"tool": child.tool, "pid": child.pid, "pgid": child.pgid, "started_at": child.started_at}
        if same:
            entry["stopped"] = children.stop(child.pid, child.pgid)
        else:
            entry["stopped"] = "no"
            entry["why"] = why
        stopped.append(entry)
        print(f"tool process {child.tool} pid {child.pid}: "
              + (entry["stopped"] if same else f"not signalled ({why})"))
    recovered = _recover_remote(remote_tasks)
    remote_record = {"remote_tasks": recovered} if recovered else {}
    egress_record = store.get_egress(run_id)
    egress_cleared = _clear_egress(run_id, egress_record)
    at = datetime.now(timezone.utc).isoformat()
    try:
        # What the run recorded before its process died (a first stop, an internal
        # failure) is kept inside the recovery record, never replaced by it.
        before = store.get_interruption(run_id)
        earlier = {"before": before} if before else {}
        log = AuditLog(log_path, run.engagement)
        log.set_run(run_id)
        log.record(
            EVENT_RUN_RECOVERED, tool="operator",
            parameters={"run_id": run_id, "source": source,
                        "answer_read": clip_answer(read) if read is not None else None, **prompted,
                        "children": stopped, **remote_record, **earlier},
            reason=f"run {run_id} closed as {STATUS_CRASHED} by op06d runs --close: its process "
                   "stopped without closing it",
        )
        if egress_record is not None and egress_cleared is not None:
            ok, note = egress_cleared
            log.record(EVENT_EGRESS_ALLOWLIST_CLEARED, tool=TOOL_GATEWAY, allowed=ok,
                       parameters={"run_id": run_id, "socket": egress_record.get("gateway_socket"),
                                   "sha256": egress_record.get("sha256"), "cleared": ok, "by": "runs --close"},
                       reason=f"egress allowlist {note}")
            store.record_egress(run_id, {**egress_record, "cleared": ok, "clear_note": note})
        store.record_interruption(run_id, {"recovered": True, "at": at, "source": source,
                                           "children": stopped, **remote_record, **earlier})
        severity_mapping = load_severity_mapping(DEFAULT_SEVERITY_MAPPING_PATH)
        merge_rules = load_finding_merge(DEFAULT_FINDING_MERGE_PATH)
        closed = close_run(store, run_id, log=log, severity_mapping=severity_mapping, status=STATUS_CRASHED,
                           merge_rules=merge_rules,
                           out_dir=Path(args.out) if args.out else db.parent)
        store.clear_children(run_id)
        _clear_stopped(store, remote_tasks, recovered)
    except (AuditError, EvidenceError, SeverityMappingError, FindingMergeError, sqlite3.Error, OSError) as exc:
        print(f"error: run {run_id} could not be closed: {_one_line(exc)}", file=sys.stderr)
        return 1
    print(f"closed: run {run_id} is {closed.status}")
    print(f"report (html): {closed.report_html_path}")
    return 0


def _cmd_runs(args: argparse.Namespace) -> int:
    """One line per run in an evidence store, oldest first, read through
    ``op06d.reader`` from a private copy, as ``op06d report --db`` does. With
    ``--close``, closes one run whose process died (``_cmd_close``)."""
    if args.close is not None:
        return _cmd_close(args)
    if args.yes or args.out:
        print("error: --yes and --out apply to --close only", file=sys.stderr)
        return 2
    try:
        runs = reader.runs_in(args.db)
    except EvidenceError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not runs:
        print(f"no runs in {args.db}")
        return 0
    for r in runs:
        c = r.counts
        print(f"{r.run_id}  {r.engagement}  started={r.started_at}  finished={r.ended_at or '-'}  "
              f"status={r.status}  executed={c.executed} denied={c.denied} "
              f"declined={c.declined} tool_errors={c.tool_errors} "
              f"findings={c.findings}")
    return 0


def _audit_log_path(args: argparse.Namespace) -> Path | int:
    """``<out>/audit/<engagement>.audit.jsonl``, or exit code 2 with the reason printed."""
    from op06d.engagement import is_valid_engagement_id

    if not is_valid_engagement_id(args.engagement):
        print(f"error: {args.engagement!r} is not an engagement id", file=sys.stderr)
        return 2
    path = Path(args.out) / "audit" / segment_name(args.engagement, 1)
    if not path.parent.is_dir():
        print(f"error: no audit directory at {path.parent}", file=sys.stderr)
        return 2
    return path


def _segment_lines(state) -> list[str]:
    lines: list[str] = []
    for seg in state.segments:
        if seg.entries:
            span = f"{len(seg.entries)} entries (seq {seg.entries[0].seq}-{seg.entries[-1].seq})"
        else:
            span = "no valid entries"
        lines.append(f"segment {seg.number}: {seg.path.name}  {span}  {seg.size} bytes  sha256 {seg.sha256}")
        first = seg.entries[0] if seg.entries else None
        if seg.number > 1 and first is not None and first.event == "log_recovered":
            p = first.parameters
            who = p.get("operator") if isinstance(p.get("operator"), dict) else {}
            lines.append(f"  starts with log_recovered (seq {first.seq}, {first.ts}): continues from seq "
                         f"{p.get('last_valid_seq')}; reason: {scrub_text(str(p.get('reason')))}; by "
                         f"{scrub_text(str(who.get('user')))} on {scrub_text(str(who.get('host')))}")
        if seg.damage is not None and seg is not state.segments[-1] and state.problem is not seg.damage:
            d = seg.damage
            lines.append(f"  sealed: from line {d.line}, {d.length} byte(s) at offset {d.offset}: "
                         f"{DAMAGE_DESCRIPTIONS.get(d.kind, d.kind)}; kept in the file, not part of the chain")
    return lines


def _cmd_audit_verify(args: argparse.Namespace) -> int:
    """``op06d audit verify --out <dir> --engagement <id>``: every segment of the
    log, verified; sealed tails shown. Reads only; takes no lock."""
    path = _audit_log_path(args)
    if isinstance(path, int):
        return path
    if not path.is_file():
        print(f"error: no audit log at {path}", file=sys.stderr)
        return 2
    try:
        state = inspect_log(path)
    except AuditError as exc:
        print(f"error: {scrub_text(str(exc))}", file=sys.stderr)
        return 2
    print(f"audit log: {path}")
    for line in _segment_lines(state):
        print(line)
    if state.problem is None:
        print(f"result: verified, {len(state.entries)} entries in {len(state.segments)} segment(s)")
        return 0
    d = state.problem
    print(f"result: does NOT verify: {d.path.name}" + (f", line {d.line}" if d.line else "")
          + f": {DAMAGE_DESCRIPTIONS.get(d.kind, d.kind)}: {scrub_text(d.detail)}")
    if d.recoverable:
        print(f"to start a new segment beside it: {recover_command(args.out, args.engagement)}")
    return 1


def _operator() -> dict[str, Any]:
    """Who ran a command, as the CLI knows it: the user name (or uid), host and pid."""
    import getpass

    try:
        user: str | None = getpass.getuser()
    except Exception:  # no name for this uid (a container user without a passwd entry)
        user = None if sys.platform == "win32" else f"uid {os.getuid()}"
    return {"user": user, "host": writer_lock.host_name(), "pid": os.getpid()}


def _cmd_audit_recover(args: argparse.Namespace) -> int:
    """``op06d audit recover --out <dir> --engagement <id> --reason <text>``:
    start the next segment beside a damaged one, under the folder's writer lock."""
    path = _audit_log_path(args)
    if isinstance(path, int):
        return path
    if not args.reason.strip():
        print("error: --reason must say why the log is recovered", file=sys.stderr)
        return 2
    try:
        writer = writer_lock.acquire(Path(args.out), command="op06d audit recover", engagement=args.engagement)
    except WriterLockHeld as exc:
        _say_lock_held(exc, "wait for it to finish, then recover. Nothing was written.")
        return 2
    except WriterLockError as exc:
        print(f"error: {exc}. Nothing was written.", file=sys.stderr)
        return 2
    try:
        if not path.is_file():
            print(f"error: no audit log at {path}", file=sys.stderr)
            return 2
        try:
            done = recover_log(path, args.engagement, reason=args.reason, operator=_operator())
        except NothingToRecover as exc:
            print(f"error: {scrub_text(str(exc))}; nothing was written", file=sys.stderr)
            return 2
        except AuditError as exc:
            print(f"error: {scrub_text(str(exc))}; nothing was written", file=sys.stderr)
            return 2
    finally:
        writer.release()
    d, prev, p = done.damage, done.previous, done.entry.parameters
    print(f"audit log:   {path}")
    print(f"damaged:     {prev.path.name}, line {d.line}: {DAMAGE_DESCRIPTIONS.get(d.kind, d.kind)}: "
          f"{scrub_text(d.detail)}")
    print(f"sealed:      {d.length} byte(s) at offset {d.offset}, kept in {prev.path.name} as they are")
    print(f"previous:    {prev.path.name}  {prev.size} bytes  sha256 {prev.sha256} (not changed)")
    print(f"new segment: {done.path}")
    print(f"log_recovered: seq {done.entry.seq}, continues the chain from seq {p['last_valid_seq']} "
          f"(hash {str(p['last_valid_hash'])[:12]})")
    print(f"verified:    {done.entries} entries")
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    return _cmd_audit_verify(args) if args.audit_command == "verify" else _cmd_audit_recover(args)


def _add_planner_options(p: argparse.ArgumentParser) -> None:
    """The planner and LLM limit options, shared by ``run`` and ``plan``."""
    plan = p.add_argument_group("planner (see docs/llm-planner.md)")
    plan.add_argument("--planner", choices=PLANNERS, default="fixed",
                      help="fixed: deterministic recon plan (default); llm: model-driven orchestrator")
    plan.add_argument("--model-profiles", default=None, metavar="FILE",
                      help="the model profiles file (YAML); used with --planner-profile, instead of the --llm-* options")
    plan.add_argument("--planner-profile", default=None, metavar="NAME",
                      help="the profile in --model-profiles that plans this run")
    plan.add_argument("--llm-provider", choices=PROVIDERS, default=None,
                      help="anthropic (hosted; key from ANTHROPIC_API_KEY) or local")
    plan.add_argument("--model", default=None, help="model name (provider default if omitted)")
    plan.add_argument("--llm-endpoint", default=None,
                      help="local provider base URL; loopback unless --llm-allow-private lists the IP")
    plan.add_argument("--llm-runtime", choices=LOCAL_RUNTIMES, default=None,
                      help="local server type for constrained output (default: ollama)")
    plan.add_argument("--llm-allow-private", action="append", default=None, metavar="IP",
                      help="private IP address the local endpoint may use (repeatable)")
    plan.add_argument("--context-tokens", type=int, default=None,
                      help="context size of the model in tokens (provider default if omitted)")
    plan.add_argument("--max-output-tokens", type=int, default=None,
                      help="per-reply output token cap")
    plan.add_argument("--llm-timeout", type=float, default=None, help="per-request timeout, seconds")
    limits_g = p.add_argument_group("llm run limits")
    limits_g.add_argument("--max-iterations", type=int, default=None,
                          help=f"default {DEFAULT_LLM_LIMITS['max_iterations']}")
    limits_g.add_argument("--max-actions", type=int, default=None,
                          help=f"tool invocations per run, default {DEFAULT_LLM_LIMITS['max_actions']}")
    limits_g.add_argument("--max-wall-clock", type=float, default=None,
                          help=f"seconds, default {DEFAULT_LLM_LIMITS['max_wall_clock_seconds']:.0f}")
    limits_g.add_argument("--max-tokens", type=int, default=None,
                          help=f"input+output tokens per run, default {DEFAULT_LLM_LIMITS['max_tokens']}")
    limits_g.add_argument("--max-cost-usd", type=float, default=None, help="cost cap per run (USD)")
    limits_g.add_argument("--price-input-per-mtok", type=float, default=None,
                          help="USD per million input tokens (built in for known Anthropic models)")
    limits_g.add_argument("--price-output-per-mtok", type=float, default=None,
                          help="USD per million output tokens")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="op06d", description="OP-06D: the model proposes, the gate disposes.",
    )
    parser.add_argument("--version", action=_VersionAction)
    sub = parser.add_subparsers(dest="command", required=True)

    version_p = sub.add_parser("version", help="print the OP-06D version and the tool pins")
    version_p.set_defaults(func=_cmd_version)

    run_p = sub.add_parser(
        "run", help="run an engagement end-to-end and produce a client report",
        description="Run an engagement and write the report, evidence store and audit log to --out. "
                    "Before the first action it prints the run brief (the same preview as op06d plan) "
                    f"and asks EXIT / RUN NOW: only the answer '{RUN_NOW_ANSWER}' starts the actions. "
                    "exit, Enter, EOF, the --approval-timeout or no terminal EXITs (any other answer is asked again): "
                    f"nothing is run, the run is closed as exited and the exit status is {EXIT_CODE_EXITED}.",
    )
    run_p.add_argument("--engagement", required=True, help="path to the engagement YAML file")
    run_p.add_argument("--out", required=True, help="output directory for the report, evidence store and audit log")
    run_p.add_argument("--template-dir", default=None,
                       help="pinned nuclei template directory (omit to skip nuclei; the image sets it)")
    run_p.add_argument("--templates-pin", default=None,
                       help="label recorded for the nuclei template set (the image sets it)")
    for key in active_registry().version_keys():
        run_p.add_argument(f"--{key}-version", default=None,
                           help=f"{key} version to record in the report (the image sets it)")
    run_p.add_argument("--format", choices=["html", "pdf", "both"], default="html")
    run_p.add_argument(
        "--non-interactive", action="store_true",
        help="never prompt for operator approval (actions that need it are declined); "
             "the run brief still asks EXIT / RUN NOW unless --run-now is given",
    )
    run_p.add_argument(
        "--run-now", action="store_true",
        help="answer RUN NOW at the run brief in advance (unattended runs); the brief is still printed",
    )
    run_p.add_argument(
        "--control", default=None, metavar="DIR",
        help="control folder: another process can ask this run to stop there (never approve), and the run "
             "brief and every approval ask for a one-time code. Outside --out; needs a terminal",
    )
    run_p.add_argument(
        "--approval-timeout", type=float, default=120.0,
        help="seconds to wait for an operator approval before denying, and for the EXIT / RUN NOW "
             "answer before EXIT",
    )
    run_p.add_argument(
        "--quiet", action="store_true",
        help="no live activity stream: print only the start-up lines, the run brief and the "
             "final summary",
    )
    run_p.add_argument(
        "--activity", choices=ACTIVITY_MODES, default="text",
        help="live activity stream format: text (one line per event, default) or jsonl "
             "(one JSON object per event, the run brief's lines included; the EXIT / RUN NOW "
             "prompt goes to stderr); the final summary follows either way",
    )
    _add_planner_options(run_p)
    run_p.set_defaults(func=_cmd_run)

    plan_p = sub.add_parser(
        "plan",
        help="preflight: show what run would do with an engagement, without sending traffic "
             "or writing anything",
        description="Show what `op06d run` would do with this engagement now: the window, the "
                    "intensity in force, and for the fixed planner every action in run order with "
                    "the decision the run would make before the tool runs. No tool runs, no model "
                    "is called, and nothing is written. Inside the window, names are resolved as "
                    "the run resolves them; outside it, nothing is resolved.",
    )
    plan_p.add_argument("--engagement", required=True, help="path to the engagement YAML file")
    plan_p.add_argument("--template-dir", default=None,
                        help="pinned nuclei template directory, as for run (the image sets it)")
    plan_p.add_argument("--templates-pin", default=None,
                        help="label of the nuclei template set, as for run (the image sets it)")
    _add_planner_options(plan_p)
    plan_p.set_defaults(func=_cmd_plan)

    preflight_p = sub.add_parser(
        "preflight", help="the checks before a run, in order; stops at the first that is not PASS",
        description="Check, in order, before op06d run: the engagement file and its window; the output folder "
                    "(writable, on a mounted volume in the image, its writer lock free, its audit log verifying); "
                    "OpenVAS readiness, when the plan includes openvas; the egress gateway, when a planned tool "
                    "uses it; and the plan, as op06d plan shows it, with its SHA-256. The first check that is not "
                    "PASS stops the sequence. Nothing is sent to a target, no model is called and no tool is "
                    "started. The events are saved under <out>/launch/. Exit 0 all PASS, 1 FAIL, 2 INCONCLUSIVE, "
                    "3 could not start.",
    )
    preflight_p.add_argument("--engagement", required=True, help="path to the engagement YAML file")
    preflight_p.add_argument("--out", required=True, help="the output directory the run will use")
    preflight_p.add_argument("--template-dir", default=None,
                             help="pinned nuclei template directory, as for run (the image sets it)")
    preflight_p.add_argument("--templates-pin", default=None,
                             help="label of the nuclei template set, as for run (the image sets it)")
    preflight_p.add_argument("--accept-refused", action="store_true",
                             help="accept that the run leaves out the planned actions it refuses or denies: the "
                                  "plan check is then PASS instead of INCONCLUSIVE (recorded)")
    preflight_p.add_argument("--json", action="store_true",
                             help="one JSON object per event on stdout, and nothing else")
    _add_planner_options(preflight_p)
    preflight_p.set_defaults(func=_cmd_preflight)

    postflight_p = sub.add_parser(
        "postflight", help="the checks after a run, in order; stops at the first that is not PASS",
        description="Check, in order, after a run: the run (exists, belongs to the engagement, closed); every "
                    "segment of the audit log; the log's SHA-256 against the one stored for the run and shown in "
                    "the report; the egress allowlist cleared, when the run loaded one; the report; then write a "
                    "manifest of the engagement record (every file with its size and SHA-256) under "
                    "<out>/launch/. The first check that is not PASS stops the sequence. The audit log, the "
                    "evidence store and the reports are never changed. Exit 0 all PASS, 1 FAIL, 2 INCONCLUSIVE, "
                    "3 could not start.",
    )
    postflight_p.add_argument("--engagement", required=True, help="path to the engagement YAML file")
    postflight_p.add_argument("--out", required=True, help="the output directory the run wrote to")
    postflight_p.add_argument("--run", default=None, metavar="RUN_ID",
                              help="the run to check (default: the latest run of the engagement in the store)")
    postflight_p.add_argument("--json", action="store_true",
                              help="one JSON object per event on stdout, and nothing else")
    postflight_p.set_defaults(func=_cmd_postflight)

    info_p = sub.add_parser(
        "launch-info", help="the facts about an engagement file that the host launcher asks for; reads only",
        description="Print, for an engagement file: its id and SHA-256, the window and its state now, whether it "
                    "enables openvas, openvas's socket paths and the source of its credential (never the "
                    "credential), and the literal IPs and CIDRs in and out of scope. No name is resolved, nothing "
                    "is sent to a target, no model is called and no file is written. Exit 0, or 2 for a file that "
                    "cannot be read or does not validate.",
    )
    info_p.add_argument("--engagement", required=True, help="path to the engagement YAML file")
    info_p.add_argument("--egress-status", action="store_true",
                        help="with openvas enabled, also ask the egress gateway for its status, on its socket")
    info_p.add_argument("--model-profiles", default=None, metavar="FILE",
                        help="with --planner-profile, also check the model profiles file and report the profile")
    info_p.add_argument("--planner-profile", default=None, metavar="NAME",
                        help="the profile to report: its provider, whether the engagement allows it, and where its key "
                             "comes from (never the key)")
    info_p.add_argument("--json", action="store_true", help="one JSON object on stdout, and nothing else")
    info_p.set_defaults(func=_cmd_launch_info)

    launcher_p = sub.add_parser(
        "launcher", help="print the host launcher: one file that runs the Docker-side checks, preflight, the run "
                         "and postflight from the host",
        description="Print the host launcher to stdout, stamped with this version: a Python file (3.9 or later, "
                    "standard library only) to save on the Docker host. It runs the Docker-side checks, op06d "
                    "preflight, the run and op06d postflight, and stops at the first check that is not PASS "
                    "(docs/operator-runbook.md).",
    )
    launcher_p.set_defaults(func=_cmd_launcher)

    report_p = sub.add_parser(
        "report", help="render an already-stored run to a report (reuses op06d.report_render)",
    )
    report_p.add_argument("--db", required=True, help="path to the evidence store (.db)")
    report_p.add_argument("--run", required=True, help="run_id to render")
    report_p.add_argument("--out", required=True, help="output directory")
    report_p.add_argument("--format", choices=["html", "pdf", "both"], default="html")
    report_p.set_defaults(func=_cmd_report)

    runs_p = sub.add_parser(
        "runs", help="list the runs in an evidence store, with their status and counts",
        description="List the runs in an evidence store. With --close, close one run that is still "
                    "recorded as running because its process stopped without closing it: its tool "
                    "processes still alive are stopped, the run is closed as crashed and its report "
                    f"is written. It asks you to type '{CLOSE_ANSWER}' first.",
    )
    runs_p.add_argument("--db", required=True, help="path to the evidence store (.db)")
    runs_p.add_argument("--close", default=None, metavar="RUN_ID",
                        help="close this running run as crashed (check first that no op06d process "
                             "is still using the store); on a closed run that still has remote "
                             "tasks recorded, ask them to stop again")
    runs_p.add_argument("--yes", action="store_true",
                        help=f"with --close: close without asking for '{CLOSE_ANSWER}' (scripts)")
    runs_p.add_argument("--out", default=None,
                        help="with --close: directory for the report (default: the store's directory)")
    runs_p.set_defaults(func=_cmd_runs)

    worker_p = sub.add_parser(
        "worker", help="run engagements that are started from the web UI",
        description="Wait for the web UI (op06d web --control) and run one engagement at a time. Each run shows its "
                    "brief there and waits for RUN NOW; a risky action waits for Approve. Without an answer in "
                    "10 minutes the run exits, or the action is declined. Needs no terminal. Ctrl+C or SIGTERM "
                    "stops the active run and ends the worker.")
    worker_p.add_argument("--engagements", required=True, metavar="DIR",
                          help="folder with the engagement files the web UI may start: the .yaml files directly in it")
    worker_p.add_argument("--out", required=True, metavar="DIR",
                          help="output folder for the reports, the evidence store and the audit logs")
    worker_p.add_argument("--control", required=True, metavar="DIR",
                          help="control folder, shared with op06d web --control. Outside --out and --engagements")
    worker_p.add_argument("--model-profiles", default=None, metavar="FILE",
                          help="the model profiles file (YAML); with --planner-profile the web UI also offers the llm "
                               "planner")
    worker_p.add_argument("--planner-profile", default=None, metavar="NAME",
                          help="the profile in --model-profiles that plans an llm run")
    worker_p.set_defaults(func=_cmd_worker)

    web_p = sub.add_parser("web", help=web_command.HELP, description=web_command.DESCRIPTION)
    web_command.add_arguments(web_p, tools_loaded=True)
    web_p.set_defaults(func=web_command.run)

    audit_p = sub.add_parser(
        "audit", help="verify an engagement's audit log, or start a new segment beside a damaged one",
        description="verify: check every segment of an engagement's audit log (each entry's hash, the chain, "
                    "the sequence and the links between segments) and show each segment's SHA-256 and any "
                    "sealed damaged tail; it reads only. recover: start the next segment beside a damaged one "
                    "(a torn last line, a malformed or changed entry, a broken chain or sequence, an entry of "
                    "another engagement); the damaged file is never changed. Recovery is never automatic.")
    audit_sub = audit_p.add_subparsers(dest="audit_command", required=True)
    for name, help_text in (("verify", "verify every segment of the log; reads only"),
                            ("recover", "start a new segment beside a damaged log, with a log_recovered entry")):
        q = audit_sub.add_parser(name, help=help_text, description=help_text)
        q.add_argument("--out", required=True,
                       help="the output folder (the log is <out>/audit/<engagement>.audit.jsonl)")
        q.add_argument("--engagement", required=True, help="the engagement id")
        if name == "recover":
            q.add_argument("--reason", required=True, help="why the log is recovered (recorded in log_recovered)")
        q.set_defaults(func=_cmd_audit)

    gateway_p = sub.add_parser(
        "egress-gateway", help="the OpenVAS egress gateway (its own container; docs/openvas-tool.md)",
        description="Translate each stand-in address a run loads, on the internal network of Greenbone's "
                    "ospd-openvas, to its real address, and reject everything else. Runs in its own container "
                    "(docker/openvas-egress.yaml), never as part of op06d run.")
    gateway_p.add_argument("--socket", required=True,
                           help="control socket path, on the volume shared with the OP-06D container")
    gateway_p.add_argument("--inside", required=True,
                           help="the internal network ospd-openvas is on (CIDR), e.g. 172.31.78.0/24")
    gateway_p.add_argument("--stand-ins", required=True,
                           help="the block of the inside network the gateway answers for, one stand-in per "
                                "scanned address (CIDR, outside the network's Docker address range), "
                                "e.g. 172.31.78.128/25")
    gateway_p.add_argument("--host-address", default=None,
                           help="the host's address as seen from the inside network (default: the outside "
                                "leg's default gateway)")
    gateway_p.set_defaults(func=_cmd_egress_gateway)

    probe_p = sub.add_parser(
        "egress-probe", help="the OpenVAS egress probe (in ospd-openvas's network namespace; docs/openvas-tool.md)",
        description="Answer the egress check's TCP probes from ospd-openvas's network namespace. Runs in its "
                    "own container (docker/openvas-egress.yaml), never as part of op06d run.")
    probe_p.add_argument("--socket", required=True,
                         help="probe socket path, on the volume shared with the OP-06D container")
    probe_p.set_defaults(func=_cmd_egress_probe)

    return parser


def _cmd_worker(args: argparse.Namespace) -> int:
    from op06d.worker import run_worker  # it calls run_engagement, so it imports this module
    try:
        baked = load_toolchain()
        chain = resolve_run_toolchain(baked, template_dir=None, templates_pin=None,
                                      **{f"{k}_version": None for k in active_registry().version_keys()})
        llm = None
        if any(getattr(args, a) is not None for a in _PROFILE_ARGS):
            llm = _llm_options(argparse.Namespace(**{**dict.fromkeys(_LLM_ONLY_ARGS), **vars(args)}))
        return run_worker(args.engagements, args.out, args.control, llm=llm, require_output_volume=baked is not None,
                          template_dir=chain.template_dir, templates_pin=chain.templates_pin,
                          tool_versions=chain.tool_versions)
    except (PlannerPolicyError, ToolchainError, OutputDirectoryError, ControlError, WriterLockError) as exc:
        print(f"error: {scrub_text(str(exc))}", file=sys.stderr)
        return 2


def _cmd_egress_gateway(args: argparse.Namespace) -> int:
    from op06d.egress_service import run_gateway  # the gateway container only
    return run_gateway(socket_path=args.socket, inside=args.inside, stand_ins=args.stand_ins,
                       host_address=args.host_address)


def _cmd_egress_probe(args: argparse.Namespace) -> int:
    from op06d.egress_service import run_probe  # the probe container only
    return run_probe(socket_path=args.socket)


LAUNCH_COMMANDS = ("preflight", "postflight")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    argv = sys.argv[1:] if argv is None else list(argv)
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        # preflight and postflight: bad arguments are "could not start" (3), not argparse's 2.
        if exc.code == 2 and argv and argv[0] in LAUNCH_COMMANDS:
            from op06d.launch import EXIT_NOT_STARTED
            return EXIT_NOT_STARTED
        raise
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
