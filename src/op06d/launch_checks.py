# SPDX-License-Identifier: AGPL-3.0-or-later
"""The launch checks of ``op06d preflight`` and ``op06d postflight``, on the
core in ``op06d.launch``.

``run_preflight`` and ``run_postflight`` build their checks, run them in
order through ``op06d.launch.run_sequence`` (each event goes to the caller's
callback), save the sequence's record under ``<out>/launch/`` and return a
``LaunchOutcome``. Both hold the output folder's writer lock
(``op06d.writer_lock``) while their checks run, and release it on every way
out. Neither writes an audit log entry.

Preflight (before a run), in order: ``engagement``, ``output``, ``openvas``
(when the plan includes openvas), ``egress`` (when a planned tool uses the
egress gateway), ``plan``. It sends nothing to a target, calls no model and
starts no tool: the plan is ``op06d plan``'s preview (``preflight_engagement``);
OpenVAS is asked only for its readiness (nothing is created on gvmd); the
egress gateway only for its status.

Postflight (after a run), in order: ``run``, ``audit_chain``, ``audit_hash``,
``egress`` (when the run loaded an allowlist), ``report``, ``record`` (the
manifest). It reads the evidence store through a private copy
(``EvidenceStore.read_snapshot``) and never changes the audit log, the
evidence store or a report; the only files it writes are its manifest and
its record under ``<out>/launch/``.

The audit log's hash: ``op06d.closing.close_run`` takes the SHA-256 of the
segment the run is closed in after the run's last entry (``findings_merged``)
and stores it with the run (``runs.audit_log_sha256``, and every spanned
segment's in ``runs.audit_segments_json``); the run writes nothing to the log
after it. A later run on the same folder, or a later ``op06d runs --close``,
appends to the same segment, so its hash changes legitimately; ``audit_hash``
then finds the prefix of the segment, at an entry boundary, whose hash is the
stored one, and lists the entries after it.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from op06d import launch, writer_lock
from op06d.audit import (
    DAMAGE_DESCRIPTIONS,
    AuditEntry,
    AuditError,
    LogState,
    inspect_log,
    segment_name,
    segment_paths,
)
from op06d.cli import (
    DEFAULT_LLM_LIMITS,
    OutputDirectoryError,
    PlannerPolicyError,
    _close_command,
    _egress_tools,
    _segment_lines,
    preflight_engagement,
    prepare_output_dir,
    recover_command,
)
from op06d.closing import report_paths
from op06d.egress import GATEWAY_SOCKET_OPTION, PROBE_SOCKET_OPTION, EgressUnavailable, GatewayClient
from op06d.engagement import Engagement, EngagementError, parse_engagement
from op06d.evidence import STATUS_COMPLETED, STATUS_RUNNING, EvidenceError, EvidenceStore, RunRow
from op06d.launch import Check, SequenceResult, Verdict, run_sequence, save_record
from op06d.llm import LLMConfigError, profile_key
from op06d.preflight import WINDOW_OPEN, Preflight, plan_sha256, render_preflight, window_state
from op06d.providers import endpoint_host
from op06d.remote import NOT_READY, READY
from op06d.targets import opted_in_for
from op06d.toolplugin import active_registry
from op06d.tools import PREVIEW_APPROVAL, PREVIEW_DENIED, PREVIEW_REFUSED, Tool
from op06d.writer_lock import LOCK_NAME, WriterLockError, WriterLockHeld, describe_holder

__all__ = ["PREFLIGHT", "POSTFLIGHT", "PreflightOptions", "PostflightOptions", "LaunchOutcome",
           "run_preflight", "run_postflight", "preflight_checks", "postflight_checks"]

PREFLIGHT = "preflight"
POSTFLIGHT = "postflight"
MANIFEST = "manifest"
DB_NAME = "evidence.db"
OPENVAS = "openvas"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _sha256_file(path: Path) -> tuple[int, str]:
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
            size += len(chunk)
    return size, digest.hexdigest()


def _one_line(exc: BaseException) -> str:
    text = " ".join(str(exc).split())
    return f"{type(exc).__name__}: {text}" if text else type(exc).__name__


@dataclass
class LaunchOutcome:
    """What a sequence ended with, and where its record is (or why there is none)."""

    result: SequenceResult
    record_path: Path | None = None
    record_error: str | None = None

    @property
    def exit_code(self) -> int:
        return self.result.exit_code


# --- shared pieces ----------------------------------------------------------------------

def _load_engagement_check(path: Path, state: dict[str, Any]) -> Verdict | None:
    """Read, hash and validate the engagement file; fill ``state`` (engagement,
    engagement_sha256, engagement_size). A FAIL verdict, or None when it loads."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        return Verdict.failed([f"cannot read the engagement file {path}: {exc.strerror or exc}"],
                              ["give the path of the engagement file with --engagement"], path=str(path))
    sha = hashlib.sha256(raw).hexdigest()
    state["engagement_sha256"], state["engagement_size"] = sha, len(raw)
    try:
        eng = parse_engagement(raw.decode("utf-8"))
    except UnicodeDecodeError:
        return Verdict.failed([f"the engagement file {path} is not UTF-8 text", f"sha256: {sha}"],
                              ["fix the engagement file and run this again"], sha256=sha)
    except EngagementError as exc:
        return Verdict.failed([f"the engagement file {path} does not validate: {exc}", f"sha256: {sha}"],
                              ["fix the engagement file and run this again"], sha256=sha)
    state["engagement"] = eng
    return None


def _engagement_lines(eng: Engagement, path: Path, sha: str) -> list[str]:
    a = eng.authorization
    return [f"engagement: {eng.engagement} ({path})",
            f"client: {a.client}",
            f"signed_scope_ref: {a.signed_scope_ref}",
            f"authorized_by: {a.authorized_by}",
            f"window: {a.window[0].isoformat()} to {a.window[1].isoformat()}",
            f"sha256: {sha}"]


def _engagement_data(eng: Engagement, sha: str) -> dict[str, Any]:
    a = eng.authorization
    return {"engagement": eng.engagement, "client": a.client, "signed_scope_ref": a.signed_scope_ref,
            "authorized_by": a.authorized_by, "window": [a.window[0].isoformat(), a.window[1].isoformat()],
            "sha256": sha}


def _take_lock(out: Path, command: str, engagement: str, state: dict[str, Any], *,
               run_id: str | None = None) -> Verdict | None:
    try:
        state["lock"] = writer_lock.acquire(out, command=command, engagement=engagement, run_id=run_id)
    except WriterLockHeld as exc:
        return Verdict.failed(
            [f"another op06d process is writing to {exc.folder}: {describe_holder(exc.holder)} "
             f"(from {exc.lock_path})"],
            ["one writer per output folder: wait for it to finish, then run this again"],
            holder=exc.holder or {})
    except WriterLockError as exc:
        return Verdict.failed([str(exc)], ["make the output folder writable, then run this again"])
    return None


def _damage_verdict(state: LogState, out: Path, engagement: str, what: str) -> Verdict:
    d = state.problem
    assert d is not None
    detail = [f"the audit log does not verify ({what})", f"file: {d.path}"]
    if d.line:
        detail.append(f"line: {d.line}")
    detail.append(f"damage: {DAMAGE_DESCRIPTIONS.get(d.kind, d.kind)}: {d.detail}")
    if d.recoverable:
        nxt = ["the damaged file stays as it is; to go on, start a new segment of the log beside it:",
               recover_command(out, engagement)]
    else:
        nxt = ["a recovery cannot seal this: a segment of the log was changed or removed after it was written. "
               "Keep this folder as evidence and give the next run another --out."]
    return Verdict.failed(detail, nxt, damage=d.as_dict(), file=str(d.path), recoverable=d.recoverable)


def _record_folder_problem(out: Path, require_volume: bool, mountinfo: str | None, *, create: bool) -> str | None:
    """Why no record can be saved in ``out`` (by the run's own rules), or None."""
    if not create and not out.is_dir():
        return f"there is no output folder at {out}"
    try:
        prepare_output_dir(out, require_volume=require_volume, mountinfo=mountinfo)
    except OutputDirectoryError as exc:
        return str(exc).split("; nothing was run")[0]
    return None


def _finish(name: str, checks: Sequence[Check], emit: Callable[[dict[str, Any]], None], state: dict[str, Any], *,
            out: Path, context: dict[str, Any], body: Callable[[SequenceResult], dict[str, Any]],
            record_problem: Callable[[], str | None]) -> LaunchOutcome:
    """Run the sequence, save its record, release the writer lock (on every way out)."""
    try:
        result = run_sequence(name, checks, emit, context=context)
        outcome = LaunchOutcome(result)
        problem = state.get("output_unusable") or record_problem()
        if problem:
            outcome.record_error = problem
        else:
            eng = state.get("engagement")
            try:
                outcome.record_path = save_record(out, name, eng.engagement if eng else None, body(result),
                                                  at=result.started_at)
            except OSError as exc:
                outcome.record_error = f"{_one_line(exc)}"
        return outcome
    finally:
        lock = state.get("lock")
        if lock is not None:
            lock.release()


def _record_body(name: str, result: SequenceResult, state: dict[str, Any], engagement_path: Path,
                 out: Path, options: dict[str, Any]) -> dict[str, Any]:
    eng = state.get("engagement")
    sha = state.get("engagement_sha256")
    return {
        "command": f"op06d {name}", "engagement": eng.engagement if eng else None,
        "engagement_file": {"path": str(engagement_path), "sha256": sha} if sha else None,
        "out": str(out), "options": options, "started_at": result.started_at, "ended_at": result.ended_at,
        "verdict": result.verdict, "exit_code": result.exit_code, "stopped_at": result.stopped_at,
        "events": list(result.events),
    }


# --- preflight --------------------------------------------------------------------------

@dataclass
class PreflightOptions:
    """``op06d preflight``'s arguments, and the injection points of tests
    (``tools``, ``resolver``, ``clock``, ``gateway``, ``openvas_readiness``,
    ``mountinfo``)."""

    engagement: str | Path
    out: str | Path
    planner_mode: str = "fixed"
    template_dir: str | None = None
    templates_pin: str = ""
    llm_settings: Any = None
    limits: Any = None
    max_iterations: int = DEFAULT_LLM_LIMITS["max_iterations"]
    accept_refused: bool = False
    require_volume: bool = False
    tools: Iterable[Tool] | None = None
    resolver: Callable[[str], Sequence[str]] | None = None
    clock: Callable[[], datetime] | None = None
    gateway: Callable[[str], GatewayClient] = GatewayClient
    openvas_readiness: Callable[[Engagement], tuple[str, list[str]]] | None = None
    mountinfo: str | None = None

    def record(self) -> dict[str, Any]:
        """The options as the record keeps them (no credential: the API key is never an option)."""
        llm = self.llm_settings
        return {"planner": self.planner_mode, "template_dir": self.template_dir,
                "templates_pin": self.templates_pin, "accept_refused": self.accept_refused,
                "require_output_volume": self.require_volume,
                **({"llm_provider": llm.provider, "model": llm.model, "llm_role": "planner",
                    "llm_profile": llm.profile.name if llm.profile is not None else None, "llm_format": llm.format,
                    "llm_endpoint": endpoint_host(llm.endpoint) if llm.endpoint else None}
                   if llm is not None else {})}


def preflight_checks(opts: PreflightOptions, state: dict[str, Any]) -> list[Check]:
    """The five preflight checks, in order, sharing ``state``."""
    path = Path(opts.engagement)
    out = Path(opts.out)
    now = opts.clock or _utcnow

    def eng() -> Engagement:
        return state["engagement"]

    def preview() -> Preflight:
        """``op06d plan``'s preview, computed once (or its error, raised again)."""
        if "preview" not in state:
            try:
                state["preview"] = preflight_engagement(
                    path, planner_mode=opts.planner_mode, template_dir=opts.template_dir,
                    templates_pin=opts.templates_pin, tools=opts.tools, llm_settings=opts.llm_settings,
                    limits=opts.limits, max_iterations=opts.max_iterations, resolver=opts.resolver,
                    clock=opts.clock)
            except Exception as exc:
                state["preview"] = exc
        p = state["preview"]
        if isinstance(p, Exception):
            raise p
        return p

    def planned() -> set[str]:
        """The tools the plan uses: the fixed plan's actions, or the tools offered to the model.
        When the plan cannot be computed (check 5 says why): every plugin the engagement enables."""
        try:
            p = preview()
        except Exception:
            return {pl.name for pl in active_registry() if not pl.opt_in} | set(opted_in_for(eng()))
        if p.planner == "fixed":
            return {a.tool for a in p.actions}
        return {str(t["name"]) for t in p.tools}

    # 1 ---------------------------------------------------------------------------------
    def check_engagement() -> Verdict:
        failed = _load_engagement_check(path, state)
        if failed is not None:
            return failed
        e = eng()
        sha = state["engagement_sha256"]
        lines = _engagement_lines(e, path, sha)
        window, text = window_state(e, now())
        lines.append(f"window now: {text}")
        data = {**_engagement_data(e, sha), "window_state": window}
        if window != WINDOW_OPEN:
            return Verdict.failed(lines, ["run preflight inside the authorized window; a run outside it sends "
                                          "nothing (every action is denied at the gate)"], **data)
        return Verdict.passed(*lines, **data)

    # 2 ---------------------------------------------------------------------------------
    def check_output() -> Verdict:
        e = eng()
        try:
            prepare_output_dir(out, require_volume=opts.require_volume, mountinfo=opts.mountinfo)
        except OutputDirectoryError as exc:
            why = str(exc).split("; nothing was run")[0]
            state["output_unusable"] = why
            nxt = ("mount a host directory read-write (for example -v \"$PWD/out:/out\"), pass --out /out, "
                   "and pass --user with the directory's owner")
            return Verdict.failed([why], [nxt], out=str(out))
        lines = [f"output folder: {out} is writable"
                 + (" and on a mounted volume" if opts.require_volume else "")]
        failed = _take_lock(out, "op06d preflight", e.engagement, state)
        if failed is not None:
            return failed
        lines.append(f"writer lock: free; held by this preflight until it ends ({out / LOCK_NAME})")
        log_path = out / "audit" / segment_name(e.engagement, 1)
        try:
            log = inspect_log(log_path)
        except AuditError as exc:
            return Verdict.failed([*lines, f"the audit log cannot be read: {exc}"],
                                  ["check the permissions of the audit folder, then run this again"])
        if log.problem is not None:
            v = _damage_verdict(log, out, e.engagement, "the run refuses to extend a damaged log")
            return Verdict.failed([*lines, *v.detail], v.next, **v.data)
        if log.entries:
            lines.append(f"audit log: {log.active.path} verifies, {len(log.entries)} entries in "
                         f"{len(log.segments)} segment(s); the run continues it")
        else:
            lines.append(f"audit log: none yet for {e.engagement}; the run starts one at {log_path}")
        return Verdict.passed(*lines, out=str(out), audit_entries=len(log.entries),
                              audit_segments=len(log.segments))

    # 3 ---------------------------------------------------------------------------------
    def openvas_applies() -> str | None:
        return None if OPENVAS in planned() else "the plan includes no openvas action"

    def check_openvas() -> Verdict:
        ask = opts.openvas_readiness
        if ask is None:
            plugin = active_registry().get(OPENVAS)
            ask = plugin.long_running.readiness if plugin is not None and plugin.long_running else None
        if ask is None:
            return Verdict.inconclusive(["this build has no openvas readiness check"],
                                        ["use an OP-06D build with the openvas plugin"])
        verdict, lines = ask(eng())
        if verdict == READY:
            return Verdict.passed(*lines, readiness=verdict)
        if verdict == NOT_READY:
            return Verdict.failed(lines, ["wait for gvmd's feed and VT load to finish, then run preflight "
                                          "again; nothing was created on gvmd"], readiness=verdict)
        options = eng().tool_options_for(OPENVAS) or {}
        return Verdict.inconclusive(
            lines, [f"check that gvmd's socket is mounted at {options.get('gmp_socket')} and that "
                    "tool_credentials.openvas is the GMP password, then run preflight again"],
            readiness=verdict)

    # 4 ---------------------------------------------------------------------------------
    def egress_names() -> frozenset[str]:
        return _egress_tools(planned())

    def egress_applies() -> str | None:
        return None if egress_names() else "no tool in the plan uses the egress gateway"

    def check_egress() -> Verdict:
        names = egress_names()
        options = eng().tool_options_for(min(names)) or {}
        gw, probe = options.get(GATEWAY_SOCKET_OPTION), options.get(PROBE_SOCKET_OPTION)
        missing = [k for k, v in ((GATEWAY_SOCKET_OPTION, gw), (PROBE_SOCKET_OPTION, probe)) if not v]
        if missing:
            return Verdict.failed(
                [f"egress gateway: not configured (tool_options.{min(names)} sets no {' or '.join(missing)}); "
                 f"every {', '.join(sorted(names))} action would be refused"],
                [f"set {GATEWAY_SOCKET_OPTION} and {PROBE_SOCKET_OPTION} in tool_options.{min(names)} "
                 "(docs/openvas-tool.md)"])
        lines = [f"sockets: gateway {gw}, probe {probe} (the probe is not called by preflight)"]
        try:
            status = opts.gateway(str(gw)).status()
        except EgressUnavailable as exc:
            return Verdict.inconclusive(
                [*lines, f"the egress gateway does not answer: {exc}"],
                ["start the egress gateway's container and mount its socket volume in this container "
                 "(docs/openvas-tool.md), then run preflight again"])
        count, held = status.get("count"), status.get("run_id")
        if not isinstance(count, int):
            return Verdict.inconclusive([*lines, "the egress gateway's status reports no list count"],
                                        ["check the egress gateway's version against this image"])
        data = {"gateway_socket": gw, "count": count, "run_id": held, "stand_ins": status.get("stand_ins")}
        if count or held:
            lines.append(f"the egress gateway holds a list: run {held or '(none named)'}, {count} address(es), "
                         f"expires {status.get('expires')}")
            return Verdict.failed(lines, _close_hint(out, held), **data)
        lines.append(f"the egress gateway answers: no list held (count 0, no run_id); stand-in pool "
                     f"{status.get('stand_ins')}")
        return Verdict.passed(*lines, **data)

    # 5 ---------------------------------------------------------------------------------
    def check_plan() -> Verdict:
        try:
            p = preview()
        except (PlannerPolicyError, EngagementError, ValueError, OSError) as exc:
            return Verdict.failed([f"the planner settings are refused: {exc}"],
                                  ["fix the planner options (op06d plan shows the same error)"])
        try:
            same = hashlib.sha256(path.read_bytes()).hexdigest() == state["engagement_sha256"]
        except OSError:
            same = False
        if not same:
            return Verdict.failed(["the engagement file changed while preflight ran"],
                                  ["run preflight again on the engagement file the run will use"])
        lines = list(render_preflight(p, launch=True))
        profile = opts.llm_settings.profile if opts.llm_settings is not None else None
        if profile is not None:  # allowed by the engagement (preview), so its key may be read
            try:
                key = profile_key(profile)
            except LLMConfigError as exc:
                return Verdict.failed([*lines, f"the planner's key cannot be used: {exc}"],
                                      ["set the variable or the file that the profile's key names, then run "
                                       "preflight again"])
            lines.append("the profile's key is there and can be used; it was not sent" if key is not None
                         else "the profile has no key")
        if p.planner != "fixed":
            lines.append("the planner settings validate; the actions are chosen by the model at run time, "
                         "and each is decided when it is proposed")
            return Verdict.passed(*lines, planner=p.planner, llm=p.llm or {})
        digest = plan_sha256(p)
        lines.append(f"plan sha256: {digest} (the run brief shows the same value when the plan is the same)")
        total = len(p.actions)
        numbered = list(enumerate(p.actions, start=1))
        shown = {n: next((ln for ln in lines if ln.startswith(f"[{n}/{total}] ")), f"[{n}/{total}]")
                 for n, _ in numbered}
        approvals = [shown[n] for n, a in numbered if a.decision == PREVIEW_APPROVAL]
        not_runnable = [shown[n] for n, a in numbered if a.decision in (PREVIEW_REFUSED, PREVIEW_DENIED)]
        runnable = total - len(not_runnable)
        data = {"planner": "fixed", "plan_sha256": digest, "actions": total, "counts": p.counts(),
                "approvals": approvals, "refused_or_denied": not_runnable,
                "accept_refused": opts.accept_refused}
        if runnable == 0:
            return Verdict.failed([*lines, "no action could run: every planned action is refused or denied"],
                                  ["op06d plan shows why each is refused or denied; fix the engagement or the "
                                   "options"], **data)
        if approvals:
            lines.append(f"approvals the run will ask for: {len(approvals)}")
            lines.extend(f"  {a}" for a in approvals)
        else:
            lines.append("approvals the run will ask for: none")
        if not_runnable and not opts.accept_refused:
            return Verdict.inconclusive(
                [*lines, f"refused or denied: {len(not_runnable)} of {total} action(s); the run will not run them:",
                 *(f"  {a}" for a in not_runnable)],
                ["fix their cause, or run preflight again with --accept-refused to accept that the run leaves "
                 "them out (recorded)"], **data)
        if not_runnable:
            lines.append(f"accepted with --accept-refused: {len(not_runnable)} refused or denied action(s) the run "
                         "will not run:")
            lines.extend(f"  {a}" for a in not_runnable)
            data["accepted_refused"] = not_runnable
        return Verdict.passed(*lines, **data)

    return [
        Check("engagement", "the engagement file validates and its window is open", check_engagement),
        Check("output", "the output folder is usable, its writer lock is free and its audit log verifies",
              check_output),
        Check("openvas", "OpenVAS is ready to scan (feeds, scanner, VTs)", check_openvas, openvas_applies),
        Check("egress", "the egress gateway answers and holds no list", check_egress, egress_applies),
        Check("plan", "the plan: what the run would do", check_plan),
    ]


def _close_hint(out: Path, run_id: object) -> list[str]:
    """What to do about a list the gateway still holds for ``run_id``."""
    if not run_id:
        return ["the gateway clears a list at its expiry; to clear it now, restart the egress gateway's "
                "container (it starts with no list)"]
    db = out / DB_NAME
    here = None
    if db.is_file():
        try:
            with EvidenceStore.read_snapshot(db) as store:
                here = store.get_run(str(run_id))
        except Exception:
            here = None
    if here is not None and here.status == STATUS_RUNNING:
        return [f"run {run_id} is recorded as running in {db}. If it is still running, wait for it to end; "
                f"if its process stopped without closing it, close it (this clears its list): "
                f"{_close_command(db, str(run_id))}"]
    if here is not None:
        return [f"run {run_id} in {db} is {here.status}, but its list is still held: the gateway clears it at "
                "its expiry; to clear it now, restart the egress gateway's container (it starts with no list)"]
    return [f"if run {run_id} is still running, wait for it to end; if its process stopped without closing it, "
            f"close it from its own output folder (this clears its list): op06d runs --db <its evidence.db> "
            f"--close {run_id}"]


def run_preflight(opts: PreflightOptions, emit: Callable[[dict[str, Any]], None]) -> LaunchOutcome:
    """Run the preflight checks and save the record (``<out>/launch/<engagement>.preflight.<time>.json``)."""
    state: dict[str, Any] = {}
    out = Path(opts.out)
    checks = preflight_checks(opts, state)
    context = {"engagement_file": str(opts.engagement), "out": str(out), **opts.record()}
    return _finish(PREFLIGHT, checks, emit, state, out=out, context=context,
                   body=lambda r: _record_body(PREFLIGHT, r, state, Path(opts.engagement), out, opts.record()),
                   record_problem=lambda: _record_folder_problem(out, opts.require_volume, opts.mountinfo,
                                                                 create=True))


# --- postflight -------------------------------------------------------------------------

@dataclass
class PostflightOptions:
    """``op06d postflight``'s arguments, and the injection points of tests."""

    engagement: str | Path
    out: str | Path
    run_id: str | None = None
    require_volume: bool = False
    gateway: Callable[[str], GatewayClient] = GatewayClient
    mountinfo: str | None = None
    clock: Callable[[], datetime] | None = None

    def record(self) -> dict[str, Any]:
        return {"run": self.run_id, "require_output_volume": self.require_volume}


@dataclass
class _Later:
    """What follows the stored hash's prefix in a segment."""

    entries: list[AuditEntry] = field(default_factory=list)
    unparsed: int = 0  # bytes that are no entry (a damaged tail a later recovery sealed)


def _matching_prefix(raw: bytes, sha: str) -> int | None:
    """The length of the prefix of ``raw``, ending at a line end, whose SHA-256 is ``sha``; None if none."""
    digest = hashlib.sha256()
    if digest.hexdigest() == sha:
        return 0
    offset = 0
    while True:
        end = raw.find(b"\n", offset)
        if end < 0:
            return None
        digest.update(raw[offset:end + 1])
        offset = end + 1
        if digest.hexdigest() == sha:
            return offset


def _later(raw: bytes) -> _Later:
    later = _Later()
    offset = 0
    while offset < len(raw):
        end = raw.find(b"\n", offset)
        line = raw[offset:] if end < 0 else raw[offset:end]
        try:
            later.entries.append(AuditEntry.model_validate_json(line))
        except ValueError:
            later.unparsed += len(raw) - offset
            break
        offset = len(raw) if end < 0 else end + 1
    return later


def _describe_later(later: _Later, run_id: str) -> list[str]:
    lines = []
    if later.entries:
        first, last = later.entries[0].seq, later.entries[-1].seq
        runs: dict[str, list[str]] = {}
        for e in later.entries:
            rid = e.parameters.get("run_id") if isinstance(e.parameters, dict) else None
            runs.setdefault(str(rid) if rid else "no run", []).append(e.event)
        lines.append(f"{len(later.entries)} later entr{'y' if len(later.entries) == 1 else 'ies'} "
                     f"(seq {first}-{last}) explain the difference:")
        for rid, events in runs.items():
            who = ("this run, after its close" if rid == run_id
                   else ("outside any run" if rid == "no run" else f"run {rid}"))
            shown = ", ".join(dict.fromkeys(events))
            lines.append(f"  {len(events)} of {who}: {shown}")
    if later.unparsed:
        lines.append(f"{later.unparsed} byte(s) after them are no entry: a damaged tail that a later recovery "
                     "of the log sealed")
    return lines


def _wal_files(db: Path) -> list[Path]:
    wal = db.with_name(db.name + "-wal")
    return [wal] if wal.is_file() and wal.stat().st_size > 0 else []


def postflight_checks(opts: PostflightOptions, state: dict[str, Any]) -> list[Check]:
    """The six postflight checks, in order, sharing ``state``."""
    path = Path(opts.engagement)
    out = Path(opts.out)
    db = out / DB_NAME

    def eng() -> Engagement:
        return state["engagement"]

    def run() -> RunRow:
        return state["run"]

    def _in_out(recorded: str | None) -> Path | None:
        """The audit segment ``recorded`` names, in this --out's audit folder:
        by its file name only, never the path the store recorded (which may be
        another copy of the folder)."""
        if not recorded:
            return None
        name = Path(recorded.replace("\\", "/")).name
        return out / "audit" / name if name else None

    # 1 ---------------------------------------------------------------------------------
    def check_run() -> Verdict:
        failed = _load_engagement_check(path, state)
        if failed is not None:
            return failed
        e = eng()
        lines = _engagement_lines(e, path, state["engagement_sha256"])
        if not db.is_file():
            return Verdict.failed([*lines, f"no evidence store at {db}"],
                                  ["give the --out the run wrote to"])
        failed = _take_lock(out, "op06d postflight", e.engagement, state, run_id=opts.run_id)
        if failed is not None:
            return Verdict.failed([*lines, *failed.detail],
                                  ["if the writer is a run, it is still running: wait for it to end, then run "
                                   "postflight again"], **failed.data)
        try:
            with EvidenceStore.read_snapshot(db) as store:
                runs = store.list_runs()
                ours = [r for r in runs if r.engagement == e.engagement]
                if opts.run_id is not None:
                    r = next((x for x in runs if x.run_id == opts.run_id), None)
                else:
                    r = ours[-1] if ours else None
                state["runs"] = ours
                if r is not None:
                    state["egress_record"] = store.get_egress(r.run_id)
        except (EvidenceError, OSError) as exc:
            return Verdict.failed([*lines, f"the evidence store {db} cannot be read: {exc}"],
                                  ["keep this folder as it is, and check the store with op06d runs --db"])
        if r is None:
            what = f"no run {opts.run_id}" if opts.run_id else f"no run of engagement {e.engagement}"
            return Verdict.failed([*lines, f"{what} in {db}"], ["list the runs with: op06d runs --db " + str(db)])
        state["run"] = r
        lines += [f"run: {r.run_id}", f"started: {r.started_at}", f"ended: {r.ended_at or '-'}",
                  f"status: {r.status}"]
        data = {"run_id": r.run_id, "status": r.status, "started_at": r.started_at, "ended_at": r.ended_at,
                **_engagement_data(e, state["engagement_sha256"])}
        if r.engagement != e.engagement:
            return Verdict.failed([*lines, f"run {r.run_id} belongs to engagement {r.engagement}, not "
                                           f"{e.engagement}"],
                                  ["give the engagement file of that run, or its own --run"], **data)
        if r.status == STATUS_RUNNING or r.ended_at is None:
            return Verdict.failed(
                [*lines, f"run {r.run_id} is still recorded as running"],
                [f"if no op06d process is still using it (no op06d container: docker ps), close it with: "
                 f"{_close_command(db, r.run_id)}; then run postflight again"], **data)
        if r.status != STATUS_COMPLETED:
            lines.append(f"the run ended as {r.status}; its record is checked all the same")
        return Verdict.passed(*lines, **data)

    # 2 ---------------------------------------------------------------------------------
    def check_chain() -> Verdict:
        r = run()
        log_path = _in_out(r.audit_log_path)
        if log_path is None:
            return Verdict.failed([f"run {r.run_id} records no audit log"],
                                  ["keep this folder as evidence: the run's liability record is missing"])
        recorded = [log_path, *(p for p in (_in_out(str(s.get("path") or "")) for s in r.audit_segments)
                                if p is not None)]
        missing = [p for p in dict.fromkeys(recorded) if not p.is_file()]
        if missing:
            return Verdict.failed([f"the run's audit log segment {p} does not exist in this folder" for p in missing],
                                  ["postflight checks only the folder it is given: copy the run's whole audit "
                                   "folder into it, or give the --out the run wrote to"],
                                  missing=[str(p) for p in missing])
        try:
            log = inspect_log(log_path)
        except AuditError as exc:
            return Verdict.failed([f"the audit log cannot be read: {exc}"],
                                  ["check that the audit folder is the run's and is readable"])
        state["log"], state["log_path"] = log, log_path
        if log.problem is not None:
            return _damage_verdict(log, out, eng().engagement, "postflight changes nothing")
        lines = [f"audit log: {log_path}", *_segment_lines(log),
                 f"verified: {len(log.entries)} entries in {len(log.segments)} segment(s)"]
        return Verdict.passed(*lines, entries=len(log.entries), segments=len(log.segments))

    # 3 ---------------------------------------------------------------------------------
    def check_hash() -> Verdict:
        r = run()
        log: LogState = state["log"]
        stored = ([(str(s["path"]), str(s["sha256"])) for s in r.audit_segments]
                  if r.audit_segments else [(r.audit_log_path or "", r.audit_log_sha256 or "")])
        if not r.audit_log_sha256 or not all(sha for _, sha in stored):
            return Verdict.failed([f"run {r.run_id} has no audit log hash stored"],
                                  ["keep this folder as evidence: the run was closed without its log's hash"])
        by_name = {s.path.name: s for s in log.segments}
        lines: list[str] = []
        failed: list[str] = []
        explained: list[str] = []
        checked = []
        for i, (recorded, sha) in enumerate(stored):
            last = i == len(stored) - 1
            local = _in_out(recorded)
            seg = by_name.get(local.name) if local is not None else None
            if local is None or seg is None or seg.path != local or not local.is_file():
                failed.append(f"{local or recorded}: the segment the run's hash names does not exist in this "
                              "folder")
                continue
            checked.append({"segment": seg.path.name, "stored": sha, "now": seg.sha256})
            if seg.sha256 == sha:
                lines.append(f"{seg.path.name}: sha256 {sha} equals the one stored for the run")
                continue
            if not last:
                failed.append(f"{seg.path.name}: sha256 now {seg.sha256}, stored {sha}: a segment the run was "
                              "closed past changed")
                continue
            raw = seg.path.read_bytes()
            k = _matching_prefix(raw, sha)
            if k is None:
                failed.append(f"{seg.path.name}: sha256 now {seg.sha256}, stored {sha}; no part of it, from the "
                              "start to an entry's end, has the stored hash: it was changed after the run closed")
                continue
            later = _later(raw[k:])
            explained.append(f"{seg.path.name}: sha256 now {seg.sha256}; the stored {sha} is that of its first "
                             f"{k} bytes, which are as the run left them")
            explained.extend(_describe_later(later, r.run_id))
        html, _ = report_paths(r.engagement, r.run_id, out)
        if html.is_file():
            text = html.read_text(encoding="utf-8", errors="replace")
            missing = [sha for _, sha in stored if sha not in text]
            if missing:
                failed.append(f"the report {html.name} does not show the stored hash "
                              f"{', '.join(missing)}")
            else:
                lines.append(f"the report {html.name} shows the same value")
        else:
            lines.append(f"no report at {html} to compare (the report check looks at it)")
        data = {"segments": checked}
        if failed:
            return Verdict.failed([*lines, *explained, *failed],
                                  ["keep this folder as evidence: the audit log or the report does not match "
                                   "what the run stored"], **data)
        if explained:
            return Verdict.inconclusive(
                [*lines, *explained],
                ["a later run or close in the same folder appended these entries; check that they are the ones "
                 "listed, then run postflight for the latest run of the folder"], **data)
        return Verdict.passed(*lines, **data)

    # 4 ---------------------------------------------------------------------------------
    def egress_applies() -> str | None:
        record = state.get("egress_record")
        if isinstance(record, Mapping) and record.get("loaded"):
            return None
        return "the run loaded no egress allowlist"

    def check_egress() -> Verdict:
        r = run()
        record = state["egress_record"]
        socket_path = record.get("gateway_socket")
        lines = [f"allowlist: {', '.join(map(str, record.get('addresses') or []))} "
                 f"(sha256 {record.get('sha256')}, expires {record.get('expires')})"]
        problems = []
        if record.get("cleared"):
            lines.append(f"the run's record: cleared ({record.get('clear_note')})")
        else:
            problems.append(f"the run's record does not say cleared ({record.get('clear_note') or 'no note'})")
        hint = ["the gateway clears a list at its expiry; to clear it now, restart the egress gateway's container "
                "(it starts with no list)"]
        data = {"gateway_socket": socket_path, "cleared": bool(record.get("cleared"))}
        try:
            status = opts.gateway(str(socket_path)).status()
        except EgressUnavailable as exc:
            if problems:
                return Verdict.failed([*lines, *problems, f"the egress gateway does not answer: {exc}"], hint, **data)
            return Verdict.inconclusive([*lines, f"the egress gateway does not answer: {exc}"],
                                        ["start the egress gateway's container and mount its socket volume, then "
                                         "run postflight again"], **data)
        held = status.get("run_id")
        data["gateway_run_id"] = held
        if held == r.run_id:
            problems.append(f"the egress gateway still holds this run's list ({status.get('count')} address(es), "
                            f"expires {status.get('expires')})")
        else:
            lines.append("the egress gateway holds " + (f"run {held}'s list, not this run's" if held
                                                         else "no list"))
        if problems:
            return Verdict.failed([*lines, *problems], hint, **data)
        return Verdict.passed(*lines, **data)

    # 5 ---------------------------------------------------------------------------------
    def check_report() -> Verdict:
        r = run()
        html, pdf = report_paths(r.engagement, r.run_id, out)
        rerender = f"op06d report --db {db} --run {r.run_id} --out {out}"
        if not html.is_file() or html.stat().st_size == 0:
            what = "is empty" if html.is_file() else "does not exist"
            return Verdict.failed([f"the HTML report {html} {what}"],
                                  [f"render it again from the evidence store: {rerender}"], html=str(html))
        lines = [f"HTML report: {html} ({html.stat().st_size} bytes)"]
        if pdf.is_file():
            if pdf.stat().st_size == 0:
                return Verdict.failed([*lines, f"the PDF report {pdf} is empty"],
                                      [f"render it again: {rerender} --format pdf"], html=str(html), pdf=str(pdf))
            lines.append(f"PDF report: {pdf} ({pdf.stat().st_size} bytes)")
        else:
            lines.append("PDF report: none (none was asked for, or no PDF backend was available)")
        return Verdict.passed(*lines, html=str(html), pdf=str(pdf) if pdf.is_file() else None)

    # 6 ---------------------------------------------------------------------------------
    def check_record() -> Verdict:
        r = run()
        e = eng()
        files: list[Path] = []
        for other in state.get("runs", []):
            files.extend(p for p in report_paths(other.engagement, other.run_id, out) if p.is_file())
        store_files = [db, *_wal_files(db)]
        audit = [p for _, p in segment_paths(out / "audit" / segment_name(e.engagement, 1)) if p.is_file()]
        launch_files = sorted(p for kind in (PREFLIGHT, POSTFLIGHT, MANIFEST, *launch.LAUNCHER_KINDS)
                              for p in launch.record_paths(out, e.engagement, kind))
        before = {p: (p.stat().st_size, p.stat().st_mtime_ns) for p in store_files}
        listed = []
        for p in [*files, *store_files, *audit, *launch_files]:
            size, sha = _sha256_file(p)
            listed.append({"path": p.relative_to(out).as_posix(), "size": size, "sha256": sha})
        after = {p: (p.stat().st_size, p.stat().st_mtime_ns) for p in store_files if p.is_file()}
        lines = []
        if before != after:
            return Verdict.inconclusive(["the evidence store changed while it was hashed"],
                                        ["check that no op06d process uses this folder, then run postflight "
                                         "again"])
        wal = len(store_files) > 1
        lines.append(f"evidence store: {db.name}" + (" and its -wal (committed rows not yet checkpointed into the "
                                                    "database; both hashed with the writer lock held)"
                                                    if wal else " (no pending -wal)"))
        preflight = _preflight_before(out, e.engagement, r.started_at)
        problems = []
        if preflight is None:
            lines.append("preflight record: none for this engagement before the run started (a note, not a "
                         "failure)")
            pre = None
        else:
            pre_path, pre_body = preflight
            pre_sha = (pre_body.get("engagement_file") or {}).get("sha256")
            pre = {"path": pre_path.relative_to(out).as_posix(), "verdict": pre_body.get("verdict"),
                   "started_at": pre_body.get("started_at"), "engagement_sha256": pre_sha}
            if pre_sha != state["engagement_sha256"]:
                problems.append(f"the engagement file differs from the one preflight checked "
                                f"({pre_path.name}): sha256 now {state['engagement_sha256']}, at preflight "
                                f"{pre_sha}")
            else:
                lines.append(f"preflight record: {pre_path.name} ({pre_body.get('verdict')}) checked the same "
                             "engagement file")
        manifest = {
            "engagement": e.engagement, "run_id": r.run_id, "out": str(out),
            "created_at": datetime.now(timezone.utc).isoformat(),
            "engagement_file": {"path": str(path), "size": state["engagement_size"],
                                "sha256": state["engagement_sha256"], "copied": False},
            "evidence_store": {"wal": wal}, "preflight_record": pre,
            "files": listed,
        }
        try:
            written = save_record(out, MANIFEST, e.engagement, manifest)
        except OSError as exc:
            return Verdict.failed([*lines, *problems, f"the manifest could not be written: {_one_line(exc)}"],
                                  ["make the launch folder writable, then run postflight again"])
        lines.insert(0, f"manifest: {written} ({len(listed)} files, each with its size and sha256; the "
                        "engagement file by its hash only)")
        data = {"manifest": str(written), "files": len(listed), "preflight_record": pre}
        if problems:
            return Verdict.failed([*lines, *problems],
                                  ["the run may not have used the engagement file preflight checked: find out "
                                   "which file the run used before the report is delivered"], **data)
        return Verdict.passed(*lines, **data)

    return [
        Check("run", "the run exists, belongs to the engagement and is closed", check_run),
        Check("audit_chain", "every segment of the audit log verifies", check_chain),
        Check("audit_hash", "the audit log's SHA-256 equals the one stored for the run and shown in the report",
              check_hash),
        Check("egress", "the run's egress allowlist was cleared and the gateway does not hold it", check_egress,
              egress_applies),
        Check("report", "the run's report exists and is not empty", check_report),
        Check("record", "the manifest of the engagement record", check_record),
    ]


def _parse_time(value: object) -> datetime | None:
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _preflight_before(out: Path, engagement: str, started_at: str) -> tuple[Path, dict[str, Any]] | None:
    """The latest preflight record of ``engagement`` that started before the run did."""
    import json

    start = _parse_time(started_at)
    best: tuple[datetime, Path, dict[str, Any]] | None = None
    for p in launch.record_paths(out, engagement, PREFLIGHT):
        try:
            body = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        at = _parse_time(body.get("started_at")) if isinstance(body, dict) else None
        if at is None or (start is not None and at > start):
            continue
        if best is None or at >= best[0]:
            best = (at, p, body)
    return (best[1], best[2]) if best else None


def run_postflight(opts: PostflightOptions, emit: Callable[[dict[str, Any]], None]) -> LaunchOutcome:
    """Run the postflight checks and save the record (``<out>/launch/<engagement>.postflight.<time>.json``)."""
    state: dict[str, Any] = {}
    out = Path(opts.out)
    checks = postflight_checks(opts, state)
    context = {"engagement_file": str(opts.engagement), "out": str(out), **opts.record()}

    def body(result: SequenceResult) -> dict[str, Any]:
        b = _record_body(POSTFLIGHT, result, state, Path(opts.engagement), out, opts.record())
        if "run" in state:
            b["run_id"] = state["run"].run_id
        return b

    return _finish(POSTFLIGHT, checks, emit, state, out=out, context=context, body=body,
                   record_problem=lambda: _record_folder_problem(out, opts.require_volume, opts.mountinfo,
                                                                 create=False))
