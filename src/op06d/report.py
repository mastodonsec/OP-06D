# SPDX-License-Identifier: AGPL-3.0-or-later
"""The client report, built from the evidence store.

**Role.** This is where the methodology becomes the product: the document a
paying client reads, authored on behalf of Mastodon Security. Everything in
it comes FROM ``op06d.evidence.ReconstructedRun`` - there is no
hand-assembled content, no invented finding, and no severity the report
re-scores itself. If a fact is not in the reconstructed run, it is not in the
report.

**Split structure (shared with the HTML renderer):**

* ``build_report(run) -> Report`` - a structured, pure model of the report
  (sections, grouped findings, counts). No Markdown, no HTML, no
  presentation decisions.
* ``render_markdown(report) -> str`` - ``Report`` -> Markdown text.

``op06d.report_render`` adds ``render_html(report)`` against the SAME ``Report`` model, so
nothing Markdown-specific belongs in ``build_report``.

**Non-negotiables, each with a test:**

* Generated from the store, never hand-assembled.
* An empty or low-finding run still produces a valid, coherent report (every
  section renders; the executive summary says plainly that nothing was
  found).
* No invented data: severities and categories are presented exactly as
  normalization stored them. That is the tool's own rating, except where the
  bundled severity mapping raised it (``op06d.normalize``); such a finding's
  Severity line names the tool's rating and the mapping rule's reason
  (``severity_note``), from the ``source_severity`` and ``severity_rule``
  evidence the store kept. Counts and grouping use the stored severity. The
  report describes, it does not re-score: the mapping's nmap rules, which
  read the whole run, are applied by the run before it is closed, and the
  store holds their result.
* Deterministic: rendering the same ``ReconstructedRun`` twice yields
  byte-identical Markdown. ``report_date`` is therefore derived from the run
  itself (``ended_at`` or ``started_at``), never from wall-clock "now" -
  using the real clock would make two renders of the same run differ by
  whenever each render happened to run.
* No secrets: action parameters are already redacted in the store
  (``op06d.tools.redact_parameters``); nothing here reaches into or
  surfaces anything beyond what the store already holds.
* Incomplete coverage is not hidden: the executive summary names every
  action on an in-scope target whose results are missing or cut
  (``_coverage_gaps``), and Tools used marks a tool whose every executed
  action lost its results.
* Refused actions (denied/declined) are shown, with their gate reason -
  refusing to exceed scope is evidence of the guardrail working, not
  something to hide.
* Duplicate findings are merged only as the run stored them: closing the
  run applies the bundled finding merge rules (``op06d.finding_merge``) and
  stores the groups beside the unchanged tool findings. A merged finding
  replaces its members in the counts and in Findings, shows every source tool
  and lists its members; the executive summary says how many tool findings
  the reported ones came from. A run stored without groups is reported
  finding by finding.
* A nuclei finding's references come from the template's author, not from
  the target: the report labels them "Template references" and leaves out
  any that names a CVE the finding does not itself claim (its ``cve``
  list). The evidence store keeps the template's full list.
* A target that degraded during the run leads the report: the Executive
  Summary opens with Target disruption (which target, when, which tool was
  running, what was not assessed), Limitations has a ``target_degraded``
  entry, and Assessment coverage marks its remaining steps as not run. The
  findings of the action that showed it are left out of the findings, the
  counts and the merges, and are listed in the appendix "Collected while the
  target was degraded"; the evidence store keeps them unchanged.
* A web service that gave only a default answer is named: the Executive
  Summary says so before the headline and Limitations has one
  ``default_answer_only`` entry (``op06d.default_answer``). The headline and
  the counts do not change.

**Tools.** What the report says about a tool comes from its plugin
(``op06d.registry``): an action's label, what a completed action assessed,
its failure causes, its Limitations entries, how its findings and
references are shown and its line under Tools used.
"""

from __future__ import annotations

import re
from typing import Any, Mapping
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field

from op06d.audit import OUTSIDE_STOP, stopped_by
from op06d.default_answer import default_answers, facts_of, limitation_text, no_path_text, summary_text
from op06d.egress import report_lines as egress_report_lines
from op06d.evidence import ActionRow, IssueRow, ReconstructedRun
from op06d.normalize import host_name_key
from op06d.target_health import TARGETS_DEGRADED
from op06d.toolplugin import active_registry

__all__ = [
    "SEVERITY_ORDER",
    "Header",
    "SeverityCount",
    "ExecutiveSummary",
    "ScopeSection",
    "MethodologySection",
    "CoverageEntry",
    "CoverageSection",
    "NOT_PERFORMED",
    "FindingView",
    "MemberView",
    "report_references",
    "references_label",
    "severity_note",
    "SeverityGroup",
    "FindingsSection",
    "ActionView",
    "AuditTrailSection",
    "IssueView",
    "LimitationsSection",
    "PlannerSection",
    "Report",
    "build_report",
    "merged_findings",
    "member_rows",
    "render_markdown",
]

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
CLEARTEXT_HTTP_TITLE = "Served over HTTP without TLS"
PREPARED_BY = "Mastodon Security"


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Header(_Frozen):
    engagement: str
    client: str
    report_date: str
    prepared_by: str = PREPARED_BY
    signed_scope_ref: str
    authorized_by: str
    window_start: str
    window_end: str


class SeverityCount(_Frozen):
    severity: str
    count: int


class DisruptionView(_Frozen):
    """One address the run found degraded and quarantined (op06d.target_health)."""

    address: str
    target: str  # the target of the action that showed it
    at: str
    tool: str
    iteration: int | None = None
    signals: str
    probe: str = ""
    not_assessed: list[str] = Field(default_factory=list)
    collected: int = 0  # findings of that action, listed in the appendix
    text: str


class ExecutiveSummary(_Frozen):
    headline: str
    assets_tested: int
    total_findings: int
    # The findings the tools reported, before duplicates were merged.
    tool_findings: int | None = None
    severity_counts: list[SeverityCount] = Field(default_factory=list)
    # One line per action whose results are missing or cut, in action order.
    coverage_gaps: list[str] = Field(default_factory=list)
    # Target disruption: each address the run quarantined as degraded, in order.
    disruptions: list[DisruptionView] = Field(default_factory=list)
    # The web services that gave only a default answer (op06d.default_answer); empty when none did.
    default_answer: str = ""


class AddressGroupView(_Frozen):
    """In-scope entries the fixed planner scanned as one address."""

    entries: list[str]
    address: str
    address_coverage: str  # how the port scan covered the address
    entry_targets: list[str]  # the entries the tools that ran once per entry were planned on
    skipped_ips: list[str] = Field(default_factory=list)
    summary: str


class ScopeSection(_Frozen):
    in_scope: list[str]
    out_of_scope: list[str]
    window_start: str
    window_end: str
    statement: str
    name_and_ip: str = "once"
    address_note: str = ""
    address_groups: list[AddressGroupView] = Field(default_factory=list)


class ToolDetails(_Frozen):
    """A tool's own Methodology lines (its plugin's ``methodology``), such as
    the scan configuration and data sources a remote scanner used."""

    tool: str
    lines: list[str]


class MethodologySection(_Frozen):
    approach: str
    tools: list[str]
    guardrail_summary: str
    out_of_scope_statement: str
    tool_details: list[ToolDetails] = Field(default_factory=list)
    # How duplicate findings were merged: the rule file, its version and SHA-256.
    merge_note: str = ""


class CoverageEntry(_Frozen):
    """What one completed action covered on one target."""

    target: str
    tool: str
    text: str


class CoverageSection(_Frozen):
    entries: list[CoverageEntry] = Field(default_factory=list)
    not_performed: list[str] = Field(default_factory=list)
    # Points to the Executive Summary when actions did not complete or did not run.
    gaps_note: str = ""


class MemberView(_Frozen):
    """One tool finding a merged finding stands for."""

    finding_id: str
    source_tool: str
    title: str
    severity: str
    hostname: str | None = None
    ip: str | None = None
    port: int | None = None
    protocol: str | None = None
    cvss_score: float | None = None
    cve: list[str] = Field(default_factory=list)
    version: str | None = None  # the version this finding reported, when the merge read one


class FindingView(_Frozen):
    finding_id: str
    title: str
    severity: str
    category: str
    source_tool: str
    hostname: str | None = None
    ip: str | None = None
    port: int | None = None
    protocol: str | None = None
    scheme: str | None = None
    severity_note: str | None = None
    # Labelled lines shown after the asset, e.g. ("Possible", "... (nmap fingerprint guess, confidence 3/10)").
    details: list[tuple[str, str]] = Field(default_factory=list)
    description: str | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)
    references: list[str] = Field(default_factory=list)
    references_label: str = "References"
    cve: list[str] = Field(default_factory=list)
    cvss_score: float | None = None
    tags: list[str] = Field(default_factory=list)
    # A merged finding: the merge rule, every tool that reported it and the
    # tool findings it stands for (empty for a tool finding).
    merge_rule: str | None = None
    sources: list[str] = Field(default_factory=list)
    members: list[MemberView] = Field(default_factory=list)


def report_references(source_tool: str, references: list[str], cve: list[str],
                      category: str | None = None) -> list[str]:
    """The references a finding shows in the report: as its tool's plugin
    filters them (nuclei keeps a template's reading list from reading as a
    vulnerability of the target), or every reference for a tool without a
    filter."""
    plugin = active_registry().get(source_tool)
    if plugin is None or plugin.references is None:
        return list(references)
    return plugin.references(list(references), list(cve), category)


_MAPPING_KEYS = ("source_severity", "severity_rule")


def severity_note(source_tool: str, severity: str, evidence: dict[str, Any]) -> str | None:
    """How the severity came about when the bundled severity mapping raised
    it, e.g. "nuclei rated info; raised by OP-06D severity mapping: <reason>";
    None for a finding the mapping did not change (or whose evidence does not
    hold a well-formed rule)."""
    source = evidence.get("source_severity")
    rule = evidence.get("severity_rule")
    if not isinstance(source, str) or not isinstance(rule, dict) or source == severity:
        return None
    reason = rule.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        return None
    return f"{source_tool} rated {source}; raised by OP-06D severity mapping: {reason.strip()}"


def _shown_evidence(evidence: dict[str, Any], note: str | None) -> dict[str, Any]:
    """The evidence a finding shows: without the mapping keys when its Severity line already says them."""
    return {k: v for k, v in evidence.items() if k not in _MAPPING_KEYS} if note else evidence


def _finding_view(source_tool: str, title: str, port: int | None, protocol: str | None,
                  evidence: dict[str, Any]) -> tuple[str, list[tuple[str, str]], dict[str, Any]]:
    """A finding's title, detail lines and shown evidence, as its tool's plugin
    builds them (nmap rebuilds a port finding's title and service lines);
    unchanged for a tool without a ``finding_view``."""
    plugin = active_registry().get(source_tool)
    if plugin is None or plugin.finding_view is None:
        return title, [], evidence
    return plugin.finding_view(title, port, protocol, evidence)


def references_label(source_tool: str) -> str:
    """What the report calls a finding's references: nuclei's are the template
    author's, not evidence about the target."""
    plugin = active_registry().get(source_tool)
    return plugin.references_label if plugin is not None else "References"


class SeverityGroup(_Frozen):
    severity: str
    findings: list[FindingView]


class FindingsSection(_Frozen):
    groups: list[SeverityGroup]
    total: int
    tool_findings: int | None = None
    # Findings collected while their target was degraded: not counted, listed in their own appendix.
    degraded: list[FindingView] = Field(default_factory=list)


class ActionView(_Frozen):
    action_id: str
    iteration: int | None = None
    tool: str
    target: str
    outcome: str
    gate_stage: str
    gate_allowed: bool
    gate_reason: str
    risk: str | None = None
    status: str | None = None
    executed: bool
    scanned_ip: str | None = None
    observed_at: str


class AuditSegmentView(_Frozen):
    path: str
    sha256: str


class AuditTrailSection(_Frozen):
    actions: list[ActionView]
    tool_versions: dict[str, Any]
    audit_log_path: str | None = None
    audit_log_sha256: str | None = None
    # A run whose entries span a recovery of the audit log: every segment, in order.
    audit_log_segments: list[AuditSegmentView] = []


class IssueView(_Frozen):
    kind: str
    detail: str
    raw: Any = None


class LimitationsSection(_Frozen):
    issues: list[IssueView]


class PlannerSection(_Frozen):
    """The LLM planner run: provider, model, usage, termination and limits."""

    planner: str
    role: str | None = None
    profile: str | None = None
    provider: str | None = None
    model: str | None = None
    endpoint_class: str | None = None
    endpoint: str | None = None  # host[:port], never a path
    format: str | None = None
    context_tokens: int | None = None
    iterations: int | None = None
    actions: int | None = None
    termination: str | None = None
    input_tokens: int | None = None
    output_tokens: int | None = None
    failure_cause: dict[str, Any] | None = None
    # How the model's replies were constrained (schema, grammar, plain JSON or none).
    output_mode: str | None = None
    limits: dict[str, Any] = Field(default_factory=dict)


class Report(_Frozen):
    header: Header
    executive_summary: ExecutiveSummary
    scope: ScopeSection
    methodology: MethodologySection
    findings: FindingsSection
    coverage: CoverageSection | None = None
    audit_trail: AuditTrailSection
    limitations: LimitationsSection
    planner: PlannerSection | None = None


# --- build_report --------------------------------------------------------

def _report_date(run) -> str:
    """Derived from the run's own timestamps, never wall-clock "now" - see
    the determinism note in the module docstring."""
    stamp = run.ended_at or run.started_at
    return stamp[:10] if isinstance(stamp, str) and len(stamp) >= 10 else str(stamp)


def _run_versions(run: ReconstructedRun) -> dict[str, dict[str, str]]:
    """Per plugin with ``run_versions``: the versions its service reported in
    this run, from the coverage of its executed actions (keys the run already
    recorded are left out)."""
    out: dict[str, dict[str, str]] = {}
    for p in active_registry().plugins:
        if p.run_versions is None:
            continue
        coverages = [dict(a.coverage) for a in sorted(run.actions, key=_action_sort_key)
                     if a.tool == p.name and a.executed and isinstance(a.coverage, dict)]
        if not coverages:
            continue
        try:
            found = {str(k): str(v) for k, v in dict(p.run_versions(coverages)).items()
                     if v and k not in (run.run.tool_versions or {})}
        except Exception:
            found = {}
        if found:
            out[p.name] = found
    return out


def _tool_display(tool_versions: dict[str, Any], lost: frozenset[str] = frozenset(),
                  reported: Mapping[str, Mapping[str, str]] | None = None) -> list[str]:
    """``lost``: tools whose every executed action lost its results; each is
    marked as not having completed. ``reported``: per plugin, the versions its
    service reported in this run (``_run_versions``). Each plugin with a
    recorded or reported version shows its own line, in plugin order; any
    other recorded key follows."""
    def mark(tool: str) -> str:
        return f" (did not complete; {_SEE_LIMITATIONS})" if tool in lost else ""

    reported = reported or {}
    items: list[str] = []
    shown: set[str] = set()
    for p in active_registry().plugins:
        if p.name in reported:
            versions = {**tool_versions, **reported[p.name]}
            text = p.version_display(versions) if p.version_display else \
                ", ".join(f"{k} {v}" for k, v in sorted(reported[p.name].items()))
            items.append(f"{text}{mark(p.name)}")
        if not p.version_keys:
            continue
        shown.update(p.version_keys)
        if tool_versions.get(p.version_keys[0]):
            text = p.version_display(tool_versions) if p.version_display else \
                f"{p.name} {tool_versions[p.version_keys[0]]}"
            items.append(f"{text}{mark(p.name)}")
    for key in sorted(tool_versions):
        if key in shown:
            continue
        items.append(f"{key} {tool_versions[key]}{mark(key)}")
    return items


def _tool_details(run: ReconstructedRun) -> list[ToolDetails]:
    """Each plugin's Methodology lines, from the coverage of its executed
    actions and its stored findings; only for a tool that ran. A plugin
    whose packets leave through the egress gateway (``egress_gateway``) first
    gets the run's egress lines (``op06d.egress.report_lines``) when the run
    planned it, whether or not it ran."""
    out: list[ToolDetails] = []
    for p in active_registry().plugins:
        lines: list[str] = []
        if p.egress_gateway and any(a.tool == p.name for a in run.actions):
            try:
                lines += [str(line) for line in egress_report_lines(run.egress)]
            except Exception:
                lines.append(NOT_RECORDED)
        coverages = [dict(a.coverage) for a in sorted(run.actions, key=_action_sort_key)
                     if a.tool == p.name and a.executed and isinstance(a.coverage, dict)]
        if p.methodology is not None and coverages:
            try:
                lines += [str(line) for line in p.methodology(coverages, [f for f in run.findings
                                                                         if f.source_tool == p.name])]
            except Exception:
                lines.append(NOT_RECORDED)
        if lines:
            out.append(ToolDetails(tool=p.name, lines=lines))
    return out


_APPROACH = ("Unauthenticated external reconnaissance: automated, read-mostly probing of the "
             "in-scope assets to identify open services, technologies and common misconfigurations "
             "or exposures, without attempting to ")


def _scan_started(run: ReconstructedRun, tool: str) -> bool:
    """A long-running tool's scan was started in this run: a stored action says
    so, or a remote task of it is recorded for an action that is not stored."""
    recovered = (run.interruption or {}).get("remote_tasks")
    plugins = {*run.remote_plugins, *(t.get("plugin") for t in recovered or [] if isinstance(t, dict))}
    return tool in plugins or any(a.tool == tool and a.executed and (a.coverage or {}).get("started") is True
                                  for a in run.actions)


def _approach(run: ReconstructedRun) -> str:
    """The Methodology's approach. Once a scan of a tool whose own checks can
    make a login attempt was started (``login_note``), it does not say that
    nothing tried to authenticate; the plugin says what such an attempt is."""
    started = [p for p in active_registry().plugins if p.login_note is not None and _scan_started(run, p.name)]
    if not started:
        return _APPROACH + "exploit, authenticate against, or change the state of any system."
    text = (_APPROACH + "exploit or change the state of any system. No credentials were guessed or used to "
            "gain access.")
    for p in started:
        try:
            text += f" {p.login_note([f for f in run.findings if f.source_tool == p.name])}"
        except Exception:
            text += f" {p.name}'s checks can make a login attempt; {NOT_RECORDED}"
    return text


def _lost_tools(run: ReconstructedRun) -> frozenset[str]:
    """Tools that ran at least once and lost the results of every run (no
    executed action with status ok)."""
    executed: dict[str, bool] = {}
    for a in run.actions:
        if a.executed:
            executed[a.tool] = executed.get(a.tool, False) or (a.status or "ok") == "ok"
    return frozenset(t for t, any_ok in executed.items() if not any_ok)


def _asset_identity(hostname: str | None, ip: str | None) -> str:
    return ip or hostname or ""


def _finding_sort_key(f) -> tuple[str, int, str]:
    # "order deterministically (e.g. by asset then finding_id)"
    return (_asset_identity(f.hostname, f.ip), f.port or -1, f.finding_id)


def _action_sort_key(a: ActionRow) -> tuple[int, str]:
    return (a.iteration if a.iteration is not None else -1, a.action_id)


class CoverageGap(_Frozen):
    """An action on an in-scope target whose results are missing or cut."""

    action_id: str
    tool: str
    target: str  # the action's target, or the hosts nmap skipped
    cause: str  # plain words
    ran: bool  # True: it ran and lost results (Limitations); False: it never ran (Assessment Activity)
    text: str


# Plain-word causes for an executed action's non-ok status.
_STATUS_CAUSES = {
    "host_timeout": "host timeout",
    "timeout": "the tool ran past its time limit",
    "host_unreachable": "no host responded",
    "resolution_failed": "the target name could not be resolved",
    "off_target_activity": "results from hosts other than the target were withheld",
    "output_too_large": "the tool's output was too large to keep",
    "malformed_output": "the tool's output could not be read",
    "deadline_reached": "stopped at the authorization window end",
    "interrupted": "stopped by the operator",  # a long-running remote tool; its partial results are kept
    "remote_error": "the remote scanning service failed",
    "results_truncated": "more results than OP-06D keeps for one action; the first ones are kept",
    "target_unresponsive": "stopped by the watchdog when the target stopped answering",
}
_WALL_CLOCK_CAUSE = "stopped at the run's wall-clock limit"
_PROFILE_TOO_SLOW = "deny: profile_too_slow:"
_TARGET_DEGRADED = "deny: target_degraded:"
_WINDOW_TOO_SHORT = "deny: window_too_short:"
_DEADLINE_REACHED = "deadline_reached"


def _status_cause(status: str) -> str:
    """Plain words for a non-ok status: OP-06D's own, or a plugin's (``nmap_failed``)."""
    cause = _STATUS_CAUSES.get(status) or active_registry().status_cause(status)
    return cause or f"the tool failed ({status.replace('_', ' ')})"


def _skipped_hosts(i: IssueRow) -> str | None:
    """The hosts an ok action skipped, from an issue its tool's plugin recognizes
    (nmap_degraded naming hosts skipped at --host-timeout)."""
    for p in active_registry().plugins:
        hosts = p.skipped_hosts(i.kind, i.detail) if p.skipped_hosts else None
        if hosts is not None:
            return hosts
    return None


def _deadline_cause(a: ActionRow, issues: list[IssueRow]) -> str:
    """Which end stopped an action with status deadline_reached: its
    deadline_reached issue names it."""
    wall = any(i.kind == _DEADLINE_REACHED and i.action_id == a.action_id and "run wall-clock end" in i.detail
               for i in issues) or (a.coverage or {}).get("deadline_of") == "run wall-clock end"
    return _WALL_CLOCK_CAUSE if wall else _STATUS_CAUSES[_DEADLINE_REACHED]
_SEE_LIMITATIONS = "see Limitations & Notes"


def _tool_label(tool: str, parameters: dict[str, Any]) -> str:
    plugin = active_registry().get(tool)
    return plugin.label(parameters) if plugin is not None else tool


def _in_scope(target: str, scope: dict[str, Any]) -> bool:
    """For an action refused before the gate: does its target pass the scope's
    name and address checks? A hostname that would need DNS to finish the
    decision counts as in scope (nothing was resolved for it)."""
    from op06d.engagement import Scope
    from op06d.scope import evaluate_scope
    try:
        decision = evaluate_scope(target, Scope(**scope))
    except Exception:
        return False
    return decision.allowed or decision.needs_resolution


def _gap(a: ActionRow, target: str, cause: str, ran: bool) -> CoverageGap:
    verb = "did not complete" if ran else "did not run"
    return CoverageGap(action_id=a.action_id, tool=a.tool, target=target, cause=cause, ran=ran,
                       text=f"{_tool_label(a.tool, a.parameters_redacted)} {verb} for {target} ({cause})")


def _coverage_gaps(run: ReconstructedRun) -> list[CoverageGap]:
    """Actions on in-scope targets whose results are missing or cut: an
    executed action whose status is not ok; an ok action that skipped hosts
    (nmap at --host-timeout, as its plugin reads its issues); an action the
    operator did not approve; an action
    refused as profile_too_slow or window_too_short. An executed action stopped
    at its deadline (deadline_reached) is a gap that ran. Scope, window and rate refusals are the
    guardrail working, and a connect-scan fallback still recorded results, so
    neither is a gap. A declined or profile_too_slow action is not a gap when a
    later action with the same tool on the same target ran with status ok.
    An action stopped by the operator is not stored as an action (the run's
    own interruption lead covers it)."""
    skipped: dict[str, str] = {}
    for i in run.issues:
        hosts = _skipped_hosts(i) if i.action_id else None
        if hosts is not None:
            skipped[i.action_id] = hosts
    actions = sorted(run.actions, key=_action_sort_key)

    def retried_ok(n: int, a: ActionRow) -> bool:
        """A later action with the same tool on the same target ran with status ok."""
        return any(b.executed and (b.status or "ok") == "ok" and b.tool == a.tool
                   and b.target == a.target for b in actions[n + 1:])

    gaps: list[CoverageGap] = []
    for n, a in enumerate(actions):
        if a.executed:
            status = a.status or "ok"
            if status == _DEADLINE_REACHED:
                gaps.append(_gap(a, a.target, _deadline_cause(a, run.issues), ran=True))
            elif status != "ok":
                cause = _status_cause(status)
                gaps.append(_gap(a, a.target, cause, ran=True))
            elif a.action_id in skipped:
                gaps.append(_gap(a, skipped[a.action_id], "host timeout", ran=True))
        elif retried_ok(n, a):
            continue  # the planner retried, and that action covered the target
        elif a.gate_reason.startswith(_TARGET_DEGRADED):
            gaps.append(_gap(a, a.target, "refused: the target was degraded and quarantined", ran=False))
        elif a.outcome == "declined":
            gaps.append(_gap(a, a.target, "approval not granted", ran=False))
        elif a.gate_reason.startswith(_PROFILE_TOO_SLOW) and _in_scope(a.target, run.run.scope):
            gaps.append(_gap(a, a.target, "refused: too slow to finish at the engagement's max_rps",
                             ran=False))
        elif a.gate_reason.startswith(_WINDOW_TOO_SHORT) and _in_scope(a.target, run.run.scope):
            gaps.append(_gap(a, a.target, "refused: would not finish before the authorization window end",
                             ran=False))
    return gaps


def _coverage_sentence(gaps: list[CoverageGap]) -> str:
    named = [g.text for g in gaps[:3]]
    rest = len(gaps) - len(named)
    if rest:
        listed = "; ".join(named) + f"; and {rest} more"
    else:
        listed = "; ".join(named[:-1]) + ("; and " if len(named) > 1 else "") + named[-1]
    where = [s for s, wanted in (("Assessment Activity", any(not g.ran for g in gaps)),
                                 ("Limitations & Notes", any(g.ran for g in gaps))) if wanted]
    return f"Coverage is incomplete: {listed}. See {' and '.join(where)}."


def _executive_headline(total_findings: int, severity_counts: dict[str, int], assets: int,
                        gaps: list[CoverageGap] | None = None) -> str:
    gaps = gaps or []
    coverage = f" {_coverage_sentence(gaps)}" if gaps else ""
    if total_findings == 0:
        if gaps:
            return f"No findings were identified across {assets} tested asset(s).{coverage}"
        return (f"No findings were identified across {assets} tested asset(s); every tested asset "
                "responded within expected parameters for the recon performed.")
    headline = f"{total_findings} finding(s) were identified across {assets} tested asset(s).{coverage}"
    high_or_above = severity_counts.get("critical", 0) + severity_counts.get("high", 0)
    if high_or_above:
        headline += f" {high_or_above} of these were rated critical or high severity."
    else:
        highest = next((s for s in SEVERITY_ORDER if severity_counts.get(s)), "info")
        headline += f" The highest severity rated was {highest}."
    return headline


def _stored_tools(stored: list[dict[str, Any]], suffix: str) -> list[str]:
    """The tools the stored address groups hold a ``<name><suffix>`` for, in
    plugin order (a name no plugin has comes last): ``_target`` for a tool that
    ran once per address, ``_targets`` for one that ran once per entry. What
    the run stored decides, not how today's plugins plan."""
    names = {k.removesuffix(suffix) for g in stored for k in g if k.endswith(suffix)}
    order = active_registry().names
    return sorted(names, key=lambda n: (order.index(n) if n in order else len(order), n))


def _and(names: list[str]) -> str:
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def _address_group_view(g: dict[str, Any]) -> AddressGroupView:
    """A stored address group (``op06d.targets.AddressGroup.as_dict``): each
    tool's targets are under ``<name>_target`` or ``<name>_targets``."""
    entries = [str(e) for e in g.get("entries") or []]
    address = str(g.get("address") or "")
    covering = g.get("covering_range")
    per_address = [n for n in _stored_tools([g], "_target") if g[f"{n}_target"] or not covering or _scans_ranges(n)]
    per_entry = _stored_tools([g], "_targets")
    entry_targets = [str(e) for e in next((g[f"{n}_targets"] for n in per_entry), None) or []]

    def covered(target: object) -> str:
        if covering and not target:
            return f"scanned as part of {covering}"
        return f"{address}, once (as {target})" if target and target != address else f"{address}, once"

    parts = [f"{n} {covered(g[f'{n}_target'])}" for n in per_address]
    if "/" in address:
        summary = f"{', '.join(entries)}: " + "; ".join(parts)
    else:
        parts += [f"{n} " + (", ".join(str(e) for e in g[f"{n}_targets"] or []) or "none") for n in per_entry]
        summary = f"{', '.join(entries)} share {address}: " + "; ".join(parts)
    return AddressGroupView(
        entries=entries, address=address,
        address_coverage=covered(g[f"{per_address[0]}_target"]) if per_address else "", entry_targets=entry_targets,
        skipped_ips=[str(e) for e in g.get("skipped_ips") or []], summary=summary,
    )


def _scans_ranges(tool: str) -> bool:
    plugin = active_registry().get(tool)
    return plugin is not None and any(s.range_reason is not None for s in plugin.plan_steps)


def _grouped_verb(tool: str) -> str:
    plugin = active_registry().get(tool)
    return next((s.grouped_verb for s in plugin.plan_steps), "scanned") if plugin is not None else "scanned"


def _address_note(mode: str, run: ReconstructedRun, groups: list[AddressGroupView]) -> str:
    planner = run.planner or {}
    if planner.get("planner") == "llm":
        if planner.get("termination") is None:  # it may not have chosen any target
            return ("This run used the LLM planner, which chooses its own targets; intensity.name_and_ip "
                    "applies to the fixed planner only.")
        return ("The LLM planner chose its own targets; intensity.name_and_ip applies to the "
                "fixed planner only.")
    if run.address_plan is None:
        return ""
    if not groups:
        return "No in-scope entries were merged by address; each entry had its own actions."
    stored = [g for g in (run.address_plan or {}).get("groups") or [] if isinstance(g, dict)]
    grouped = "; ".join(f"{_grouped_verb(n)} once by {n}" for n in _stored_tools(stored, "_target"))
    note = f"Entries that resolve to the same address were {grouped}." if grouped else ""
    per_entry = _stored_tools(stored, "_targets")
    if per_entry:
        scanned = ("each listed hostname, and a listed IP only when no listed hostname resolves to it"
                   if mode == "once" else "each listed hostname and each listed IP")
        note += f" With intensity.name_and_ip: {mode}, {_and(per_entry)} scanned {scanned}."
    return note.strip()


# --- Assessment coverage ----------------------------------------------------

# What OP-06D does not assess unless a tool covers it. A plugin's ``performs``
# names the items its completed actions cover; the report leaves those out
# only for a run in which such an action completed.
NOT_PERFORMED: tuple[str, ...] = (
    "exploitation",
    "authenticated testing",
    "application-logic testing",
    "web content and directory discovery",
    "TLS/SSL configuration review",
    "UDP scanning",
)

NOT_RECORDED = "what this action covered was not recorded."


def _requested_name(a: ActionRow) -> str | None:
    """The host name the action requested; None when its target was an address or a range."""
    return a.target if a.scanned_ip and a.scanned_ip != a.target else None


def _counted_findings(run: ReconstructedRun, tool: str) -> list[Any]:
    """The tool's stored findings, without those collected while their target was degraded."""
    return [f for f in run.findings if f.source_tool == tool and f.finding_id not in run.degraded_findings]


def _assessed(run: ReconstructedRun, a: ActionRow) -> str:
    """What one action assessed: its plugin's ``coverage_text``, and what its
    ``coverage_from`` reads from the findings the action stored, and each web
    service where its path search completed and found nothing."""
    plugin = active_registry().get(a.tool)
    if plugin is None:
        return NOT_RECORDED
    text = plugin.coverage_text(a.coverage)
    if plugin.coverage_from is not None:
        try:
            more = str(plugin.coverage_from([f for f in _counted_findings(run, a.tool)
                                             if f.action_id == a.action_id]))
        except Exception:
            more = ""
        text += f" {more}" if more else ""
    nothing = no_path_text(facts_of(run, a), _requested_name(a))
    return f"{text} {nothing}" if nothing else text


_STOPPED_BY = {"operator": "stopped by the operator", "error": "stopped after the remote service failed",
               "watchdog": "stopped by the watchdog when the target stopped answering"}


def _partial_text(run: ReconstructedRun, a: ActionRow) -> str:
    """A long-running remote tool stopped before it finished: what it assessed,
    marked partial, and why it stopped. Its results are kept, unlike a
    subprocess tool's partial output."""
    coverage = a.coverage or {}
    by = coverage.get("stopped_by")
    why = _deadline_cause(a, run.issues) if by == "deadline" else _STOPPED_BY.get(str(by), "stopped early")
    try:
        assessed = _assessed(run, a)
    except Exception:
        assessed = NOT_RECORDED
    percent = coverage.get("percent")
    done = f" at {percent}%" if isinstance(percent, int) and not isinstance(percent, bool) else ""
    cut = coverage.get("truncated") if isinstance(coverage.get("truncated"), dict) else None
    kept = (f" Only the first {cut.get('kept')} of the {cut.get('read')} results it read are kept (at most "
            f"{cut.get('max_rows')} results and {cut.get('max_bytes')} bytes of them per action)."
            if cut is not None else "")
    if by is None and cut is not None:
        return (f"Partial: The scan finished, but it had more results than OP-06D keeps.{kept} They are marked "
                f"partial; the rest are not in this report. {assessed}")
    return (f"Partial: {why.capitalize()}{done} before it finished. The results it had read are kept and "
            f"marked partial; what it had not reached was not covered.{kept} {assessed}")


def _coverage_section(run: ReconstructedRun, gaps: list[CoverageGap]) -> CoverageSection:
    entries: list[CoverageEntry] = []
    tripped = {e.get("action_id") for e in run.health_events if e.get("state") == "degraded"}
    for a in sorted(run.actions, key=_action_sort_key):
        target = f"{a.target} ({a.scanned_ip})" if a.scanned_ip and a.scanned_ip != a.target else a.target
        if a.executed and (a.coverage or {}).get("partial") is True:
            entries.append(CoverageEntry(target=target, tool=a.tool, text=_partial_text(run, a)))
            continue
        if a.executed and a.status == _DEADLINE_REACHED:
            entries.append(CoverageEntry(target=target, tool=a.tool, text=(
                f"{_deadline_cause(a, run.issues).capitalize()} before it finished: what it would have assessed "
                "was not covered, and its partial output is not used. See Limitations & Notes.")))
            continue
        if not a.executed and a.gate_reason.startswith(_TARGET_DEGRADED):
            entries.append(CoverageEntry(target=target, tool=a.tool, text=(
                f"Not run: {_quarantine_words(a.gate_reason)} See Target disruption in the Executive Summary.")))
            continue
        if not a.executed or (a.status or "ok") != "ok":
            continue
        text = _assessed(run, a)
        if a.action_id in tripped:
            text = (f"Ran while the target degraded (step {a.iteration}); its findings are listed in the appendix "
                    f"\"Collected while the target was degraded\" and not counted. {text}")
        entries.append(CoverageEntry(target=target, tool=a.tool, text=text))
    for planned in (run.interruption or {}).get("not_run") or [] if run.run.status == TARGETS_DEGRADED else []:
        if isinstance(planned, dict):
            entries.append(CoverageEntry(target=str(planned.get("target")), tool=str(planned.get("tool")), text=(
                "Not run: every in-scope address was quarantined as degraded, so the run ended before this "
                "step. See Target disruption in the Executive Summary.")))
    note = (f"{len(gaps)} action(s) did not complete or did not run and are not covered above; "
            "the Executive Summary lists them." if gaps else "")
    performed = _performed(run)
    return CoverageSection(entries=entries, not_performed=[n for n in NOT_PERFORMED if n not in performed],
                           gaps_note=note)


def _performed(run: ReconstructedRun) -> set[str]:
    """The ``NOT_PERFORMED`` items a completed action of this run covered
    (its plugin's ``performs``), and those a plugin's stored findings show
    were covered (``performs_from``)."""
    registry = active_registry()
    out: set[str] = set()
    for a in run.actions:
        plugin = registry.get(a.tool)
        if plugin is not None and a.executed and (a.status or "ok") == "ok":
            out.update(plugin.performs)
    for plugin in registry.plugins:
        if plugin.performs_from is not None:
            try:
                out.update(plugin.performs_from(_counted_findings(run, plugin.name)))
            except Exception:
                continue  # not shown to be covered: it stays under Not performed
    return out


# --- Limitations --------------------------------------------------------------

EMPTY_LIMITATIONS = ("No tool errors, normalization issues or off-target activity were recorded "
                     "for this engagement. See Assessment coverage for what was and was not assessed.")
COVERAGE_INTRO = "What each completed action assessed, from the run's own records:"
NO_COVERAGE = "No action completed, so nothing was assessed."

def _assessed_origins(run: ReconstructedRun) -> set[tuple[str, str, int]]:
    """(host, scheme, port) of every web service a completed action scanned by
    URL, for a tool whose plugin records them (``url_coverage``: nuclei, as
    ``urls``, or one ``url``); a bare target lets the tool choose, so it does
    not count."""
    registry = active_registry()
    origins: set[tuple[str, str, int]] = set()
    for a in run.actions:
        plugin = registry.get(a.tool)
        if plugin is None or not plugin.url_coverage or not a.executed or (a.status or "ok") != "ok":
            continue
        coverage = a.coverage or {}
        urls = coverage.get("urls") if isinstance(coverage.get("urls"), list) else [coverage.get("url")]
        for url in urls:
            if not isinstance(url, str) or "://" not in url:
                continue
            try:
                parts = urlsplit(url)
                port = parts.port or {"http": 80, "https": 443}.get(parts.scheme)
            except ValueError:
                continue
            if port is None:
                continue
            for host in {parts.hostname, a.target, a.scanned_ip} - {None, ""}:
                origins.add((str(host).lower(), parts.scheme.lower(), port))
    return origins


def _redirect_detail(i: IssueRow, assessed: set[tuple[str, str, int]]) -> str:
    """For a redirect to another scheme or port on the same host: whether this
    run assessed that origin."""
    raw = i.raw if isinstance(i.raw, dict) else {}
    if raw.get("redirect") != "origin" or not raw.get("origin"):
        return i.detail
    hit = any((str(h).lower(), raw.get("scheme"), raw.get("port")) in assessed for h in raw.get("hosts") or [])
    tail = "was assessed by this run." if hit else "is covered only if it is scanned separately."
    return f"{i.detail} {raw['origin']} {tail}"


def _redirect_names(i: IssueRow, run: ReconstructedRun) -> str:
    """For a redirect from an address this run requested by several host names:
    the name the redirect answered, when the tool sent one; else empty."""
    action = next((a for a in run.actions if a.action_id == i.action_id), None)
    plugin = active_registry().get(action.tool) if action is not None else None
    if action is None or plugin is None or plugin.web_facts is None or not _requested_name(action):
        return ""
    names = {host_name_key(_requested_name(a)) for a in run.actions if a.scanned_ip == action.scanned_ip}
    return f" Host name requested: {action.target}." if len(names) > 1 else ""


def _limitation_rows(run: ReconstructedRun) -> list[IssueRow]:
    """The stored issues as the report lists them, each detail as the plugins
    show it for this run's planner (an nmap_degraded entry that names hosts
    skipped at --host-timeout gets the remedy), and a host_timeout entry left
    out when an issue of the same action already names its skipped hosts. The
    store keeps both."""
    planner = str((run.planner or {}).get("planner") or "fixed")
    rewriters = [p.limitation_detail for p in active_registry().plugins if p.limitation_detail]
    status_of = {a.action_id: a.status for a in run.actions}
    described: set[str] = set()
    assessed = _assessed_origins(run)
    rows: list[IssueRow] = []
    for i in run.issues:
        if i.kind == "redirect_not_followed":
            i = i.model_copy(update={"detail": _redirect_detail(i, assessed) + _redirect_names(i, run)})
        if _skipped_hosts(i) is not None and i.action_id:
            described.add(i.action_id)
        detail = i.detail
        for rewrite in rewriters:
            detail = rewrite(i.kind, detail, planner)
        if detail != i.detail:
            i = i.model_copy(update={"detail": detail})
        rows.append(i)
    return [i for i in rows
            if not (i.kind == "host_timeout" and i.action_id in described
                    and status_of.get(i.action_id) == "host_timeout")]


def _stored_issues(issues: list[IssueRow]) -> list[IssueView]:
    """Issue kinds a plugin lists once per run (the same suppressed match from
    repeated scans of one target) are shown once however many actions stored
    the same text."""
    once = active_registry().once_per_run_issue_kinds()
    out: list[IssueView] = []
    seen: set[tuple[str, str]] = set()
    for i in sorted(issues, key=lambda i: (i.kind, i.detail, i.issue_pk)):
        if i.kind in once:
            if (i.kind, i.detail) in seen:
                continue
            seen.add((i.kind, i.detail))
        out.append(IssueView(kind=i.kind, detail=i.detail, raw=i.raw))
    return out


def _refusal_issues(run: ReconstructedRun) -> list[IssueView]:
    """An action refused before it ran for a reason its tool's plugin lists
    (``refusal_limitations``, such as no open ports to probe): what did not run
    and why, as the refusal said it."""
    registry = active_registry()
    issues = []
    for a in sorted(run.actions, key=_action_sort_key):
        hit = None if a.executed else registry.refusal_limitation(a.tool, a.gate_reason or "")
        if hit is not None:
            kind, why = hit
            issues.append(IssueView(kind=kind, detail=f"{a.tool} on {a.target} did not run: {why.rstrip('.')}."))
    return issues


def _skipped_vhost_issues(stored: list[dict[str, Any]]) -> list[IssueView]:
    """One entry per listed IP whose default virtual host was not assessed
    (name_and_ip: once), naming the tools the run's stored address groups say
    were planned on the host names instead."""
    issues = []
    for g in stored:
        skipped = [str(e) for e in g.get("skipped_ips") or []]
        by_targets: dict[tuple[str, ...], list[str]] = {}
        for n in _stored_tools([g], "_targets"):
            by_targets.setdefault(tuple(str(e) for e in g[f"{n}_targets"] or [] if e not in skipped), []).append(n)
        if not by_targets:
            continue
        scanned = " and ".join(f"{_and(tools)} scanned {', '.join(hosts)}" for hosts, tools in by_targets.items())
        tools = [n for names in by_targets.values() for n in names]
        for ip in skipped:
            issues.append(IssueView(
                kind=DEFAULT_VHOST_KIND,
                detail=(f"{ip}: {scanned} on this address, so the default virtual host of {ip} was not assessed "
                        f"by {_and(tools)}. Setting intensity.name_and_ip: both in the engagement file covers it."),
            ))
    return issues


def _stop_said(stop: dict, fallback_at: str | None) -> tuple[str, str]:
    """An operator stop as the Executive Summary ("... stopped it") and the
    Limitations ("The run was stopped by ...") say it, each with its time."""
    at = str(stop.get("at") or fallback_at or "an unrecorded time")
    by = stopped_by(stop) or "a signal"
    if by == OUTSIDE_STOP:
        return f"{by} stopped it at {at}", f"The run was stopped by {by} at {at}"
    return f"the operator stopped it ({by}) at {at}", f"The run was stopped by the operator with {by} at {at}"


def _stop_issues(stop: dict) -> list[IssueView]:
    """The Limitations entries of an operator stop's record: the action in
    flight, the LLM planner stopped, and each planned action that did not run."""
    issues: list[IssueView] = []
    flight = stop.get("in_flight")
    if isinstance(flight, dict):
        step = f" (step {flight['iteration']})" if flight.get("iteration") is not None else ""
        what = f"{flight.get('tool')} on {flight.get('target')}{step}"
        issues.append(IssueView(kind="action_interrupted", detail=(
            f"{what} was waiting for operator approval at the stop and did not run."
            if flight.get("phase") == "approval" else
            f"{what} was running at the stop; it was stopped and its partial output was "
            "discarded, so it is not in this report.")))
    if stop.get("planner") == "llm":
        issues.append(IssueView(kind="planner_stopped", detail=(
            "The LLM planner was stopped; no further actions were proposed.")))
    for planned in stop.get("not_run") or []:
        if isinstance(planned, dict):
            issues.append(IssueView(kind="planned_action_not_run", detail=(
                f"{planned.get('tool')} on {planned.get('target')} was planned and did not run.")))
    return issues


def _remote_recovery(recovered: dict) -> list[IssueView]:
    """What op06d runs --close did with each remote task the crashed run left."""
    issues: list[IssueView] = []
    for task in recovered.get("remote_tasks") or []:
        if not isinstance(task, dict):
            continue
        what = (f"The remote task {task.get('task_id')} of {task.get('plugin')} at {task.get('endpoint')} "
                f"(started {task.get('started_at')}) was still recorded as running")
        if task.get("stopped") == "no":
            issues.append(IssueView(kind="remote_task_not_stopped", detail=(
                f"{what}. op06d runs --close could not stop it: {task.get('why')}. Stop it on the service "
                "itself; op06d runs --close with this run's id asks it to stop again.")))
        else:
            issues.append(IssueView(kind="remote_task_stopped", detail=(
                f"{what}; op06d runs --close asked it to stop: {task.get('stopped')}.")))
    return issues


def _not_finished(run: ReconstructedRun) -> tuple[str, list[IssueView]]:
    """For a run that did not finish (interrupted, exited, failed, crashed,
    incomplete or still running): a sentence for the executive summary and the
    Limitations entries. Empty for a completed (or refused) run."""
    status = run.run.status
    if status == "interrupted":
        stop = run.interruption or {}
        stopped_it, was_stopped = _stop_said(stop, run.run.ended_at)
        lead = (f"This run did not finish: {stopped_it}. The results "
                "below cover only the actions that finished before the stop.")
        issues = [IssueView(kind="run_interrupted", detail=(
            f"{was_stopped} and did not finish."))]
        return lead, issues + _stop_issues(stop)
    if status == "exited":
        brief = run.interruption or {}
        at = str(brief.get("at") or run.run.ended_at or "an unrecorded time")
        why = str(brief.get("why") or "the operator chose EXIT")
        lead = (f"This run was not started: at the run brief, before any action, {why} ({at}). "
                "Nothing was sent to the targets, so this report has no results.")
        issues = [IssueView(kind="run_exited", detail=(
            f"The operator was shown the plan and the run ended with EXIT at {at}: {why}. "
            "No action ran."))]
        for planned in brief.get("not_run") or []:
            if isinstance(planned, dict):
                issues.append(IssueView(kind="planned_action_not_run", detail=(
                    f"{planned.get('tool')} on {planned.get('target')} was planned and did not run.")))
        return lead, issues
    if status == "failed":
        failure = run.interruption or {}
        error = str(failure.get("message") or failure.get("error") or "an internal error")
        at = str(failure.get("at") or run.run.ended_at or "an unrecorded time")
        lead = (f"This run did not finish: OP-06D stopped it after an internal error at {at}. The "
                "results below cover only the actions stored before the error.")
        detail = (f"OP-06D hit an internal error during the run ({error}) at {at} and closed the run "
                  "itself. Only the actions stored before the error are shown; an action in progress "
                  "at that time, and any actions planned after it, did not run or are not included.")
        return lead, [IssueView(kind="run_failed", detail=detail)]
    if status == "crashed":
        recovered = run.interruption or {}
        at = str(recovered.get("at") or run.run.ended_at or "an unrecorded time")
        # What the run had recorded before its process died: an operator stop or an internal failure.
        before = recovered.get("before") if isinstance(recovered.get("before"), dict) else {}
        earlier, issues = "", []
        if stopped_by(before):
            stopped_it, was_stopped = _stop_said(before, None)
            earlier = f"{stopped_it}, then "
            issues.append(IssueView(kind="run_interrupted", detail=(
                f"{was_stopped}; its process died "
                "before it could close the run.")))
            issues.extend(_stop_issues(before))
        elif before.get("failed"):
            error = str(before.get("message") or before.get("error") or "an internal error")
            failed_at = str(before.get("at") or "an unrecorded time")
            earlier = f"OP-06D hit an internal error at {failed_at}, then "
            issues.append(IssueView(kind="run_failed", detail=(
                f"OP-06D hit an internal error during the run ({error}) at {failed_at}; its process "
                "died before it could close the run.")))
        lead = (f"This run did not finish: {earlier}its process stopped without closing the run, and the "
                f"run was closed afterwards with the recovery command (op06d runs --close) at {at}. The "
                "results below cover only the actions stored before the stop.")
        detail = ("The run's process stopped without closing the run (it was killed, or its container "
                  f"was stopped before it could finish). The run was closed afterwards at {at} with "
                  "op06d runs --close. Only the actions stored before the stop are included; an action "
                  "in progress at that time is not, and any actions planned after it did not run.")
        return lead, [IssueView(kind="run_crashed", detail=detail)] + issues + _remote_recovery(recovered)
    if status == "incomplete":
        why = str((run.planner or {}).get("termination") or "an unrecorded reason")
        lead = (f"This run ended before its objective was met: the LLM planner stopped ({why}). The "
                "results below cover the actions it ran.")
        detail = (f"The LLM planner ended the run before its objective was met ({why}); assets it had "
                  "not reached were not assessed.")
        return lead, [IssueView(kind="run_incomplete", detail=detail)]
    if status == TARGETS_DEGRADED:
        record = run.interruption or {}
        lead = ("This run ended early: every in-scope address was quarantined as degraded (see Target "
                "disruption). The results below cover the actions that ran before that.")
        issues = [IssueView(kind="run_targets_degraded", detail=(
            "Every in-scope address was quarantined as degraded, so the run ended; the steps still planned "
            "did not run."))]
        for planned in record.get("not_run") or []:
            if isinstance(planned, dict):
                issues.append(IssueView(kind="planned_action_not_run", detail=(
                    f"{planned.get('tool')} on {planned.get('target')} was planned and did not run: its "
                    "target was quarantined as degraded.")))
        return lead, issues
    if status == "running":
        detail = ("The evidence store records this run as running, with no end time: it did not "
                  "finish. It was stopped before it could close the run (or was still running when "
                  "this report was produced). Only the actions stored before that are shown; an "
                  "action in progress and any actions planned after it are not listed, and the "
                  "audit log hash was not recorded.")
        return ("This run did not finish. The results below cover only the actions that were "
                "stored before it stopped."), [IssueView(kind="run_not_finished", detail=detail)]
    return "", []


_DEGRADED_STEP_RE = re.compile(r"^deny: target_degraded: (\S+) ")


def _quarantine_words(reason: str) -> str:
    """A target_degraded refusal in a sentence: which address, when, after which action."""
    text = reason[len(_TARGET_DEGRADED):].strip()
    head = text.split("; re-assess", 1)[0].strip().rstrip(".")
    return f"{head[:1].upper()}{head[1:]}." if head else "The target was quarantined as degraded."


def _step(tool: object, target: object, iteration: object) -> str:
    return f"{tool} on {target}" + (f" (step {iteration})" if iteration is not None else "")


def _disruptions(run: ReconstructedRun) -> list[DisruptionView]:
    """Target disruption: each address the run quarantined as degraded, with
    what was not assessed on it (the actions refused as target_degraded, and the
    planned steps a run that ended for it did not reach)."""
    out: list[DisruptionView] = []
    not_run = ((run.interruption or {}).get("not_run") or []) if run.run.status == TARGETS_DEGRADED else []
    pinned = {a.target: a.scanned_ip for a in run.actions if a.scanned_ip}
    collected: dict[int | None, int] = {}
    for info in run.degraded_findings.values():
        collected[info.get("audit_seq")] = collected.get(info.get("audit_seq"), 0) + 1
    for e in run.health_events:
        if e.get("state") != "degraded":
            continue
        address = str(e.get("address"))
        refused = [_step(a.tool, a.target, a.iteration) for a in sorted(run.actions, key=_action_sort_key)
                   if not a.executed and (m := _DEGRADED_STEP_RE.match(a.gate_reason or "")) and m.group(1) == address]
        later = [_step(p.get("tool"), p.get("target"), None) for p in not_run if isinstance(p, dict)
                 and (p.get("target") == address or pinned.get(str(p.get("target"))) == address
                      or p.get("target") == e.get("target"))]
        missing = refused + later
        named = f"{address} ({e.get('target')})" if e.get("target") not in (None, address) else address
        signals = "; ".join(str(s.get("text")) for s in e.get("signals") or [] if isinstance(s, dict))
        probe = e.get("probe") if isinstance(e.get("probe"), dict) else None
        n = collected.get(e.get("audit_seq"), 0)
        text = (f"{named} was found degraded at {e.get('at')} while {e.get('tool')} was running (step "
                f"{e.get('iteration')}): {signals}."
                + (f" A confirmation probe found nothing answering ({_probe_words(probe)})." if probe else "")
                + " OP-06D quarantined it: no further action was sent to it in this run. "
                + (f"Not assessed on it: {'; '.join(missing)}. " if missing else
                   "No step of the run was left to assess on it. ")
                + (f"The {n} finding(s) {e.get('tool')} collected in that action are listed in the appendix "
                   "\"Collected while the target was degraded\" and are not counted. " if n else "")
                + "Re-assess it in a new run once the client confirms it has recovered.")
        out.append(DisruptionView(
            address=address, target=str(e.get("target") or address), at=str(e.get("at")),
            tool=str(e.get("tool")), iteration=e.get("iteration") if isinstance(e.get("iteration"), int) else None,
            signals=signals, probe=_probe_words(probe) if probe else "", not_assessed=missing, collected=n,
            text=text))
    return out


def _probe_words(probe: dict[str, Any] | None) -> str:
    if not probe:
        return ""
    if not probe.get("sent"):
        return f"not sent: {probe.get('why') or 'refused'}"
    return ", ".join(f"port {r.get('port')}/tcp {r.get('result')}" for r in probe.get("results") or []
                     if isinstance(r, dict)) or "no port probed"


def _health_issues(run: ReconstructedRun) -> list[IssueView]:
    """Limitations entries for target health: ``target_degraded`` for each
    address quarantined, ``target_suspect`` for each soft signal a probe found
    answering."""
    issues: list[IssueView] = []
    for d in _disruptions(run):
        issues.append(IssueView(kind="target_degraded", detail=d.text))
    for e in run.health_events:
        if e.get("state") != "suspect":
            continue
        probe = e.get("probe") if isinstance(e.get("probe"), dict) else None
        signals = "; ".join(str(s.get("text")) for s in e.get("signals") or [] if isinstance(s, dict))
        issues.append(IssueView(kind="target_suspect", detail=(
            f"{e.get('address')} showed strain during {e.get('tool')} on {e.get('target')} (step "
            f"{e.get('iteration')}) at {e.get('at')}: {signals}. "
            + (f"A confirmation probe found it answering ({_probe_words(probe)}), so testing continued; "
               if probe and probe.get("sent") else
               f"The confirmation probe was not sent ({_probe_words(probe)}), so testing continued; ")
            + "results from that target may be incomplete.")))
    return issues


def _merge_groups(run: ReconstructedRun, known: set[str]) -> list[dict[str, Any]]:
    """The stored merge groups the report applies: each needs two members or
    more, all of them in ``known`` (the run's findings the report counts),
    none in an earlier group."""
    used: set[str] = set()
    out: list[dict[str, Any]] = []
    for g in (run.merges or {}).get("groups") or []:
        members = g.get("member_ids") if isinstance(g, dict) else None
        if (not isinstance(members, list) or len(members) < 2 or not set(members) <= known
                or used & set(members) or not isinstance(g.get("merged_id"), str)):
            continue
        used.update(members)
        out.append(g)
    return out


def _host_names(run: ReconstructedRun, findings: list[Any]) -> list[str]:
    """Every host name ``findings`` were seen on: each finding's own, and the
    target of each action that recorded it (the store keeps one row for a
    finding about the address, whichever name was scanned)."""
    names = [f.hostname for f in findings if f.hostname]
    actions = {a.action_id: a for a in run.actions}
    for f in findings:
        names += [n for i in run.finding_actions.get(f.finding_id) or [] if i in actions
                  and (n := _requested_name(actions[i]))]
    return sorted({host_name_key(n): n for n in reversed(names)}.values())


def _tool_finding_view(f, names: list[str]) -> FindingView:
    """``names``: every host name it was seen on (_host_names), shown as its asset."""
    note = severity_note(f.source_tool, f.severity, f.evidence)
    title, details, evidence = _finding_view(f.source_tool, f.title, f.port, f.protocol, f.evidence)
    return FindingView(
        finding_id=f.finding_id, title=title, severity=f.severity, severity_note=note,
        category=f.category, source_tool=f.source_tool, hostname=", ".join(names) or None,
        ip=f.ip, port=f.port, protocol=f.protocol, scheme=f.scheme, details=details,
        description=f.description, evidence=_shown_evidence(evidence, note),
        references=report_references(f.source_tool, f.references, f.cve, f.category),
        references_label=references_label(f.source_tool),
        cve=f.cve, cvss_score=f.cvss_score, tags=f.tags,
    )


def _merged_view(run: ReconstructedRun, g: dict[str, Any], rows: dict[str, Any]) -> FindingView:
    members = sorted((rows[i] for i in g["member_ids"]),
                     key=lambda f: (f.source_tool, f.port or -1, f.title, f.finding_id))
    sources = [str(t) for t in g.get("sources") or sorted({f.source_tool for f in members})]
    by_member = {str(v[2]): str(v[1]) for v in g.get("source_versions") or []
                 if isinstance(v, list) and len(v) == 3}
    details = [("Sources", ", ".join(sources)), ("Underlying findings", f"{len(members)} underlying findings")]
    reported = sorted({(f.source_tool, by_member[f.finding_id]) for f in members if f.finding_id in by_member})
    if reported:
        differ = len({v for _, v in reported}) > 1
        details.append(("Versions reported", ", ".join(f"{t} {v}" for t, v in reported)
                        + ("; the sources report different versions" if differ else "")))
    for seen in g.get("also_seen") or []:
        if isinstance(seen, list) and len(seen) == 3:
            row = rows.get(str(seen[1]))
            name = f" on {row.hostname}" if row is not None and row.hostname and len(g["also_seen"]) > 1 else ""
            details.append((f"Also seen by {seen[0]}",
                            f"{seen[2]}{name} (finding {seen[1]}, reported on its own)"))
    return FindingView(
        finding_id=g["merged_id"], title=str(g.get("title") or g["merged_id"]),
        severity=str(g.get("severity") or "info"), category=str(g.get("category") or "other"),
        source_tool=", ".join(sources), hostname=", ".join(_host_names(run, members)) or None, ip=g.get("ip"), port=g.get("port"),
        protocol=g.get("protocol"), details=details, description=g.get("description") or None,
        cve=[str(c) for c in g.get("cve") or []], cvss_score=g.get("cvss_score"),
        merge_rule=str(g.get("rule_id") or ""), sources=sources,
        members=[MemberView(finding_id=f.finding_id, source_tool=f.source_tool,
                            title=_finding_view(f.source_tool, f.title, f.port, f.protocol, f.evidence)[0],
                            severity=f.severity, hostname=f.hostname, ip=f.ip, port=f.port, protocol=f.protocol,
                            cvss_score=f.cvss_score,
                            cve=list(f.cve), version=by_member.get(f.finding_id))
                 for f in members],
    )


def _merge_note(run: ReconstructedRun, tool_findings: int, reported: int) -> str:
    rules = (run.merges or {}).get("rules")
    if not isinstance(rules, dict) or not rules.get("version"):
        return ""
    named = (f"{rules.get('file') or 'finding_merge.json'} version {rules['version']} "
             f"(SHA-256 {rules.get('sha256') or 'not recorded'})")
    if tool_findings == reported:
        return f"Duplicate findings: the finding merge rules {named} found none to merge."
    return (f"Duplicate findings were merged with the finding merge rules {named}: {tool_findings} findings "
            f"from the tools are reported as {reported}. A merge joins only findings of one rule's issue "
            "class on the same host and port; each merged finding names every tool that reported it and "
            "lists the tool findings it stands for, which the evidence store keeps unchanged. Nothing is "
            "re-scored: a merged finding takes the highest severity and CVSS of its members and the union "
            "of their CVEs.")


def build_report(run: ReconstructedRun) -> Report:
    """Pure transform: ``ReconstructedRun`` -> ``Report``. No Markdown, no
    rendering decisions, no wall-clock reads."""
    r = run.run
    reported = _run_versions(run)  # versions a remote service reported during the run

    header = Header(
        engagement=r.engagement, client=r.client, report_date=_report_date(r),
        signed_scope_ref=r.signed_scope_ref, authorized_by=r.authorized_by,
        window_start=r.window_start, window_end=r.window_end,
    )

    executed_targets = {
        _asset_identity(None, a.scanned_ip or a.target) for a in run.actions if a.executed
    }
    executed_targets.discard("")
    # Findings collected while their target was degraded stay in the store; the report lists
    # them in their own appendix and leaves them out of the findings, the counts and the merges.
    kept = [f for f in run.findings if f.finding_id not in run.degraded_findings]
    rows = {f.finding_id: f for f in kept}
    merged = [_merged_view(run, g, rows) for g in _merge_groups(run, set(rows))]
    in_groups = {m.finding_id for v in merged for m in v.members}
    views = [_tool_finding_view(f, _host_names(run, [f])) for f in kept if f.finding_id not in in_groups] + merged
    severity_counts: dict[str, int] = {}
    for v in views:
        severity_counts[v.severity] = severity_counts.get(v.severity, 0) + 1
    unfinished, unfinished_issues = _not_finished(run)
    gaps = _coverage_gaps(run)
    only_default = default_answers(run)
    coverage = _coverage_section(run, gaps)
    headline = _executive_headline(len(views), severity_counts, len(executed_targets), gaps)
    if merged:
        headline += (f" {len(kept)} findings from the tools, reported as {len(views)}: findings "
                     "that state the same fact were merged (see Methodology).")
    executive_summary = ExecutiveSummary(
        headline=f"{unfinished} {headline}" if unfinished else headline,
        assets_tested=len(executed_targets),
        total_findings=len(views),
        tool_findings=len(kept) if merged else None,
        severity_counts=[
            SeverityCount(severity=s, count=severity_counts.get(s, 0)) for s in SEVERITY_ORDER
        ],
        coverage_gaps=[g.text for g in gaps],
        disruptions=_disruptions(run),
        default_answer=summary_text(only_default),
    )

    name_and_ip = str((r.intensity or {}).get("name_and_ip") or "once")
    address_groups = [
        _address_group_view(g) for g in (run.address_plan or {}).get("groups") or []
        if isinstance(g, dict)
    ]
    in_scope = list(r.scope.get("in_scope") or [])
    out_of_scope = list(r.scope.get("out_of_scope") or [])
    scope = ScopeSection(
        in_scope=in_scope, out_of_scope=out_of_scope,
        window_start=r.window_start, window_end=r.window_end,
        statement="Only the assets explicitly listed as in-scope above were tested; "
                  "nothing outside that authorization was contacted.",
        name_and_ip=name_and_ip, address_note=_address_note(name_and_ip, run, address_groups),
        address_groups=address_groups,
    )

    methodology = MethodologySection(
        approach=_approach(run),
        tools=_tool_display(r.tool_versions, _lost_tools(run), reported),
        guardrail_summary=(
            "Every action was proposed by an automated planner and then passed through a hard "
            "guardrail layer before anything ran: scope, the authorized time window, and a rate "
            "limit were all enforced in code, not by instructing the planner to behave - an action "
            "the planner proposed outside authorization could not execute. Every decision, allowed "
            "or refused, was written to an append-only, tamper-evident audit log (see Assessment "
            "Activity below)."
        ),
        out_of_scope_statement=(
            "Exploitation, authenticated application testing, denial-of-service and any "
            "state-changing action were out of scope for this engagement and were not attempted."
        ),
        tool_details=_tool_details(run),
        merge_note=_merge_note(run, len(kept), len(views)),
    )

    groups: list[SeverityGroup] = []
    for severity in SEVERITY_ORDER:
        matching = sorted((v for v in views if v.severity == severity), key=_finding_sort_key)
        if matching:
            groups.append(SeverityGroup(severity=severity, findings=matching))
    findings_section = FindingsSection(
        groups=groups, total=len(views), tool_findings=len(kept) if merged else None,
        degraded=sorted((_tool_finding_view(f, _host_names(run, [f])) for f in run.findings
                         if f.finding_id in run.degraded_findings),
                        key=_finding_sort_key))

    audit_trail = AuditTrailSection(
        actions=[
            ActionView(
                action_id=a.action_id, iteration=a.iteration, tool=a.tool, target=a.target,
                outcome=a.outcome, gate_stage=a.gate_stage, gate_allowed=a.gate_allowed,
                gate_reason=a.gate_reason, risk=a.risk, status=a.status, executed=a.executed,
                scanned_ip=a.scanned_ip, observed_at=a.observed_at,
            )
            for a in sorted(run.actions, key=_action_sort_key)
        ],
        tool_versions={**r.tool_versions, **{k: v for found in reported.values() for k, v in found.items()}},
        audit_log_path=r.audit_log_path, audit_log_sha256=r.audit_log_sha256,
        audit_log_segments=[AuditSegmentView(path=str(x.get("path")), sha256=str(x.get("sha256")))
                            for x in r.audit_segments if x.get("path") and x.get("sha256")],
    )

    limitations = LimitationsSection(
        issues=(_health_issues(run) + unfinished_issues
                + ([IssueView(kind=DEFAULT_ANSWER_KIND, detail=limitation_text(only_default))] if only_default else [])
                + _stored_issues(_limitation_rows(run)) + _refusal_issues(run)
                + _skipped_vhost_issues([g for g in (run.address_plan or {}).get("groups") or []
                                           if isinstance(g, dict)])),
    )

    return Report(
        header=header, executive_summary=executive_summary, scope=scope,
        methodology=methodology, findings=findings_section, coverage=coverage, audit_trail=audit_trail,
        limitations=limitations, planner=_planner_section(run.planner, r.status),
    )


_PLANNER_FIELDS = (
    "planner", "role", "profile", "provider", "model", "endpoint_class", "endpoint", "format", "context_tokens", "iterations",
    "actions", "termination", "input_tokens", "output_tokens", "failure_cause", "output_mode",
    "limits",
)


def format_failure_cause(cause: dict[str, Any] | None) -> str | None:
    """``authentication_error (HTTP 401)`` from a recorded model-failure cause."""
    if not isinstance(cause, dict):
        return None
    name = cause.get("error_type") or cause.get("error")
    status = cause.get("http_status")
    parts = [str(name)] if name else []
    if status is not None:
        parts.append(f"(HTTP {status})" if parts else f"HTTP {status}")
    return " ".join(parts) or None


def _planner_section(info: dict[str, Any] | None, status: str = "") -> PlannerSection | None:
    """The stored planner row for a run with ``status``. An LLM planner's row
    without a termination says so: that planner has no recorded end."""
    if not isinstance(info, dict) or not isinstance(info.get("planner"), str):
        return None
    data = {k: info[k] for k in _PLANNER_FIELDS if info.get(k) is not None}
    if info["planner"] == "llm" and "termination" not in data:
        data["termination"] = ("none recorded (the planner had not ended)" if status == "running" else
                               "none recorded (the run ended without a planner outcome)")
    try:
        return PlannerSection.model_validate(data)
    except ValueError:
        return PlannerSection(planner=info["planner"])


def planner_rows(p: PlannerSection) -> list[tuple[str, str]]:
    """(label, value) rows for the planner section, shared by both renderers."""
    rows = [("Planner", p.planner)]
    for label, value in (
        ("Role", p.role), ("Profile", p.profile),
        ("Provider", p.provider), ("Model", p.model), ("Endpoint", p.endpoint_class),
        ("Endpoint host", p.endpoint), ("Format", p.format),
        ("Context size (tokens)", p.context_tokens), ("Output mode", p.output_mode),
        ("Iterations", p.iterations),
        ("Tool actions", p.actions), ("Termination reason", p.termination),
        ("Failure cause", format_failure_cause(p.failure_cause)),
        ("Input tokens", p.input_tokens), ("Output tokens", p.output_tokens),
    ):
        if value is not None:
            rows.append((label, str(value)))
    if p.limits:
        rows.append(("Limits", ", ".join(f"{k}={v}" for k, v in sorted(p.limits.items()))))
    return rows


# --- render_markdown --------------------------------------------------------

def _md_escape(text: str) -> str:
    # Just enough to keep a hostile title/description from breaking table
    # layout or accidentally forming Markdown syntax; this is a client
    # report, not a security boundary (output sanitization already covers
    # anything that reaches the planner).
    return text.replace("|", "\\|").replace("\n", " ").strip()


def _evidence_lines(evidence: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    for key in sorted(evidence):
        value = evidence[key]
        if value in (None, "", [], {}):
            continue
        if isinstance(value, dict):
            rendered = ", ".join(f"{k}={v}" for k, v in sorted(value.items()) if v not in (None, ""))
        elif isinstance(value, list):
            rendered = ", ".join(str(v) for v in value)
        else:
            rendered = str(value)
        if not rendered:
            continue
        lines.append(f"  - **{key}**: {_md_escape(rendered)}")
    return lines


def _render_header(h: Header) -> list[str]:
    return [
        f"# Security Assessment Report — {h.engagement}",
        "",
        f"**Client:** {h.client}  ",
        f"**Prepared by:** {h.prepared_by}  ",
        f"**Report date:** {h.report_date}  ",
        f"**Authorization reference:** {h.signed_scope_ref}  ",
        f"**Authorized by:** {h.authorized_by}  ",
        f"**Authorized window:** {h.window_start} – {h.window_end}",
        "",
    ]


DISRUPTION_HEADING = "Target disruption"
DEFAULT_ANSWER_HEADING = "Default answer only"
DEFAULT_ANSWER_KIND = "default_answer_only"
DEFAULT_VHOST_KIND = "default_vhost_not_scanned"
DEGRADED_APPENDIX = "Collected while the target was degraded"
DEGRADED_APPENDIX_INTRO = ("Findings recorded by the action during which their target was found degraded. The "
                           "target was no longer answering normally, so they may be incomplete or wrong (a "
                           "struggling web server can answer junk paths with 200). They are not in Findings, "
                           "the counts or the merged findings; the evidence store keeps them unchanged.")


def _render_executive_summary(s: ExecutiveSummary) -> list[str]:
    lines = ["## Executive Summary", ""]
    if s.disruptions:
        lines += [f"### {DISRUPTION_HEADING}", ""]
        for d in s.disruptions:
            lines += [_md_escape(d.text), ""]
    if s.default_answer:
        lines += [f"### {DEFAULT_ANSWER_HEADING}", "", _md_escape(s.default_answer), ""]
    lines += [s.headline, "", f"Assets tested: {s.assets_tested}", ""]
    lines += ["| Severity | Count |", "|---|---|"]
    lines += [f"| {c.severity.capitalize()} | {c.count} |" for c in s.severity_counts]
    lines += ["", f"Total findings: {s.total_findings}"
              + (f" (from {s.tool_findings} tool findings)" if s.tool_findings is not None else ""), ""]
    return lines


def _render_scope(s: ScopeSection) -> list[str]:
    lines = ["## Scope", "", f"**Authorized window:** {s.window_start} – {s.window_end}", ""]
    lines += ["**In scope:**", ""]
    lines += [f"- {_md_escape(x)}" for x in s.in_scope] if s.in_scope else ["- (none)"]
    lines += ["", "**Out of scope:**", ""]
    lines += [f"- {_md_escape(x)}" for x in s.out_of_scope] if s.out_of_scope else ["- (none)"]
    lines += ["", s.statement, ""]
    lines += [f"**Hosts listed by name and by address:** `intensity.name_and_ip: {s.name_and_ip}`", ""]
    if s.address_note:
        lines += [s.address_note, ""]
    if s.address_groups:
        lines += [f"- {_md_escape(g.summary)}" for g in s.address_groups] + [""]
    return lines


def _render_methodology(m: MethodologySection) -> list[str]:
    lines = ["## Methodology", "", m.approach, ""]
    lines += ["**Tools used:**", ""]
    lines += [f"- {_md_escape(t)}" for t in m.tools] if m.tools else ["- (none recorded)"]
    for d in m.tool_details:
        lines += ["", f"**{_md_escape(d.tool)}:**", ""]
        lines += [f"- {_md_escape(line)}" for line in d.lines]
    if m.merge_note:
        lines += ["", "**Duplicate findings:**", "", m.merge_note]
    lines += ["", "**Guardrail model:**", "", m.guardrail_summary, ""]
    lines += ["**Explicitly out of scope for this assessment:**", "", m.out_of_scope_statement, ""]
    return lines


def _render_finding(f: FindingView) -> list[str]:
    asset_bits = [b for b in (f.hostname, f.ip) if b]
    asset = "/".join(asset_bits) if asset_bits else "(no asset recorded)"
    if f.port is not None:
        asset += f":{f.port}"
    lines = [
        f"#### {_md_escape(f.title)}",
        "",
        f"- **Severity:** {f.severity.capitalize()}"
        + (f" ({_md_escape(f.severity_note)})" if f.severity_note else ""),
        f"- **Category:** {f.category.replace('_', ' ')}",
        (f"- **Source tools:** {', '.join(f.sources)}" if f.members else f"- **Source tool:** {f.source_tool}"),
        f"- **Affected asset:** {_md_escape(asset)}",
    ]
    lines += [f"- **{_md_escape(label)}:** {_md_escape(value)}" for label, value in f.details]
    if f.description:
        lines.append(f"- **Description:** {_md_escape(f.description)}")
    if f.cve:
        lines.append(f"- **CVE:** {', '.join(f.cve)}")
    if f.cvss_score is not None:
        lines.append(f"- **CVSS:** {f.cvss_score}")
    if f.references:
        lines.append(f"- **{f.references_label}:** " + ", ".join(f.references))
    if f.tags:
        lines.append(f"- **Tags:** {', '.join(f.tags)}")
    lines.append(f"- **Finding ID:** `{f.finding_id}`")
    if f.members:
        lines.append(f"- **Merged from:** {len(f.members)} underlying findings (see Appendix: merged findings)")
    evidence_lines = _evidence_lines(f.evidence)
    if evidence_lines:
        lines.append("- **Evidence:**")
        lines += evidence_lines
    lines.append("")
    return lines


def _render_findings(section: FindingsSection) -> list[str]:
    lines = ["## Findings", ""]
    if section.total == 0:
        lines += ["No findings were recorded for this engagement.", ""]
        return lines
    for group in section.groups:
        lines.append(f"### {group.severity.capitalize()} ({len(group.findings)})")
        lines.append("")
        for f in group.findings:
            lines += _render_finding(f)
    return lines


def merged_findings(section: FindingsSection) -> list[FindingView]:
    """The merged findings, in report order."""
    return [f for g in section.groups for f in g.findings if f.members]


def member_rows(f: FindingView) -> list[tuple[str, str, str, str, str, str, str]]:
    """(finding id, tool, severity, host, port, version, title) per member, shared by both renderers."""
    return [(m.finding_id, m.source_tool, m.severity, m.hostname or m.ip or "-",
             f"{m.port}/{m.protocol or 'tcp'}" if m.port is not None else "-", m.version or "-", m.title)
            for m in f.members]


def _render_merge_appendix(section: FindingsSection) -> list[str]:
    merged = merged_findings(section)
    if not merged:
        return []
    lines = ["## Appendix: merged findings", "",
             "The tool findings each merged finding stands for, as the tools reported them.", "",
             "| Merged finding | Finding ID | Tool | Severity | Host | Port | Version | Title |",
             "|---|---|---|---|---|---|---|---|"]
    for f in merged:
        for finding_id, tool, severity, host, port, version, title in member_rows(f):
            lines.append(f"| `{f.finding_id}` {_md_escape(f.title)} | `{finding_id}` | {tool} | {severity} | "
                         f"{_md_escape(host)} | {port} | {_md_escape(version)} | {_md_escape(title)} |")
    lines.append("")
    return lines


def _render_degraded_appendix(section: FindingsSection) -> list[str]:
    if not section.degraded:
        return []
    lines = [f"## Appendix: {DEGRADED_APPENDIX.lower()}", "", DEGRADED_APPENDIX_INTRO, "",
             "| Finding ID | Tool | Severity | Host | Port | Title |", "|---|---|---|---|---|---|"]
    for f in section.degraded:
        port = f"{f.port}/{f.protocol or 'tcp'}" if f.port is not None else "-"
        lines.append(f"| `{f.finding_id}` | {f.source_tool} | {f.severity} | "
                     f"{_md_escape(f.hostname or f.ip or '-')} | {port} | {_md_escape(f.title)} |")
    lines.append("")
    return lines


def _render_audit_trail(a: AuditTrailSection) -> list[str]:
    lines = ["## Assessment Activity", ""]
    if a.tool_versions:
        versions = ", ".join(f"{k}={v}" for k, v in sorted(a.tool_versions.items()))
        lines += [f"**Tool versions:** {versions}", ""]
    if a.audit_log_segments:
        lines.append("**Audit log:** this run spans a recovery of the audit log; its segments, in order:")
        lines.append("")
        lines += [f"- `{seg.path}` (sha256 `{seg.sha256}`)" for seg in a.audit_log_segments]
        lines.append("")
    elif a.audit_log_path:
        lines.append(f"**Audit log:** `{a.audit_log_path}`"
                      + (f" (sha256 `{a.audit_log_sha256}`)" if a.audit_log_sha256 else ""))
        lines.append("")
    lines.append(
        "This is a complete record of every action proposed during the engagement, including "
        "actions the guardrail refused - refusing to exceed authorization is expected behavior, "
        "not an omission."
    )
    lines.append("")
    lines += ["| Iter | Tool | Target | Outcome | Gate stage | Gate reason | Risk | Status |",
              "|---|---|---|---|---|---|---|---|"]
    for act in a.actions:
        lines.append(
            f"| {act.iteration if act.iteration is not None else '-'} | {act.tool} | "
            f"{_md_escape(act.target)} | {act.outcome} | {act.gate_stage} | "
            f"{_md_escape(act.gate_reason)} | {act.risk or '-'} | {act.status or '-'} |"
        )
    lines.append("")
    return lines


def _render_coverage(c: CoverageSection | None) -> list[str]:
    if c is None:
        return []
    lines = ["## Assessment coverage", "", COVERAGE_INTRO, ""]
    if c.entries:
        lines += [f"- **{_md_escape(e.target)}**, {e.tool}: {_md_escape(e.text)}" for e in c.entries]
    else:
        lines.append(f"- {NO_COVERAGE}")
    lines += ["", "**Not performed:** " + ", ".join(c.not_performed) + ".", ""]
    if c.gaps_note:
        lines += [c.gaps_note, ""]
    return lines


def _render_limitations(section: LimitationsSection) -> list[str]:
    lines = ["## Limitations & Notes", ""]
    if not section.issues:
        lines += [EMPTY_LIMITATIONS, ""]
        return lines
    lines += ["The following were recorded for this run and are disclosed for completeness:", ""]
    for issue in section.issues:
        lines.append(f"- **{issue.kind}:** {_md_escape(issue.detail)}")
    lines.append("")
    return lines


def _render_planner(p: PlannerSection | None) -> list[str]:
    if p is None:
        return []
    lines = ["## Planner", "", "| Field | Value |", "|---|---|"]
    lines += [f"| {k} | {_md_escape(v)} |" for k, v in planner_rows(p)]
    lines.append("")
    return lines


def render_markdown(report: Report) -> str:
    """``Report`` -> Markdown text. Deterministic for a given ``Report``
    (which is itself deterministic for a given ``ReconstructedRun`` -
    see ``build_report``)."""
    lines: list[str] = []
    lines += _render_header(report.header)
    lines += _render_executive_summary(report.executive_summary)
    lines += _render_scope(report.scope)
    lines += _render_methodology(report.methodology)
    lines += _render_coverage(report.coverage)
    lines += _render_findings(report.findings)
    lines += _render_audit_trail(report.audit_trail)
    lines += _render_planner(report.planner)
    lines += _render_limitations(report.limitations)
    lines += _render_merge_appendix(report.findings)
    lines += _render_degraded_appendix(report.findings)
    return "\n".join(lines).rstrip() + "\n"
