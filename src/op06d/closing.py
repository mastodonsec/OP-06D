# SPDX-License-Identifier: AGPL-3.0-or-later
"""Closing a run: the one way a run is rated, closed and reported.

``close_run`` is called by ``op06d run`` on every exit path that keeps the
process alive (finished, stopped, EXIT at the brief, an internal error), and by
``op06d runs --close`` for a run whose process died. In order:

1. the nmap severity rules (``apply_nmap_severity_rules``) on the run's
   findings as the evidence store holds them (one per finding_id), nmap and
   nuclei together; only the findings they change are written back, each
   after its ``finding_adjusted`` audit entry, with the finding as it was kept
   in the store's ``finding_history``;
2. the duplicate findings merged for the report (``op06d.finding_merge``):
   the groups are stored beside the findings, which stay unchanged
   (``EvidenceStore.record_merges``), and one ``findings_merged`` audit entry
   records the rule file and every group; a finding collected while its
   target was degraded (``op06d.target_health``) is left out;
3. the run's status, which ``settle`` may still change (``op06d run`` uses it
   for a stop that arrives during the closing steps);
4. the audit log's SHA-256 and the run's end (``EvidenceStore.finish_run``);
5. the report: HTML first, then PDF if asked (a missing PDF backend is a
   warning, not a failure).

Calling it on a run that is already closed changes nothing.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Sequence

from op06d.audit import EVENT_FINDING_ADJUSTED, EVENT_FINDINGS_MERGED, AuditLog, parse_segment_name, segment_paths
from op06d.evidence import STATUS_RUNNING, EvidenceError, EvidenceStore, FindingRow, RunRow
from op06d.normalize import (
    Asset,
    Category,
    Finding,
    Provenance,
    Severity,
    SeverityMapping,
    apply_nmap_severity_rules,
)
from op06d.finding_merge import MergeRules, load_finding_merge, merge_findings
from op06d.report import build_report
from op06d.report_render import NoPdfBackendAvailable, render_html, render_pdf

__all__ = ["ClosedRun", "close_run", "report_paths"]


@dataclass(frozen=True)
class ClosedRun:
    run_id: str
    status: str
    report_html_path: Path | None
    report_pdf_path: Path | None = None
    pdf_warning: str | None = None
    severity_counts: dict[str, int] = field(default_factory=dict)
    audit_log_sha256: str | None = None
    already_closed: bool = False


def report_paths(engagement: str, run_id: str, out_dir: Path) -> tuple[Path, Path]:
    """Where a run's HTML and PDF reports are written."""
    return out_dir / f"{engagement}-{run_id}.html", out_dir / f"{engagement}-{run_id}.pdf"


def _finding(row: FindingRow, run: RunRow) -> Finding | None:
    try:
        return Finding(
            finding_id=row.finding_id, source_tool=row.source_tool, category=Category(row.category),
            title=row.title, severity=Severity(row.severity),
            asset=Asset(hostname=row.hostname, ip=row.ip, port=row.port, protocol=row.protocol,
                        scheme=row.scheme),
            description=row.description, evidence=dict(row.evidence), references=list(row.references),
            cve=list(row.cve), cvss_score=row.cvss_score, tags=list(row.tags),
            provenance=Provenance(engagement=run.engagement, scanner=row.source_tool,
                                  raw_sha256=row.raw_sha256),
        )
    except ValueError:
        return None  # not a value this version writes; left as stored


def _adjusted_reason(change: dict[str, Any]) -> str:
    old, new = change["severity"]
    text = f"{change['title']} ({change['finding_id']}): {old} -> {new}"
    if change["category"][0] != change["category"][1]:
        text += f", category {change['category'][0]} -> {change['category'][1]}"
    return text + (f" by {change['rule_id']}" if change.get("rule_id") else "")


def _settle_findings(store: EvidenceStore, run: RunRow, mapping: SeverityMapping, audit: AuditLog) -> None:
    current = [f for f in (_finding(r, run) for r in store.list_findings(run.run_id)) if f is not None]
    settled = apply_nmap_severity_rules(current, mapping)
    # A finding that already carries a rule's result keeps it: never rated twice.
    changed = [new for old, new in zip(current, settled)
               if new is not old and "cleartext_http" not in old.evidence]
    if changed:
        store.update_findings(run.run_id, changed, on_adjusted=lambda change: audit.record(
            EVENT_FINDING_ADJUSTED, tool="severity_mapping",
            parameters={"run_id": run.run_id, **change}, reason=_adjusted_reason(change)).seq)


def _merge_findings(store: EvidenceStore, run: RunRow, rules: MergeRules, audit: AuditLog) -> None:
    # Findings collected while their target was degraded are never merged (or counted).
    degraded = store.degraded_findings(run.run_id)
    findings = [f for f in store.list_findings(run.run_id) if f.finding_id not in degraded]
    groups = merge_findings(findings, rules)
    reported = len(findings) - sum(len(g.member_ids) for g in groups) + len(groups)
    store.record_merges(run.run_id, rules.as_dict(), [g.as_dict() for g in groups])
    audit.record(
        EVENT_FINDINGS_MERGED, tool="report",
        parameters={"run_id": run.run_id, "rules": rules.as_dict(), "tool_findings": len(findings),
                    "reported_findings": reported,
                    "groups": [{"merged_id": g.merged_id, "rule_id": g.rule_id, "member_ids": list(g.member_ids)}
                               for g in groups]},
        reason=f"{len(findings)} findings from the tools, reported as {reported} "
               f"({len(groups)} merged finding(s), {rules.file} version {rules.version})",
    )


def spanned_segments(started_in: str | None, closing_in: Path) -> list[dict[str, Any]]:
    """Every audit log segment a run spans, from the one it started in to the
    one it is closed in, as ``{"path", "sha256"}``; empty when both are the
    same segment (a run that did not span a recovery of the log)."""
    if not started_in:
        return []
    first = parse_segment_name(Path(started_in.replace("\\", "/")).name)
    last = parse_segment_name(closing_in.name)
    if first is None or last is None or first[0] != last[0] or first[1] >= last[1]:
        return []
    return [{"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
            for number, path in segment_paths(closing_in) if first[1] <= number <= last[1]]


def close_run(
    store: EvidenceStore,
    run_id: str,
    *,
    log: Any,
    severity_mapping: SeverityMapping,
    status: str,
    out_dir: str | Path,
    formats: Sequence[str] = ("html",),
    activity: Any = None,
    settle: Callable[[str], str] | None = None,
    merge_rules: MergeRules | None = None,
) -> ClosedRun:
    """Rate, close and report run ``run_id`` with ``status``. ``log`` is the
    run's ``AuditLog`` or the path of its audit log. ``settle(status)``, called
    just before the audit log hash is taken, returns the status to close with.
    ``merge_rules`` (default: the bundled ``finding_merge.json``) merges
    duplicate findings for the report.
    A run that is already closed (it has an end time and is not ``running``)
    is returned as it is: nothing is applied, written or rendered."""
    out_dir = Path(out_dir)
    run = store.get_run(run_id)
    if run is None:
        raise EvidenceError(f"no such run {run_id!r}")
    html_path, pdf_path = report_paths(run.engagement, run_id, out_dir)
    if run.ended_at is not None and run.status != STATUS_RUNNING:
        return ClosedRun(
            run_id, run.status, html_path if html_path.is_file() else None,
            pdf_path if pdf_path.is_file() else None, audit_log_sha256=run.audit_log_sha256,
            already_closed=True,
        )

    if isinstance(log, AuditLog):
        audit = log
    else:
        audit = AuditLog(Path(log), run.engagement)
        audit.set_run(run_id)
    _settle_findings(store, run, severity_mapping, audit)
    _merge_findings(store, run, merge_rules if merge_rules is not None else load_finding_merge(), audit)
    if settle is not None:
        status = settle(status)
    log_path = Path(audit.path)
    audit_sha256 = hashlib.sha256(log_path.read_bytes()).hexdigest()
    store.finish_run(run_id, status=status, audit_log_sha256=audit_sha256,
                     audit_segments=spanned_segments(run.audit_log_path, log_path))

    report = build_report(store.reconstruct_run(run_id))
    # The store keeps one row per finding_id, so two actions that find the same
    # thing count once, and a merged finding counts once: the counts are the
    # ones the report renders.
    counts = {c.severity: c.count for c in report.executive_summary.severity_counts if c.count}
    # HTML first: on a stop it is written well inside docker stop's grace period.
    out_dir.mkdir(parents=True, exist_ok=True)
    html_path.write_text(render_html(report), encoding="utf-8")
    written_pdf: Path | None = None
    pdf_warning: str | None = None
    if "pdf" in formats:
        try:
            render_pdf(report, pdf_path)
            written_pdf = pdf_path
        except NoPdfBackendAvailable as exc:
            # A missing PDF backend never fails the close: the HTML report is written.
            pdf_warning = str(exc)
    if activity is not None:
        activity.report_written(html_path, written_pdf)
    return ClosedRun(run_id, status, html_path, written_pdf, pdf_warning, counts, audit_sha256)
