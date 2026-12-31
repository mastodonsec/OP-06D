# SPDX-License-Identifier: AGPL-3.0-or-later
"""The nuclei plugin: how OP-06D builds, plans, normalizes and reports nuclei.

The wrapper itself is ``op06d.nuclei_tool``; this module describes it to the
rest of OP-06D (``op06d.toolplugin.ToolPlugin``). The normalizer is
``op06d.normalize.normalize_nuclei``.
"""

from __future__ import annotations

import re
from typing import Any, Mapping

from op06d import nuclei_tool
from op06d.normalize import (
    SEVERITY_CONDITIONS,
    Category,
    Severity,
    SeverityRule,
    normalize_nuclei,
    url_scheme_port,
)
from op06d.report import NOT_RECORDED
from op06d.severity_mapping import SeverityMappingError
from op06d.target_health import (
    KIND_HOST,
    KIND_PORT,
    KIND_REQUESTS,
    NO_ANSWER,
    connection_state,
    failed_connection,
    timed_out,
)
from op06d.toolplugin import PER_ENTRY, PlanStep, ToolPlugin

NAME = "nuclei"


def _normalize(findings: object, *, provenance, in_scope=None, severity_mapping=None):
    return normalize_nuclei(findings, provenance=provenance, severity_mapping=severity_mapping)


def coverage_text(c: Mapping[str, Any] | None) -> str:
    """From the coverage facts the nuclei wrapper recorded."""
    if not c:
        return NOT_RECORDED
    tags = list(c.get("tags") or [])
    pin = c.get("templates_pin")
    parts = [f"templates {pin}" if pin else "the pinned template set"]
    if tags:
        parts.append("tags " + ", ".join(tags))
    if c.get("template_ids"):
        parts.append(f"{c['template_ids']} selected template(s)")
    severity = list(c.get("severity") or [])
    if severity and set(severity) != {"info", "low", "medium", "high", "critical"}:
        parts.append("severities " + ", ".join(severity))
    loaded = c.get("templates_loaded")
    parts.append(f"{loaded} templates loaded"
                 if isinstance(loaded, int) and not isinstance(loaded, bool)
                 else "templates loaded: not recorded")
    text = ", ".join(parts) + "."
    excluded = list(c.get("excluded_tags") or [])
    if "vuln" in excluded:
        text += (" Templates tagged vuln and the other intrusive and exploit tags are excluded, so "
                 "generic web checks tagged vuln (for example missing security headers) were not run.")
    elif excluded:
        text += " Templates with the intrusive or exploit tags not selected are excluded."
    elif not tags:
        text += " Only the selected templates ran."
    text += _scanned_text(c)
    if c.get("follows_redirects") is False:
        text += " HTTP redirects are not followed."
    return text


def _scanned_text(c: Mapping[str, Any]) -> str:
    """Where nuclei looked. Empty for coverage facts that do not say."""
    if c.get("web_ports"):
        return (" No HTTP(S) service confirmed by httpx was available to scan, so for web services nuclei tried "
                f"only ports {' and '.join(str(p) for p in c['web_ports'])}, and the few ports single templates "
                "name themselves; a web service on any other port was not scanned.")
    urls = c.get("urls")
    if not isinstance(urls, list):
        return ""
    if not urls:
        text = " No web template was selected, so no HTTP(S) service was scanned."
    else:
        text = f" Web services scanned: {', '.join(str(u) for u in urls)}."
        if "network_templates" in c:  # the confirmed services, not one URL the planner chose
            text += " Templates that request a port of their own that httpx did not confirm were left out."
    others = c.get("network_templates")
    if others:
        text += (f" The other {others} templates (network, SSL, JavaScript, DNS) connect to the address only on "
                 "the ports they name themselves, not on every open port.")
    if c.get("tls_urls"):
        text += f" SSL templates also checked {', '.join(str(u) for u in c['tls_urls'])}."
    return text


_CVE_ID_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def references(refs: list[str], cve: list[str], category: str | None = None) -> list[str]:
    """A finding in category ``technology`` (a detection template) shows no
    references: its template's reading list is about the product, not about
    the target. For any other finding, a reference that names a CVE id is
    kept only when every CVE id it names is in the finding's own ``cve`` list
    (case-insensitive): a template's reading list must not read as a
    vulnerability of the target."""
    if category == Category.TECHNOLOGY:
        return []
    claimed = {c.strip().upper() for c in cve}
    return [r for r in refs
            if all(m.upper() in claimed for m in _CVE_ID_RE.findall(str(r)))]


def version_display(v: Mapping[str, Any]) -> str:
    pin = v.get("templates_pin")
    return f"nuclei {v['nuclei']}" + (f" (templates {pin})" if pin else "")


def version_lines(t: Mapping[str, str]) -> list[str]:
    return [f"nuclei {t['nuclei']}",
            f"nuclei-templates {t['templates_pin']} ({t['template_dir']}, read-only)"]


_TOKEN_RE = re.compile(r"[A-Za-z0-9]+")
_TEMPLATE_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_RAISING_SEVERITIES = tuple(s.value for s in Severity if s is not Severity.INFO)
RULE_KEYS = ("template_ids", "value")


def severity_rule(entry: dict, where: str, common: dict) -> SeverityRule:
    """A nuclei rule: a non-empty ``template_ids`` list of exact ids (``value``
    with ``extracted_contains`` only) and a severity above info."""
    ids = entry.get("template_ids")
    if not isinstance(ids, list) or not ids:
        raise SeverityMappingError(f"{where} needs a non-empty template_ids list")
    for template_id in ids:
        if not isinstance(template_id, str) or not _TEMPLATE_ID_RE.fullmatch(template_id):
            raise SeverityMappingError(
                f"{where} has template id {template_id!r}; list each id exactly, without wildcards")
    if len(set(ids)) != len(ids):
        raise SeverityMappingError(f"{where} lists a template id twice")
    condition = entry["condition"]
    if condition not in SEVERITY_CONDITIONS:
        raise SeverityMappingError(
            f"{where} has unknown condition {condition!r}; expected one of {list(SEVERITY_CONDITIONS)}")
    value = entry.get("value")
    if condition == "extracted_contains":
        if not isinstance(value, str) or not _TOKEN_RE.fullmatch(value):
            raise SeverityMappingError(
                f"{where}: extracted_contains needs a 'value' of letters and digits only")
    elif "value" in entry:
        raise SeverityMappingError(f"{where}: 'value' is used only with extracted_contains")
    if entry["severity"] not in _RAISING_SEVERITIES:
        raise SeverityMappingError(
            f"{where} has severity {entry['severity']!r}; expected one of {list(_RAISING_SEVERITIES)}")
    return SeverityRule(
        **common, template_ids=tuple(ids), condition=condition,
        value=value.lower() if condition == "extracted_contains" else None,
        severity=Severity(entry["severity"]),
    )


def http_observation(finding: Any) -> dict[str, Any] | None:
    """The scheme and port of the URL a result matched at; a panel result says
    so. nuclei does not record the response's status."""
    scheme, port = url_scheme_port(finding.evidence.get("matched_at"))
    if scheme not in ("http", "https") or port is None:
        return None
    return {"scheme": scheme, "port": port, "panel": "panel" in finding.tags}


def health_signals(findings: object) -> list[dict[str, Any]]:
    """What one nuclei result says about the target (``ToolPlugin.health_signals``):
    each ``host:port`` it skipped as unresponsive (its max-host-error skip) as
    that port's state (refused, reset or silent as the skip line's cause names
    it, else no answer), or the host when the line names no port; and, for a
    run on the services httpx confirmed, the requests it sent them and how
    many failed. A nuclei run that
    failed with a connection error is ``connection_failed``; one stopped at
    its own run timeout is ``timeout``. Pure: reads the result only."""
    if not isinstance(findings, dict):
        return []
    out = failed_connection(findings) + timed_out(findings)
    summary = findings.get("summary") if isinstance(findings.get("summary"), dict) else {}
    skipped = [p for p in summary.get("unresponsive_ports") or []
               if isinstance(p, dict) and isinstance(p.get("port"), int) and not isinstance(p.get("port"), bool)]
    for p in skipped:
        # nuclei skips a host:port; it says something only about a port this
        # run saw open (the toolbox decides), not about one nuclei guessed.
        cause = p.get("cause") if isinstance(p.get("cause"), str) else ""
        out.append({"kind": KIND_PORT, "port": p["port"], "state": connection_state(cause) or NO_ANSWER,
                    "detail": f"nuclei skipped it as unresponsive: {cause}".rstrip(": ")})
    if summary.get("unresponsive") is True and not skipped:
        out.append({"kind": KIND_HOST, "detail": "nuclei skipped the host as unresponsive (max host errors)"})
    # Only the web process on confirmed services records these. A bare address or a
    # port the planner chose covers ports this run may never have seen open, and
    # network templates fail on every closed port they try. Not paced: nuclei often
    # sends below max_rps against a healthy target.
    sent, errors = summary.get("service_requests"), summary.get("service_errors")
    if isinstance(sent, int) and isinstance(errors, int):
        out.append({"kind": KIND_REQUESTS, "sent": sent, "errors": errors, "planned": None,
                    "stopped_at_time_limit": False, "paced": False})
    return out


PLUGIN = ToolPlugin(
    name=NAME,
    plan_order=20,
    build=nuclei_tool.build,
    normalize=_normalize,
    label=lambda parameters: "template checks (nuclei)",
    coverage_text=coverage_text,
    plan_steps=(PlanStep(PER_ENTRY, {}, reason="recon: default-tag detection"),),
    status_causes={"nuclei_failed": "nuclei exited with an error"},
    once_per_run_issue_kinds=frozenset({"nuclei_known_false_positive"}),
    stderr_issue_kind="nuclei_failed",
    url_coverage=True,
    references=references,
    references_label="Template references",
    toolchain_keys=("nuclei", "templates_pin", "template_dir"),
    version_keys=("nuclei", "templates_pin"),
    version_display=version_display,
    version_lines=version_lines,
    severity_source=NAME,
    severity_rule_keys=RULE_KEYS,
    severity_rule=severity_rule,
    http_observation=http_observation,
    health_signals=health_signals,
)
