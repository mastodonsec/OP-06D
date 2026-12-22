# SPDX-License-Identifier: AGPL-3.0-or-later
"""The nmap plugin: how OP-06D builds, plans, normalizes and reports nmap.

The wrapper itself is ``op06d.nmap_tool``; this module describes it to the
rest of OP-06D (``op06d.toolplugin.ToolPlugin``). The normalizer is
``op06d.normalize.normalize_nmap``.
"""

from __future__ import annotations

import re
from typing import Any, Mapping

from op06d import nmap_tool
from op06d.normalize import (
    NMAP_SEVERITY_CONDITIONS,
    Severity,
    SeverityRule,
    identified_as_http,
    nmap_script_details,
    nmap_service_view,
    normalize_nmap,
)
from op06d.report import CLEARTEXT_HTTP_TITLE, NOT_RECORDED
from op06d.severity_mapping import SeverityMappingError, port_list
from op06d.target_health import KIND_HOST, KIND_PORT
from op06d.toolplugin import PER_ADDRESS, PlanStep, ToolPlugin

NAME = "nmap"


def _normalize(findings: object, *, provenance, in_scope=None, severity_mapping=None):
    return normalize_nmap(findings, provenance=provenance, in_scope=in_scope)


def label(parameters: Mapping[str, Any]) -> str:
    params = parameters.get("params") if isinstance(parameters.get("params"), dict) else parameters
    what = "host discovery" if params.get("profile") == "ping" else "port and service discovery"
    return f"{what} (nmap)"


_SCAN_TYPES = {"syn": "SYN scan", "connect": "TCP connect scan (no raw-socket privileges)"}


def coverage_text(c: Mapping[str, Any] | None) -> str:
    """From the coverage facts the nmap wrapper recorded (``NmapTool.coverage_of``)."""
    if not c:
        return NOT_RECORDED
    ports = c.get("ports")
    if c.get("ports_list"):
        scanned = f"{ports} listed TCP port(s) ({c['ports_list']})"
    elif not ports:
        scanned = "no port scan (host discovery only)"
    elif ports == 65535:
        scanned = "all 65535 TCP ports"
    else:
        scanned = f"top {ports} TCP ports"
    parts = [f"{scanned} ({c.get('profile')} profile)"]
    if c.get("os_detection"):
        parts.append("service and version detection, OS detection, default scripts and traceroute")
    elif c.get("service_detection"):
        parts.append("service and version detection")
    if c.get("script_categories"):
        parts.append("NSE script categories " + ", ".join(c["script_categories"]))
    if c.get("scripts"):
        parts.append("the " + ", ".join(c["scripts"]) + " script")
    types = [_SCAN_TYPES.get(t, f"{t} scan") for t in c.get("scan_types") or []]
    if types:
        parts.append(", ".join(types))
    return ", ".join(parts) + ". TCP only: no UDP."


# The host-timeout sentence nmap_tool writes into nmap_degraded when nmap
# skipped hosts but at least one completed (status stays ok).
DEGRADED_KIND = "nmap_degraded"
_SKIPPED_HOSTS_RE = re.compile(r"nmap skipped \d+ host\(s\) \((?P<hosts>[^)]*)\) at --host-timeout")
_OLD_TIMEOUT_REMEDY = (" Rerun with fewer ports (the 'quick' profile or a 'ports' list) or a "
                       "higher max_rps.")
_NETWORK_REMEDY = ("if the scanning host is a VM, check that it uses bridged networking, not the "
                   "hypervisor's NAT.")
TIMEOUT_REMEDY_FIXED = f"Raise the engagement's max_rps, and {_NETWORK_REMEDY}"
TIMEOUT_REMEDY_LLM = ("Rerun with fewer ports (the 'quick' profile or a 'ports' list) or a higher "
                      f"max_rps, and {_NETWORK_REMEDY}")


def skipped_hosts(kind: str, detail: str) -> str | None:
    """The hosts an ok nmap action skipped at --host-timeout, from its nmap_degraded entry."""
    if kind != DEGRADED_KIND:
        return None
    m = _SKIPPED_HOSTS_RE.search(detail)
    return m.group("hosts") if m else None


def limitation_detail(kind: str, detail: str, planner: str) -> str:
    """An nmap_degraded entry that names skipped hosts gets the remedy for this run's planner."""
    if skipped_hosts(kind, detail) is None:
        return detail
    remedy = TIMEOUT_REMEDY_LLM if planner == "llm" else TIMEOUT_REMEDY_FIXED
    return f"{detail.replace(_OLD_TIMEOUT_REMEDY, '').rstrip()} {remedy}"


def finding_view(title: str, port: int | None, protocol: str | None,
                 evidence: dict[str, Any]) -> tuple[str, list[tuple[str, str]], dict[str, Any]]:
    """An nmap finding's title and detail lines, rebuilt from the stored
    ``service`` and ``scripts`` (so a store written before the current rule
    renders the same way), and the evidence without them, since the detail
    lines label them. A port finding's title and service lines come from
    ``service``; the script lines from ``scripts``, on a port finding or a
    host details finding."""
    svc = evidence.get("service")
    scripts = evidence.get("scripts")
    details: list[tuple[str, str]] = []
    shown = dict(evidence)
    if title.startswith("Open ") and (isinstance(svc, dict) or isinstance(scripts, list)):
        title, details = nmap_service_view(port, protocol, svc if isinstance(svc, dict) else None)
        shown.pop("service", None)
    if isinstance(scripts, list):
        details += nmap_script_details(scripts)
        shown.pop("scripts")
    cleartext = evidence.get("cleartext_http")
    if isinstance(cleartext, dict):
        # The finding an nmap severity rule rated: a web service served over HTTP without TLS.
        title = f"{CLEARTEXT_HTTP_TITLE}: {title}"
        identified_by = cleartext.get("identified_by")
        if isinstance(identified_by, str) and identified_by and identified_by != "nmap":
            details.append(("HTTP", identified_as_http(identified_by)))
        for label_, key in (("HTTPS", "https"), ("Remediation", "remediation")):
            if isinstance(cleartext.get(key), str) and cleartext[key]:
                details.append((label_, cleartext[key]))
        shown.pop("cleartext_http")
    return title, details, shown


_SEVERITIES = tuple(s.value for s in Severity)
RULE_KEYS = ("ports", "excluded_ports")


def severity_rule(entry: dict, where: str, common: dict) -> SeverityRule:
    """An nmap rule: an nmap condition, any severity, and optionally ``ports``
    or ``excluded_ports`` (not both)."""
    condition = entry["condition"]
    if condition not in NMAP_SEVERITY_CONDITIONS:
        raise SeverityMappingError(
            f"{where} has unknown condition {condition!r}; expected one of {list(NMAP_SEVERITY_CONDITIONS)}")
    ports = port_list(entry, "ports", where)
    excluded = port_list(entry, "excluded_ports", where)
    if ports and excluded:
        raise SeverityMappingError(f"{where}: use 'ports' or 'excluded_ports', not both")
    if entry["severity"] not in _SEVERITIES:
        raise SeverityMappingError(
            f"{where} has severity {entry['severity']!r}; expected one of {list(_SEVERITIES)}")
    return SeverityRule(**common, condition=condition, ports=ports, excluded_ports=excluded,
                        severity=Severity(entry["severity"]))

# An nmap port state, as the TCP state target health compares with what this run saw before.
_PORT_STATES = {"open": "open", "closed": "refused", "filtered": "silent"}


def health_signals(findings: object) -> list[dict[str, Any]]:
    """What one nmap result says about each scanned host (``ToolPlugin.health_signals``):
    a host that did not answer is unresponsive; each TCP port nmap reported
    open, closed (refused) or filtered (silent). A host skipped at
    --host-timeout says nothing. Pure: reads the parsed result only."""
    if not isinstance(findings, dict):
        return []
    out: list[dict[str, Any]] = []
    hosts = findings.get("hosts") if isinstance(findings.get("hosts"), list) else []
    for host in hosts:
        if not isinstance(host, dict) or host.get("timed_out"):
            continue
        addresses = [a.get("address") for a in host.get("addresses") or []
                     if isinstance(a, dict) and a.get("type") in ("ipv4", "ipv6") and a.get("address")]
        if not addresses:
            continue
        address = str(addresses[0])
        if host.get("status") != "up":
            out.append({"kind": KIND_HOST, "address": address, "detail": f"nmap: host {host.get('status')}"})
            continue
        for p in host.get("ports") or []:
            state = _PORT_STATES.get(p.get("state")) if isinstance(p, dict) and p.get("protocol") == "tcp" else None
            if state is not None and isinstance(p.get("port"), int):
                out.append({"kind": KIND_PORT, "address": address, "port": p["port"], "state": state,
                            "detail": f"nmap: {p.get('state')} ({p.get('reason') or 'no reason given'})"})
    error = findings.get("error")
    if not hosts and isinstance(error, dict) and error.get("code") == "host_unreachable":
        out.append({"kind": KIND_HOST, "detail": f"nmap: {error.get('message') or 'no host responded'}"})
    return out


PLUGIN = ToolPlugin(
    name=NAME,
    plan_order=10,
    build=nmap_tool.build,
    normalize=_normalize,
    label=label,
    coverage_text=coverage_text,
    plan_steps=(PlanStep(PER_ADDRESS, {"profile": "service"}, reason="recon: service scan",
                         range_reason="recon: service scan of in-scope range", grouped_verb="port-scanned"),),
    status_causes={"nmap_failed": "nmap exited with an error"},
    skipped_hosts=skipped_hosts,
    limitation_detail=limitation_detail,
    finding_view=finding_view,
    toolchain_keys=("nmap",),
    version_keys=("nmap",),
    version_display=lambda v: f"nmap {v['nmap']}",
    version_lines=lambda t: [f"nmap {t['nmap']}"],
    severity_source=NAME,
    severity_rule_keys=RULE_KEYS,
    severity_rule=severity_rule,
    decline_examples="more ports, the aggressive profile, intrusive scripts",
    health_signals=health_signals,
)
