# SPDX-License-Identifier: AGPL-3.0-or-later
"""Normalize nmap and nuclei output into one findings schema.

Input is the already-STRUCTURED ``ToolOutput.findings`` dict each wrapper
produces (``parse_nmap_xml`` / ``parse_nuclei_jsonl`` output), not raw
XML/JSONL. This module is pure: no I/O, no evidence-store coupling (the store
consumes the ``Finding`` model; it isn't built here), and it never imports
the concrete tool modules (``nmap_tool``/``nuclei_tool``) or a plugin module.
``normalize`` dispatches on the action's tool to its plugin's normalizer
through the registry (``op06d.registry``); the nmap and nuclei normalizers
below are what those plugins name.

Design rules, each load-bearing:

* **Deterministic ``finding_id``.** Hashes ``(source_tool, asset.ip or
  asset.hostname, asset.port, category, a stable key)``, and for a web finding
  (httpx, ffuf, and nuclei results of type http or headless) of a named target
  also the requested host name, since each name on an address can serve its own
  site. A finding about the address itself has the same ID whatever name was
  scanned. The ID depends on the finding only, never on the rest of the scope,
  a timestamp or anything else that varies run to run, so re-running a scan or
  deduplicating across runs is possible (the lab repeatability check and
  the evidence store both depend on this). For nuclei the key is the template
  id, with the matcher name when the result has one (``nuclei_key``). Results
  of one action with the same ID are one finding that keeps every matched URL
  and extracted value, so none replaces another in the store.
* **No cross-tool reconciliation here.** nmap and nuclei disagreeing about a
  service's identity (PLANTED_VULNS correction C-1: nmap calls port 3000
  `ppp`, nuclei says `http`) is real and stored as-is, as two findings;
  normalization never correlates or reconciles tool identities. Only the
  report merges findings, from the bundled rule file and on the stored
  findings (``op06d.finding_merge``), and the store keeps every finding as
  normalized.
* **Severity comes from the tool, raised only by the bundled mapping.**
  nuclei's severity is passed through; nmap-derived findings get the "info"
  baseline. The one exception is the bundled severity mapping
  (``op06d/severity_mapping.json``, loaded by ``op06d.severity_mapping`` and
  passed in as a ``SeverityMapping``): a rule names nuclei template ids and a
  condition on the extracted values, and can only RAISE a finding's
  severity, never lower it. Each rule raises at most one finding per
  host:port within one normalization. A raised finding keeps the tool's
  rating in ``evidence["source_severity"]`` and the rule's id and reason in
  ``evidence["severity_rule"]``; a rule may also set the category. The
  mapping's tag table maps further nuclei tags to a category before
  "other". The mapping's nmap rules (``apply_nmap_severity_rules``) rate a
  web service served over HTTP without TLS on its nmap port finding; they
  read the HTTP responses other tools recorded too (each plugin's
  ``http_observation``), so the run applies them once, to the whole run's
  findings, after every action has been normalized.
* **Nothing is silently dropped.** Anything that cannot be mapped - a
  malformed dict, a host reported down, an off-target nuclei hit, unparsed
  lines - becomes a ``NormalizationIssue`` carrying the raw snippet, never a
  silent drop and never a crash. A nuclei result the wrapper marked as a
  known false positive becomes a ``nuclei_known_false_positive`` issue
  holding the whole result and the reason, not a finding.
"""

from __future__ import annotations

import hashlib
import json
import re
from enum import Enum
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field

from op06d.toolplugin import active_registry

__all__ = [
    "Category",
    "Severity",
    "Asset",
    "Provenance",
    "Finding",
    "NormalizationIssue",
    "NormalizedResult",
    "SEVERITY_CONDITIONS",
    "NMAP_SEVERITY_CONDITIONS",
    "CLEARTEXT_HTTP_REMEDIATION",
    "identified_as_http",
    "tool_finding",
    "tool_issue",
    "url_scheme_port",
    "same_host_redirect",
    "redirect_target_issue",
    "for_host_name",
    "SeverityRule",
    "SeverityMapping",
    "apply_severity_mapping",
    "apply_nmap_severity_rules",
    "normalize_nmap",
    "normalize_nuclei",
    "normalize",
    "normalize_execution_result",
    "host_in_scope",
    "host_name_key",
]


class Category(str, Enum):
    OPEN_PORT = "open_port"
    SERVICE = "service"
    TECHNOLOGY = "technology"
    EXPOSURE = "exposure"
    MISCONFIGURATION = "misconfiguration"
    VULNERABILITY = "vulnerability"
    SCRIPT_OUTPUT = "script_output"
    OTHER = "other"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Asset(_Frozen):
    hostname: str | None = None
    ip: str | None = None
    port: int | None = None
    protocol: str | None = None
    scheme: str | None = None


class Provenance(_Frozen):
    engagement: str
    scanner: str
    scanner_version: str | None = None
    templates_pin: str | None = None
    raw_sha256: str | None = None
    scanned_ip: str | None = None
    observed_at: str | None = None
    target: str | None = None  # the action's target as proposed (hostname, IP or CIDR)


class Finding(_Frozen):
    finding_id: str
    source_tool: str
    category: Category
    title: str
    severity: Severity
    asset: Asset
    description: str | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)
    references: list[str] = Field(default_factory=list)
    cve: list[str] = Field(default_factory=list)
    cvss_score: float | None = None
    tags: list[str] = Field(default_factory=list)
    provenance: Provenance


class NormalizationIssue(_Frozen):
    kind: str
    detail: str
    raw: Any = None


class NormalizedResult(_Frozen):
    findings: list[Finding] = Field(default_factory=list)
    issues: list[NormalizationIssue] = Field(default_factory=list)
    provenance: Provenance


# The closed set of rule conditions: "always"; "extracted_contains" (``value``
# is one of the case-insensitive alphanumeric tokens of an extracted value);
# "extracted_has_version" (an extracted value contains a dotted version
# number, an SSH protocol prefix such as "SSH-2.0-" not counted).
SEVERITY_CONDITIONS = ("always", "extracted_contains", "extracted_has_version")

# The closed set of nmap rule conditions, each on an nmap port finding for a web
# service without TLS (``apply_nmap_severity_rules``): "cleartext_http_content"
# (http-title ran and the base URL served content or redirected to an http:// or
# relative URL); "cleartext_http_panel" (a nuclei result tagged "panel" on that
# host:port over http); "cleartext_http_unchecked" (http-title did not run).
NMAP_SEVERITY_CONDITIONS = ("cleartext_http_content", "cleartext_http_panel", "cleartext_http_unchecked")


class SeverityRule(_Frozen):
    id: str
    source_tool: str
    template_ids: tuple[str, ...] = ()
    condition: str
    value: str | None = None
    # nmap rules only: the rule applies on these ports, or on every port but these.
    ports: tuple[int, ...] = ()
    excluded_ports: tuple[int, ...] = ()
    # Path rules only (a discovered URL path): glob patterns on the path and
    # the response statuses the rule applies to.
    path_patterns: tuple[str, ...] = ()
    statuses: tuple[int, ...] = ()
    severity: Severity
    category: Category | None = None
    reason: str


class SeverityMapping(_Frozen):
    rules: tuple[SeverityRule, ...] = ()
    tag_categories: dict[str, Category] = Field(default_factory=dict)


# --- shared helpers ----------------------------------------------------------

def host_name_key(name: str | None) -> str | None:
    """A host name as names are compared: lower case, without a trailing dot;
    None for no name."""
    return (name or "").strip().lower().rstrip(".") or None


def _finding_id(source_tool: str, asset: Asset, category: Category, key: str, *, web: bool = False) -> str:
    """16 hex chars, stable across runs: no timestamp, no raw text, nothing
    that varies between two normalizations of the same logical finding.
    ``web``: a finding about what the requested host name served, so the name
    is part of it; a target given as an IP has none."""
    ident = asset.ip or asset.hostname or ""
    parts = [source_tool, ident, "" if asset.port is None else str(asset.port), category.value, key or ""]
    name = host_name_key(asset.hostname) if web else None
    if name:
        parts.append(f"host={name}")
    canonical = "\x1f".join(parts)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def _finding(
    source_tool: str, category: Category, title: str, severity: Severity, asset: Asset,
    description: str | None, evidence: dict[str, Any], references: list[str], cve: list[str],
    cvss_score: float | None, tags: list[str], provenance: Provenance, *, key: str,
    id_category: Category | None = None, web: bool = False,
) -> Finding:
    return Finding(
        finding_id=_finding_id(source_tool, asset, id_category or category, key, web=web),
        source_tool=source_tool, category=category, title=title, severity=severity,
        asset=asset, description=description or None, evidence=evidence,
        references=list(references), cve=list(cve), cvss_score=cvss_score,
        tags=list(tags), provenance=provenance,
    )


def _malformed(kind: str, detail: str, raw: object) -> NormalizationIssue:
    return NormalizationIssue(kind=kind, detail=detail, raw=raw)


def tool_finding(
    source_tool: str, category: Category, title: str, severity: Severity, asset: Asset,
    description: str | None, evidence: dict[str, Any], provenance: Provenance, *, key: str,
    tags: Sequence[str] = (), web: bool = False,
) -> Finding:
    """A finding for a plugin's normalizer, with the deterministic
    ``finding_id`` every finding gets (``key``: what identifies it on its
    asset; ``web``: it is about what the requested host name served, so the ID
    includes that name)."""
    return _finding(source_tool, category, title, severity, asset, description, evidence, [], [], None,
                    list(tags), provenance, key=key, web=web)


def tool_issue(kind: str, detail: str, raw: object = None) -> NormalizationIssue:
    """A normalization issue for a plugin's normalizer."""
    return _malformed(kind, detail, raw)


# --- nmap ---------------------------------------------------------------------

def nmap_service_confirmed(svc: dict[str, Any]) -> bool:
    """nmap identified the service from a probe response with confidence 10.
    A service recorded before method and conf were kept counts as confirmed."""
    if not svc.get("method") and svc.get("conf") is None:
        return True
    return svc.get("method") == "probed" and svc.get("conf") == 10


def nmap_service_view(
    port: object, protocol: object, svc: dict[str, Any] | None,
) -> tuple[str, list[tuple[str, str]]]:
    """An nmap port finding's title and labelled detail lines.

    The title states only what nmap confirmed: ``Open <port>/<proto> - <NAME>
    (<product> <version>)``, product and version only for a confirmed match
    (``method="probed"``, ``conf=10``). A lower-confidence probe keeps only the
    name; a port-number guess (``method="table"``) drops the name too. The
    fingerprint description (``extrainfo``) and CPEs are never in the title:
    they come from nmap's probe database, whose descriptions can themselves be
    guesses, so the detail labels them as nmap's. A service recorded without
    method and conf keeps the earlier title form, ``Open <port>/<proto> -
    <product> <version>``, without ``extrainfo``."""
    base = f"Open {port}/{protocol}"
    if not svc:
        return base, []
    name = str(svc.get("name") or "")
    shown_name = (f"ssl/{name}" if svc.get("tunnel") == "ssl" and name else name).upper()
    product = " ".join(b for b in (svc.get("product") or "", svc.get("version") or "") if b).strip()
    extra = str(svc.get("extrainfo") or "")
    cpes = [str(c) for c in svc.get("cpe") or [] if c]
    details: list[tuple[str, str]] = []
    if nmap_service_confirmed(svc):
        if not svc.get("method") and svc.get("conf") is None:
            # recorded before method and conf were kept: the earlier title, without extrainfo
            title = f"{base} - {product}" if product else base
        else:
            title = f"{base} - {shown_name}" if shown_name else base
            if product:
                title += f" ({product})"
        if product:
            details.append(("Product", product))
        if extra:
            details.append(("nmap fingerprint description", extra))
        if cpes:
            details.append(("nmap CPE (from fingerprint)", ", ".join(cpes)))
        return title, details

    conf = svc.get("conf")
    table = svc.get("method") == "table"
    how = (f"nmap {'port-number' if table else 'fingerprint'} guess"
           + (f", confidence {conf}/10" if conf is not None else ""))
    title = base if table or not shown_name else f"{base} - {shown_name}"
    guessed = [b for b in ((name if table else ""), product, extra) if b]
    if guessed:
        details.append(("Possible", f"{', '.join(guessed)} ({how})"))
    if cpes:
        details.append((f"nmap CPE ({how})", ", ".join(cpes)))
    return title, details


# Readable labels for nmap scripts whose output a client reads as-is.
_SCRIPT_LABELS = {"http-title": "HTTP title"}
NMAP_HOST_DETAILS_TITLE = "Host details (nmap)"


def nmap_script_details(scripts: object) -> list[tuple[str, str]]:
    """nmap script results as labelled detail lines: ``HTTP title: <output>``
    for http-title, ``nmap script <id>: <output>`` for any other script. A
    multi-line output is joined into one line with ``; ``; the parser has
    already clipped it."""
    details: list[tuple[str, str]] = []
    for script in scripts if isinstance(scripts, list) else []:
        if not isinstance(script, dict):
            continue
        script_id = str(script.get("id") or "")
        lines = [line.strip() for line in str(script.get("output") or "").splitlines() if line.strip()]
        details.append((_SCRIPT_LABELS.get(script_id, f"nmap script {script_id}"),
                        "; ".join(lines) or "(no output)"))
    return details


# Redirect observation: an HTTP redirect to another host is reported, never followed.

HostInScope = Callable[[str], bool]


def _redirect_host(location: str) -> str | None:
    """The host of an absolute or scheme-relative URL; None for a relative one."""
    try:
        host = urlsplit(location).hostname
    except ValueError:
        return None
    return host.rstrip(".") if host else None


def _same_host(host: str, *names: str | None) -> bool:
    return any(n and host == n.strip().lower().rstrip(".") for n in names)


def _redirect_observation(
    script: dict[str, Any], asset: Asset, provenance: Provenance, in_scope: HostInScope | None,
) -> tuple[Finding, NormalizationIssue | None] | None:
    """A finding (and, when the target host is not in scope, a limitation)
    for an http-title ``redirect_url`` that points to a different host;
    None for a same-host or relative redirect, or no redirect at all."""
    location = script.get("redirect_url")
    if script.get("id") != "http-title" or not isinstance(location, str) or not location:
        return None
    host = _redirect_host(location)
    if host is None or _same_host(host, asset.ip, asset.hostname):
        return None
    where = f"{asset.ip or asset.hostname}:{asset.port}"
    evidence = {"location": location, "redirect_host": host, "redirecting_asset": where,
                "script": "http-title", "output": script.get("output")}
    finding = _finding(
        "nmap", Category.OTHER, f"HTTP redirect to another host: {where} -> {location}",
        Severity.INFO, asset,
        f"The HTTP service at {where} answers with a redirect to {location} (host {host}). "
        "The redirect was recorded, not followed.",
        evidence, [], [], None, ["http-redirect"], provenance, key=f"http-redirect:{location}",
    )
    if in_scope is not None and in_scope(host):
        return finding, None
    return finding, redirect_target_issue(location, host, where)


def for_host_name(where: str, hostname: str | None) -> str:
    """``where`` (a URL or ``ip:port``), and the host name requested there when the
    target was a name: several names can share one address."""
    return f"{where} (host name {hostname})" if hostname else where


def redirect_target_issue(location: str, host: str, where: str,
                          hostname: str | None = None) -> NormalizationIssue:
    """The limitation for a redirect from ``where`` (``ip:port``, requested as
    ``hostname`` when given) to ``location`` on ``host``, a host outside the
    engagement scope: that site was not assessed."""
    return _malformed(
        "redirect_target_not_assessed",
        f"The site at {host} was not assessed: {for_host_name(where, hostname)} redirects to {location}, and {host} is "
        f"not in the engagement scope. If {host} belongs to the client and is covered by the "
        f"signed authorization, add it to the engagement scope to cover it.",
        {"location": location, "redirect_host": host, "redirecting_asset": where},
    )


def _same_host_redirect(
    script: dict[str, Any], asset: Asset, service: dict[str, Any] | None,
) -> NormalizationIssue | None:
    """A limitation for an http-title ``redirect_url`` that stays on the scanned
    host (relative, or the scanned IP or target hostname): the base URL answered
    with a redirect, and the checks that do not follow redirects (nuclei) saw
    only that response. ``raw["redirect"]`` is ``path`` (same scheme and port)
    or ``origin`` (another scheme or port; the report then says whether this
    run assessed that origin). nmap 7.93's http-title sets ``redirect_url``
    only when the base URL redirected, whether it followed the redirect or
    not. None for anything else."""
    location = script.get("redirect_url")
    if script.get("id") != "http-title" or not isinstance(location, str) or not location:
        return None
    svc = service or {}
    scheme = "https" if svc.get("tunnel") == "ssl" or str(svc.get("name") or "").startswith("https") else "http"
    return same_host_redirect(location, asset, scheme)


def same_host_redirect(location: str, asset: Asset, scheme: str) -> NormalizationIssue | None:
    """The ``redirect_not_followed`` limitation for a redirect from the base URL
    of ``asset`` (served over ``scheme``) to ``location``, when ``location``
    stays on the scanned host; None for a redirect to another host. Every tool
    that records a base URL's redirect without following it reports it this
    way, so the same redirect reads the same whoever saw it."""
    host = _redirect_host(location)
    if host is not None and not _same_host(host, asset.ip, asset.hostname):
        return None
    base = f"{scheme}://{asset.ip or asset.hostname}:{asset.port}/"
    raw: dict[str, Any] = {"base_url": base, "location": location,
                           "hosts": sorted({n for n in (asset.ip, asset.hostname) if n})}
    try:
        parts = urlsplit(location)
        to_scheme = (parts.scheme or scheme).lower()
        to_port = parts.port or ({"http": 80, "https": 443}.get(to_scheme) if parts.hostname else asset.port)
    except ValueError:
        return None
    if host is None or (to_scheme == scheme and to_port == asset.port):
        raw["redirect"] = "path"
        detail = (f"{base} answered with a redirect to {location}. Checks that read the base URL's "
                  "response saw only the redirect; the pages behind it were not assessed. Templates "
                  "that request their own paths were not affected.")
    else:
        raw.update(redirect="origin", scheme=to_scheme, port=to_port,
                   origin=f"{to_scheme}://{parts.netloc}")
        detail = f"{base} answered with a redirect to {location}; checks were not run past the redirect."
    return _malformed("redirect_not_followed", detail, raw)


def normalize_nmap(
    findings: object, *, provenance: Provenance, in_scope: HostInScope | None = None,
) -> tuple[list[Finding], list[NormalizationIssue]]:
    """Map one nmap ``ToolOutput.findings`` dict into ``Finding``s. Never
    raises: anything unmappable becomes a ``NormalizationIssue``.

    ``in_scope(host)`` says whether a redirect target host is in the
    engagement scope; without it every cross-host redirect target is
    reported as not assessed."""
    issues: list[NormalizationIssue] = []
    if not isinstance(findings, dict):
        issues.append(_malformed("malformed_nmap_output", "findings is not a dict", findings))
        return [], issues

    if findings.get("status") == "error":
        err = findings.get("error") if isinstance(findings.get("error"), dict) else {}
        issues.append(_malformed(
            str(err.get("code") or "nmap_error"),
            str(err.get("message") or "nmap reported an error"),
            err or findings,
        ))

    hosts = findings.get("hosts")
    if not isinstance(hosts, list):
        if "hosts" in findings:
            issues.append(_malformed("malformed_nmap_hosts", "'hosts' is not a list", findings.get("hosts")))
        hosts = []

    target_hostname = findings.get("target_hostname")
    out: list[Finding] = []
    for host in hosts:
        if not isinstance(host, dict):
            issues.append(_malformed("malformed_nmap_host", "a host entry is not a dict", host))
            continue
        if host.get("status") != "up":
            issues.append(_malformed("nmap_host_down", f"host status={host.get('status')!r}", host))
            continue

        ip = next(
            (a.get("address") for a in host.get("addresses", []) or []
             if isinstance(a, dict) and a.get("type") == "ipv4"),
            None,
        )

        for port in host.get("ports", []) or []:
            if not isinstance(port, dict):
                issues.append(_malformed("malformed_nmap_port", "a port entry is not a dict", port))
                continue
            scripts: list[dict[str, Any]] = []
            for script in port.get("scripts", []) or []:
                if isinstance(script, dict):
                    scripts.append(script)
                else:
                    issues.append(_malformed("malformed_nmap_script", "a script entry is not a dict", script))
            svc = port.get("service") if isinstance(port.get("service"), dict) else None
            port_asset = Asset(hostname=target_hostname, ip=ip, port=port.get("port"),
                                protocol=port.get("protocol"), scheme=None)
            if port.get("state") == "open":
                confirmed_product = bool(svc and svc.get("product") and nmap_service_confirmed(svc))
                category = Category.SERVICE if confirmed_product else Category.OPEN_PORT
                title, _ = nmap_service_view(port.get("port"), port.get("protocol"), svc)
                evidence: dict[str, Any] = {"reason": port.get("reason")}
                if svc:
                    evidence["service"] = svc
                if scripts:
                    # Script output is detail on the port it ran against, never a finding of its own.
                    evidence["scripts"] = scripts
                # The ID keys on the asset, port and protocol only: not on the title
                # or the fingerprint, which can differ between two scans of one port.
                out.append(_finding(
                    "nmap", category, title, Severity.INFO, port_asset,
                    None, evidence, [], [], None, [], provenance,
                    key=f"open {port.get('port')}/{port.get('protocol')}", id_category=Category.OPEN_PORT,
                ))
            elif scripts:
                where = f"{ip or target_hostname or 'unknown host'}:{port.get('port')}/{port.get('protocol')}"
                issues.append(_malformed(
                    "nmap_script_without_open_port",
                    f"nmap script output for {where} (port state {port.get('state')!r}) has no open-port "
                    "finding to attach to: " + "; ".join(
                        f"{label}: {value}" for label, value in nmap_script_details(scripts)),
                    {"port": port.get("port"), "protocol": port.get("protocol"),
                     "state": port.get("state"), "scripts": scripts},
                ))
            for script in scripts:
                redirect = _redirect_observation(script, port_asset, provenance, in_scope)
                if redirect is None:
                    same_host = _same_host_redirect(script, port_asset, svc)
                    if same_host is not None:
                        issues.append(same_host)
                    continue
                out.append(redirect[0])
                if redirect[1] is not None:
                    issues.append(redirect[1])

        host_asset = Asset(hostname=target_hostname, ip=ip, port=None, protocol=None, scheme=None)
        host_scripts: list[dict[str, Any]] = []
        for script in host.get("host_scripts", []) or []:
            if isinstance(script, dict):
                host_scripts.append(script)
            else:
                issues.append(_malformed("malformed_nmap_host_script", "a host_script entry is not a dict", script))
        if host_scripts:
            # One finding per host for all its host scripts, keyed on the host only.
            out.append(_finding(
                "nmap", Category.SCRIPT_OUTPUT, NMAP_HOST_DETAILS_TITLE, Severity.INFO, host_asset,
                None, {"scripts": host_scripts}, [], [], None, [], provenance, key="host details",
            ))

    for warning in findings.get("warnings") or []:
        issues.append(_malformed("nmap_warning", str(warning), warning))

    if findings.get("degraded"):
        # A reduced-fidelity scan (e.g. OS detection skipped running
        # unprivileged) must not be invisible just because status stayed
        # "ok" - this is what turns it into the report's Limitations section.
        issues.append(_malformed(
            "nmap_degraded",
            str(findings.get("degraded_reason") or "scan ran in a reduced/degraded mode"),
            findings.get("degraded_capabilities"),
        ))

    return out, issues


# --- nuclei -------------------------------------------------------------------

def _nuclei_category(tags: set[str], tag_categories: dict[str, Category] | None = None) -> Category:
    if tags & {"cve", "kev", "vuln"}:
        return Category.VULNERABILITY
    if "exposure" in tags:
        return Category.EXPOSURE
    if tags & {"misconfig", "config"}:
        return Category.MISCONFIGURATION
    if "tech" in tags:
        return Category.TECHNOLOGY
    for tag in sorted(tags):
        if tag_categories and tag in tag_categories:
            return tag_categories[tag]
    return Category.OTHER


def _nuclei_severity(value: object, issues: list[NormalizationIssue]) -> Severity:
    if isinstance(value, str):
        try:
            return Severity(value.strip().lower())
        except ValueError:
            pass
    issues.append(_malformed(
        "nuclei_unknown_severity", f"unrecognized severity {value!r}; defaulted to info", value,
    ))
    return Severity.INFO


def _nuclei_scheme_port(matched_at: object) -> tuple[str | None, int | None]:
    if not isinstance(matched_at, str) or not matched_at:
        return None, None
    try:
        if "://" not in matched_at:  # a network template's "host:port"
            return None, urlsplit("//" + matched_at).port
        parts = urlsplit(matched_at)
        return parts.scheme or None, parts.port
    except ValueError:
        return None, None


def url_scheme_port(url: object) -> tuple[str | None, int | None]:
    """``(scheme, port)`` of a result URL; the port defaults to the scheme's
    (80 for http, 443 for https) when the URL names none."""
    scheme, port = _nuclei_scheme_port(url)
    return scheme, port if port is not None else _DEFAULT_PORTS.get(scheme or "")


def _cve_list(value: object) -> list[str]:
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    if isinstance(value, str):
        return [part.strip() for part in value.split(",") if part.strip()]
    return []


def _nuclei_web(result_type: object, matched_at: object) -> bool:
    """A nuclei result about what the requested host name served: type http or
    headless, or, for a result without a type, matched at an http(s) URL."""
    kind = result_type.strip().lower() if isinstance(result_type, str) else ""
    if kind:
        return kind in ("http", "headless")
    return (_nuclei_scheme_port(matched_at)[0] or "").lower() in ("http", "https")


_MATCHER_TITLE_CHARS = 80


def nuclei_key(template_id: object, matcher_name: object, name: str = "") -> str:
    """What identifies a nuclei finding on its asset: the template id (``name``
    for a result without one) and, when a named matcher matched, its name. The
    matched path and the extracted values are not part of it: some templates
    request random paths, and versions change between runs."""
    base = str(template_id or "") or name
    return f"{base}:{matcher_name}" if matcher_name else base


def _nuclei_title(name: str, matcher_name: object) -> str:
    """``name``, and which matcher matched: one line of printable text, cut when long."""
    matcher = " ".join("".join(c if c.isprintable() else " " for c in str(matcher_name or "")).split())
    if len(matcher) > _MATCHER_TITLE_CHARS:
        matcher = matcher[:_MATCHER_TITLE_CHARS - 3] + "..."
    return f"{name}: {matcher}" if matcher else name


def _nuclei_finding(
    f: dict[str, Any], hostname: str | None, provenance: Provenance, issues: list[NormalizationIssue],
    tag_categories: dict[str, Category] | None = None,
) -> Finding:
    tags = {str(t).strip().lower() for t in (f.get("tags") or []) if str(t).strip()}
    category = _nuclei_category(tags, tag_categories)
    severity = _nuclei_severity(f.get("severity"), issues)
    scheme, port = url_scheme_port(f.get("matched_at"))
    asset = Asset(hostname=hostname, ip=f.get("ip") or None, port=port,
                  protocol="tcp" if port else None, scheme=scheme)
    template_id = f.get("template_id") or ""
    name = f.get("name") or template_id or "nuclei finding"
    matcher = f.get("matcher_name") or None
    evidence = {
        "matched_at": f.get("matched_at"),
        "matcher_name": matcher,
        "extracted": list(f.get("extracted") or []),
        "template_id": template_id,
    }
    return _finding(
        "nuclei", category, _nuclei_title(name, matcher), severity, asset, f.get("description"), evidence,
        list(f.get("references") or []), _cve_list(f.get("cve")), f.get("cvss_score"),
        sorted(tags), provenance, key=nuclei_key(template_id, matcher, name),
        web=_nuclei_web(f.get("type"), f.get("matched_at")),
    )


_SEVERITY_RANK = {s: i for i, s in enumerate(Severity)}


def _union(lists: Sequence[list[Any]]) -> list[Any]:
    """Every distinct value, in the order first seen."""
    out: list[Any] = []
    for values in lists:
        out += [v for v in values if v not in out]
    return out


def _combine_same_id(findings: Sequence[Finding]) -> list[Finding]:
    """One finding per ``finding_id``. Results that share one (the same
    template, matcher, port and, for web results, host name) become one
    finding: ``matched_at`` is the first URL in sorted order and
    ``also_matched_at`` lists the others, ``extracted`` holds every distinct
    value, and severity and CVSS score are the highest. The content does not
    depend on the order of the results. A finding of its own is unchanged."""
    groups: dict[str, list[Finding]] = {}
    for f in findings:
        groups.setdefault(f.finding_id, []).append(f)
    out = []
    for group in groups.values():
        if len(group) == 1:
            out.append(group[0])
            continue
        group.sort(key=lambda f: (str(f.evidence["matched_at"] or ""),
                                  json.dumps(f.model_dump(mode="json"), sort_keys=True, default=repr)))
        first = group[0]
        urls = _union([[f.evidence["matched_at"]] for f in group if f.evidence["matched_at"]])
        evidence = {**first.evidence, "matched_at": urls[0] if urls else first.evidence["matched_at"],
                    "extracted": _union([f.evidence["extracted"] for f in group])}
        if len(urls) > 1:
            evidence["also_matched_at"] = urls[1:]
        scores = [f.cvss_score for f in group if f.cvss_score is not None]
        out.append(first.model_copy(update={
            "severity": max((f.severity for f in group), key=_SEVERITY_RANK.__getitem__),
            "evidence": evidence,
            "references": _union([f.references for f in group]),
            "cve": _union([f.cve for f in group]),
            "cvss_score": max(scores) if scores else None,
            "tags": sorted(_union([f.tags for f in group])),
        }))
    return out


_DEFAULT_PORTS = {"http": 80, "https": 443}
_SSH_PROTOCOL_PREFIX_RE = re.compile(r"^\s*SSH-\d+(?:\.\d+)*-", re.IGNORECASE)
_VERSION_RE = re.compile(r"\d+(?:\.\d+)+")


def _rule_matches(rule: SeverityRule, extracted: list[Any]) -> bool:
    values = [str(v) for v in extracted]
    if rule.condition == "always":
        return True
    if rule.condition == "extracted_contains":
        token = (rule.value or "").lower()
        return any(token in re.findall(r"[a-z0-9]+", v.lower()) for v in values)
    if rule.condition == "extracted_has_version":
        return any(_VERSION_RE.search(_SSH_PROTOCOL_PREFIX_RE.sub("", v)) for v in values)
    return False


def apply_severity_mapping(findings: list[Finding], mapping: SeverityMapping) -> list[Finding]:
    """Raise the severity of the findings a rule matches; every other finding
    is returned unchanged, in the same order. Raise-only: a rule applies only
    when its severity is above the tool's. Each rule raises at most one
    finding per host:port (an http/https URL without a port counts as port
    80/443); when several qualify, the one whose template comes first in the
    rule's ``template_ids``, then the lowest ``finding_id``, is raised and the
    rest keep the tool's severity. A raised finding records the tool's
    severity in ``evidence["source_severity"]`` and the rule's id and reason
    in ``evidence["severity_rule"]``; a rule's category replaces the
    finding's, which changes its ``finding_id`` deterministically."""
    by_template: dict[tuple[str, str], tuple[SeverityRule, int]] = {}
    for rule in mapping.rules:
        for rank, template_id in enumerate(rule.template_ids):
            by_template.setdefault((rule.source_tool, template_id), (rule, rank))

    chosen: dict[tuple[str, str, int | None], tuple[tuple[int, str], int, SeverityRule]] = {}
    for index, f in enumerate(findings):
        hit = by_template.get((f.source_tool, str(f.evidence.get("template_id") or "")))
        if hit is None:
            continue
        rule, rank = hit
        if _SEVERITY_RANK[rule.severity] <= _SEVERITY_RANK[f.severity]:
            continue
        if not _rule_matches(rule, list(f.evidence.get("extracted") or [])):
            continue
        port = f.asset.port if f.asset.port is not None else _DEFAULT_PORTS.get(f.asset.scheme or "")
        where = (rule.id, f.asset.ip or f.asset.hostname or "", port)
        order = (rank, f.finding_id)
        if where not in chosen or order < chosen[where][0]:
            chosen[where] = (order, index, rule)

    out = list(findings)
    for _, index, rule in chosen.values():
        f = out[index]
        category = rule.category or f.category
        evidence = {**f.evidence, "source_severity": f.severity.value,
                    "severity_rule": {"id": rule.id, "reason": rule.reason}}
        key = nuclei_key(f.evidence.get("template_id"), f.evidence.get("matcher_name"))
        # The new category changes the ID; whether it holds the host name does not change.
        web = f.finding_id == _finding_id(f.source_tool, f.asset, f.category, key, web=True)
        out[index] = f.model_copy(update={
            "severity": rule.severity, "category": category, "evidence": evidence,
            "finding_id": _finding_id(f.source_tool, f.asset, category, key, web=web),
        })
    return out


# --- run-level nmap rules: web services served over HTTP without TLS -----------

CLEARTEXT_HTTP_REMEDIATION = ("Serve this service only over HTTPS, or redirect HTTP to HTTPS; "
                              "if it is not needed, disable it.")
HTTPS_OFFERED = "Also served over HTTPS; HTTP should redirect to it."
HTTPS_NOT_FOUND = "No HTTPS endpoint was found on this host."


def identified_as_http(tool: str) -> str:
    """The detail line of a port finding rated because ``tool``, not nmap, saw HTTP on it."""
    return f"identified as HTTP by {tool}; nmap's service guess differs"


NUCLEI_IDENTIFIED = identified_as_http("nuclei")


def _ssl_service(svc: dict[str, Any]) -> bool:
    return svc.get("tunnel") == "ssl" or str(svc.get("name") or "").lower().startswith("https")


def _nmap_http_service(svc: dict[str, Any]) -> bool:
    return str(svc.get("name") or "").lower().startswith("http") and not _ssl_service(svc)


def _same_asset_host(a: Asset, b: Asset) -> bool:
    if a.ip and b.ip:
        return a.ip == b.ip
    return bool(a.hostname and b.hostname
                and a.hostname.strip().lower().rstrip(".") == b.hostname.strip().lower().rstrip("."))


def _nmap_port_finding(f: Finding) -> bool:
    return (f.source_tool == "nmap" and f.asset.port is not None and f.title.startswith("Open ")
            and (f.asset.protocol or "tcp") == "tcp")


def _http_title(evidence: dict[str, Any]) -> dict[str, Any] | None:
    scripts = evidence.get("scripts")
    return next((s for s in scripts if isinstance(s, dict) and s.get("id") == "http-title"), None) \
        if isinstance(scripts, list) else None


def _redirect_scheme(location: str) -> str:
    try:
        return (urlsplit(location).scheme or "http").lower()
    except ValueError:
        return "http"


# One HTTP observation of the run: the finding, its tool's order, and what it saw
# (``op06d.toolplugin.HttpObservation``).
_Observation = tuple[Finding, int, Mapping[str, Any]]


def _observed(view_location: str | None, status: object) -> str:
    if isinstance(status, int) and 300 <= status < 400 and view_location:
        return "redirects_to_https" if _redirect_scheme(view_location) == "https" else "content"
    return "content"


def _cleartext_http_view(
    f: Finding, observations: list[_Observation], port_findings: list[Finding],
) -> dict[str, Any] | None:
    """What the run saw of one nmap port finding's web service without TLS;
    None when it is not one (TLS, or neither nmap nor another tool saw HTTP).

    Redirect behaviour comes from nmap's http-title when it ran, else from a
    tool that recorded the base URL's HTTP status (and Location); with
    neither it was not checked."""
    svc = f.evidence.get("service") if isinstance(f.evidence.get("service"), dict) else {}
    if _ssl_service(svc):
        return None
    same = [(h, order, o) for h, order, o in observations
            if o.get("port") == f.asset.port and _same_asset_host(h.asset, f.asset)]
    hits = sorted((x for x in same if x[2].get("scheme") == "http"), key=lambda x: (x[1], x[0].finding_id))
    by_nmap = _nmap_http_service(svc)
    if not by_nmap and not hits:
        return None
    title = _http_title(f.evidence)
    location = title.get("redirect_url") if title else None
    location = location if isinstance(location, str) and location else None
    # Several host names can answer on one port: one that serves content over HTTP decides.
    statuses = [o for _, _, o in hits if isinstance(o.get("status"), int)]
    answered = next((o for o in statuses if _observed(o.get("location"), o["status"]) == "content"),
                    statuses[0] if statuses else None)
    if title is not None:
        observed = "redirects_to_https" if location and _redirect_scheme(location) == "https" else "content"
        checked_by = "nmap"
    elif answered is not None:
        loc = answered.get("location")
        location = loc if isinstance(loc, str) and loc and 300 <= answered["status"] < 400 else None
        observed = _observed(location, answered["status"])
        checked_by = next(h.source_tool for h, _, o in hits if o is answered)
    else:
        observed, checked_by = "not_checked", None
    https_elsewhere = any(
        p is not f and p.asset.port != f.asset.port and _same_asset_host(p.asset, f.asset)
        and isinstance(p.evidence.get("service"), dict) and _ssl_service(p.evidence["service"])
        for p in port_findings) or any(
        o.get("scheme") == "https" and o.get("port") != f.asset.port and _same_asset_host(h.asset, f.asset)
        for h, _, o in observations)
    panels = [h for h, _, o in hits if o.get("panel")]
    view: dict[str, Any] = {
        "identified_by": "nmap" if by_nmap else hits[0][0].source_tool,
        "observed": observed,
        "redirect_url": location,
        "panels": [{"template_id": h.evidence.get("template_id"), "matched_at": h.evidence.get("matched_at")}
                   for h in panels],
        "https_available": https_elsewhere or observed == "redirects_to_https",
    }
    if checked_by not in (None, "nmap"):
        view["checked_by"] = checked_by
    return view


def _cleartext_http_description(f: Finding, view: dict[str, Any]) -> str:
    base = f"http://{f.asset.ip or f.asset.hostname}:{f.asset.port}/"
    observed, location = view["observed"], view["redirect_url"]
    if observed == "content":
        text = (f"{base} serves content over HTTP without TLS (its base URL redirects to {location}, "
                "which is still served over HTTP)." if location else
                f"{base} serves content over HTTP without TLS.")
    elif observed == "redirects_to_https":
        text = f"{base} redirects its base URL to {location}."
    elif view["identified_by"] != "nmap":
        text = (f"{base} answers over HTTP without TLS. Redirect behaviour not checked: nmap's http-title "
                "did not run because nmap did not identify the service as HTTP.")
    else:
        text = (f"{base} answers over HTTP without TLS. Redirect behaviour not checked: there is no "
                "http-title result for this port.")
    if view["panels"]:
        text += " nuclei found a panel served over HTTP: " + ", ".join(
            f"{p['template_id']} at {p['matched_at']}" for p in view["panels"]) + "."
    if f.asset.port != 80 and observed != "redirects_to_https":
        text += " Confirm with the owner whether the service is in use."
    return f"{text} {HTTPS_OFFERED if view['https_available'] else HTTPS_NOT_FOUND}"


def _nmap_rule_applies(rule: SeverityRule, port: int, view: dict[str, Any]) -> bool:
    if rule.ports and port not in rule.ports:
        return False
    if port in rule.excluded_ports:
        return False
    if rule.condition == "cleartext_http_content":
        return view["observed"] == "content"
    if rule.condition == "cleartext_http_panel":
        return bool(view["panels"])
    if rule.condition == "cleartext_http_unchecked":
        return view["observed"] == "not_checked"
    return False


def apply_nmap_severity_rules(findings: Sequence[Finding], mapping: SeverityMapping) -> list[Finding]:
    """Apply the mapping's nmap rules to a whole run's findings, every tool's
    together; every other finding is returned unchanged, in the same order.
    The result depends only on the set of findings, not their order.

    A rule applies to an nmap port finding (tcp) for a web service without
    TLS: nmap named the service ``http*`` (not ``https*``, tunnel not ssl), or
    another tool's finding on the same host:port shows an HTTP response with
    scheme http (its plugin's ``http_observation``, such as nuclei's matched
    URL) and nmap did not see TLS. Of the rules whose condition and ports match, the highest
    severity wins (the first in the file on a tie). Raise-only: when the
    finding's severity is above the rule's, it is left unchanged. The finding
    keeps its ``finding_id``; it takes the rule's severity and category, a
    description that says what the run saw and whether the host offers HTTPS,
    ``source_severity`` and ``severity_rule`` as the nuclei rules record them,
    and ``cleartext_http`` (how it was identified, what was observed, the
    HTTPS sentence and the remediation)."""
    rules = [r for r in mapping.rules if r.source_tool == "nmap"]
    if not rules:
        return list(findings)
    registry = active_registry()
    observations: list[_Observation] = []
    for f in findings:
        plugin = registry.get(f.source_tool)
        if plugin is None or plugin.http_observation is None:
            continue
        try:
            seen = plugin.http_observation(f)
        except Exception:
            seen = None
        if seen and seen.get("scheme") in ("http", "https") and isinstance(seen.get("port"), int):
            observations.append((f, plugin.plan_order, seen))
    port_findings = [f for f in findings if _nmap_port_finding(f)]

    out = list(findings)
    for index, f in enumerate(out):
        if not _nmap_port_finding(f):
            continue
        view = _cleartext_http_view(f, observations, port_findings)
        if view is None:
            continue
        matching = [r for r in rules if _nmap_rule_applies(r, f.asset.port, view)]
        if not matching:
            continue
        rule = max(matching, key=lambda r: (_SEVERITY_RANK[r.severity], -rules.index(r)))
        if _SEVERITY_RANK[rule.severity] < _SEVERITY_RANK[f.severity]:
            continue
        https = HTTPS_OFFERED if view["https_available"] else HTTPS_NOT_FOUND
        evidence = {**f.evidence, "source_severity": f.severity.value,
                    "severity_rule": {"id": rule.id, "reason": rule.reason},
                    "cleartext_http": {**view, "https": https, "remediation": CLEARTEXT_HTTP_REMEDIATION}}
        out[index] = f.model_copy(update={
            "severity": rule.severity, "category": rule.category or f.category,
            "description": _cleartext_http_description(f, view), "evidence": evidence,
        })
    return out


def normalize_nuclei(
    findings: object, *, provenance: Provenance, severity_mapping: SeverityMapping | None = None,
) -> tuple[list[Finding], list[NormalizationIssue]]:
    """Map one nuclei ``ToolOutput.findings`` dict into ``Finding``s. Never
    raises: anything unmappable becomes a ``NormalizationIssue``. Off-target
    hits are never emitted as findings (the wrapper already excludes them
    from ``findings``); their presence is reported as an issue instead.
    ``severity_mapping`` adds its tag table to the category mapping and
    applies its rules (``apply_severity_mapping``); without it, severity and
    category are the tool's own. Every returned ``finding_id`` is unique
    (``_combine_same_id``)."""
    issues: list[NormalizationIssue] = []
    if not isinstance(findings, dict):
        issues.append(_malformed("malformed_nuclei_output", "findings is not a dict", findings))
        return [], issues

    if findings.get("status") == "error":
        err = findings.get("error") if isinstance(findings.get("error"), dict) else {}
        code = str(err.get("code") or "nuclei_error")
        raw = findings.get("off_target_hosts") if code == "off_target_activity" else (err or findings)
        issues.append(_malformed(code, str(err.get("message") or "nuclei reported an error"), raw))

    summary = findings.get("summary") if isinstance(findings.get("summary"), dict) else {}
    unparsed = summary.get("unparsed_lines")
    if isinstance(unparsed, int) and unparsed > 0:
        issues.append(_malformed("nuclei_unparsed_lines", f"{unparsed} unparsed output line(s)", None))

    if findings.get("coverage_warning"):
        # The wrapper sets this when nuclei loaded no templates or the count could
        # not be read. Without this issue such a scan reads as a clean one.
        issues.append(_coverage_issue(findings, summary, provenance))

    raw_findings = findings.get("findings")
    if not isinstance(raw_findings, list):
        if "findings" in findings:
            issues.append(_malformed("malformed_nuclei_findings", "'findings' is not a list", raw_findings))
        raw_findings = []

    hostname = findings.get("target_hostname")
    out: list[Finding] = []
    for f in raw_findings:
        if not isinstance(f, dict):
            issues.append(_malformed("malformed_nuclei_finding", "a finding entry is not a dict", f))
            continue
        suppressed = f.get("suppressed")
        if isinstance(suppressed, dict):
            issues.append(_suppressed_issue(f, suppressed, hostname))
            continue
        out.append(_nuclei_finding(f, hostname, provenance, issues,
                                   severity_mapping.tag_categories if severity_mapping else None))

    out = _combine_same_id(out)
    if severity_mapping is not None:
        out = apply_severity_mapping(out, severity_mapping)
    return out, issues


def _suppressed_issue(f: dict[str, Any], suppressed: dict, hostname: str | None) -> NormalizationIssue:
    """A result the wrapper matched against the false-positive list: kept
    whole in ``raw``, marked suppressed with the list entry's reason."""
    template_id = str(f.get("template_id") or "")
    matcher = str(f.get("matcher_name") or "")
    reason = str(suppressed.get("reason") or "")
    target = str(hostname or f.get("host") or f.get("matched_at") or "the target")
    matched_at = f.get("matched_at")
    bare = {target, f"http://{target}", f"https://{target}"}
    where = f"{target} ({matched_at})" if matched_at and str(matched_at).rstrip("/") not in bare else target
    return _malformed(
        "nuclei_known_false_positive",
        f"{template_id} matched {matcher} on {where}; not reported as a finding "
        f"(known false positive: {reason}).",
        {"suppressed": True, "reason": reason, "template_id": template_id, "matcher_name": matcher,
         "target": target, "result": {k: v for k, v in f.items() if k != "suppressed"}},
    )


# --- dispatch -------------------------------------------------------------

def _coverage_issue(findings: dict, summary: dict, provenance: Provenance) -> NormalizationIssue:
    loaded = summary.get("templates_loaded")
    loaded = loaded if isinstance(loaded, int) and not isinstance(loaded, bool) else None
    hostname = findings.get("target_hostname")
    name = str(hostname or provenance.target or provenance.scanned_ip or "the target")
    ip = provenance.scanned_ip
    where = f"{name} ({ip})" if ip and ip != name else name
    if loaded is None:
        detail = (f"nuclei on {where}: the number of templates loaded could not be read, so it is "
                  "not known what this scan checked. \"No findings\" from this action does not "
                  "mean the target is clean.")
    else:
        detail = (f"nuclei on {where} loaded {loaded} template{'' if loaded == 1 else 's'}. "
                  "\"No findings\" from this action does not mean the target is clean.")
    return _malformed("nuclei_low_template_coverage", detail, {
        "target": name, "scanned_ip": ip, "templates_loaded": loaded,
        "coverage_warning": str(findings.get("coverage_warning")),
    })


def normalize(
    tool: str, findings: object, *, provenance: Provenance, in_scope: HostInScope | None = None,
    severity_mapping: SeverityMapping | None = None,
) -> NormalizedResult:
    """Dispatch on ``tool`` to its plugin's normalizer (``op06d.registry``). An
    unknown tool is reported as an issue, never a crash - the same "never
    silently drop" guarantee as everything else here. ``in_scope`` and
    ``severity_mapping`` go to the normalizer, which uses what it needs."""
    plugin = active_registry().get(tool)
    if plugin is None:
        return NormalizedResult(
            findings=[],
            issues=[_malformed("unknown_tool", f"no normalizer for tool {tool!r}", findings)],
            provenance=provenance,
        )
    found, issues = plugin.normalize(findings, provenance=provenance, in_scope=in_scope,
                                     severity_mapping=severity_mapping)
    return NormalizedResult(findings=found, issues=issues, provenance=provenance)


def host_in_scope(scope: object) -> HostInScope:
    """``in_scope`` for ``normalize``, from the engagement's ``Scope``: True
    when ``op06d.scope.evaluate_scope`` allows the host or would allow it
    after resolution. Pure: nothing is resolved or contacted."""
    from op06d.scope import evaluate_scope

    def check(host: str) -> bool:
        decision = evaluate_scope(host, scope)
        return decision.allowed or decision.needs_resolution

    return check


# The tag (and ``evidence["partial"]``) on every finding of a remote scan stopped before it finished.
PARTIAL_TAG = "partial"


def normalize_execution_result(
    result: object, *, engagement: str, severity_mapping: SeverityMapping | None,
    observed_at: str | None = None, scope: object | None = None,
) -> NormalizedResult:
    """Convenience: build a ``NormalizedResult`` straight from a
    ``op06d.tools.ExecutionResult`` (the gated toolbox produces these). Takes
    ``result`` as ``object`` rather than importing ``ExecutionResult`` by
    name to keep this module's import surface minimal; any object with the
    same shape (duck-typed) works, which is what the tests exercise.

    ``severity_mapping`` is required so every caller decides: a run passes
    the bundled mapping (``op06d.severity_mapping.load_severity_mapping``);
    ``None`` keeps the tools' own severities and categories."""
    from op06d.sanitize import sha256_of

    tool = getattr(getattr(result, "action", None), "tool", None)
    tool = tool if isinstance(tool, str) else "unknown"

    findings_obj = getattr(result, "findings", None)
    findings_dict = findings_obj if isinstance(findings_obj, dict) else None
    scanner_version = findings_dict.get("version") if findings_dict else None
    templates_pin = findings_dict.get("templates_pin") if findings_dict else None

    raw_output = getattr(result, "raw_output", None)
    raw_sha256 = sha256_of(raw_output) if raw_output is not None else None

    decision = getattr(result, "decision", None)
    resolved_ips = getattr(decision, "resolved_ips", ()) or ()
    scanned_ip = resolved_ips[0] if resolved_ips else None

    target = getattr(getattr(result, "action", None), "target", None)
    provenance = Provenance(
        engagement=engagement, scanner=tool, scanner_version=scanner_version,
        templates_pin=templates_pin, raw_sha256=raw_sha256, scanned_ip=scanned_ip,
        observed_at=observed_at, target=target if isinstance(target, str) else None,
    )

    if not getattr(result, "executed", False):
        reason = getattr(decision, "reason", None) or "action was not executed"
        return NormalizedResult(
            findings=[], issues=[_malformed("not_executed", str(reason), None)], provenance=provenance,
        )

    normalized = normalize(tool, findings_dict if findings_dict is not None else {}, provenance=provenance,
                           in_scope=host_in_scope(scope) if scope is not None else None,
                           severity_mapping=severity_mapping)
    if findings_dict is not None and findings_dict.get("partial") is True:
        # A long-running remote tool stopped before it finished keeps what it had read
        # (op06d.remote): every finding from it says so, whatever its normalizer wrote.
        normalized = normalized.model_copy(update={"findings": [
            f.model_copy(update={"tags": f.tags if PARTIAL_TAG in f.tags else [*f.tags, PARTIAL_TAG],
                                 "evidence": {**f.evidence, "partial": True}})
            for f in normalized.findings]})
    plugin = active_registry().get(tool)
    notes = findings_dict.get("limitations") if findings_dict is not None else None
    if plugin is not None and plugin.long_running is not None and isinstance(notes, list):
        # What op06d.remote itself records about the scan (results past the caps, a stop
        # the service did not confirm), as Limitations entries next to the normalizer's.
        normalized = normalized.model_copy(update={"issues": [*normalized.issues, *(
            tool_issue(n["kind"], n["detail"], {"task_id": (findings_dict.get("remote_task") or {}).get("task_id")})
            for n in notes if isinstance(n, dict) and isinstance(n.get("kind"), str)
            and isinstance(n.get("detail"), str))]})
    kind = plugin.stderr_issue_kind if plugin is not None else None
    stderr = raw_output.get("stderr") if kind and isinstance(raw_output, dict) else None
    if isinstance(stderr, str):
        # A failed run's stderr travels in the raw output, which the planner
        # never sees, and is kept with the plugin's failure issue as evidence.
        normalized = normalized.model_copy(update={"issues": [
            i.model_copy(update={"raw": {**i.raw, "stderr": stderr}})
            if i.kind == kind and isinstance(i.raw, dict) else i
            for i in normalized.issues]})
    return normalized
