"""nuclei tool wrapper.

A ``Tool`` for ``GatedToolbox``. Construct it only through
``op06d.tools.default_tools`` (nothing else imports this module). By the time
``run`` is called the action has passed validate -> Gate.check -> approval.

Carried over from the nmap wrapper (each tested): argv with ``shell=False``; a parameter
allow-list whose members cannot carry a host or URL; the rate limit derived from
``intensity.max_rps`` and always passed; risk derived from the template
selection; secrets redacted before they reach the audit log; errors returned as
structured results, never raised.

What it scans: the toolbox passes the HTTP(S) services httpx confirmed in this
run for the pinned address and the requested host name (``http_services``, from
``optional_http_services_from_run``); they are never a parameter. ``_passes``
turns them into at most three nuclei processes, one after another, so
``max_rps`` holds for the whole action:

* ``web``: HTTP templates (``-pt http``) on every confirmed service, as
  ``scheme://<pinned ip>:<port>``, in one process.
* ``network``: every other template type (``-ept http,headless``) on the bare
  address. nuclei aims a network or JavaScript template at its own port (21,
  22, ...) only for a target without a port: given ``http://ip:5000`` it sends
  the template to 5000, and given ``http://ip:80`` a network template to 80. A
  bare address cannot join the ``web`` process, because nuclei would then also
  send the HTTP templates to 80 or 443.
* ``tls``: SSL templates (``-pt ssl``) on the confirmed https services on
  other ports than 443, which is where the bare address sends them.

An HTTP template that names a port of its own (``op06d.nuclei_port_audit``,
bundled as ``nuclei_fixed_port_templates.json``) is excluded unless all its
ports are confirmed. Without confirmed services nuclei gets the bare address in
one process and tries 80 and 443, and the coverage facts say so.

Explicit port: the planner may set ``port`` (a strict int, 1-65535) and
``scheme`` (the fixed enum ``http``/``https``); either one replaces the
confirmed services. Neither can hold a host string, so the request's host is
always exactly the gate-approved target - ``_target_url`` builds
``scheme://target[:port]`` from the approved target, never from anything the
planner supplies.

The three nuclei-specific controls:

1. No arbitrary templates. The planner chooses templates only by curated
   *severity*, *tag* (a fixed vocabulary) or, if the operator configured a
   curated manifest, *template id*. No parameter can hold a path or a URL, and
   the only ``-t`` is the operator's pinned template directory. A custom
   template could request any URL or carry out-of-band payloads, routing around
   the gate's target check; workflows (``-w``), template URLs and custom headers
   or variables are therefore unreachable.
2. Out-of-band detection is OFF by default (``-no-interactsh``): by default
   nuclei sends callback data about the client's systems to a public interactsh
   server. A self-hosted server may be set in the engagement
   (``interactsh_server``); public servers are refused in the engagement schema
   and again here.
3. Redirects are never followed (``-disable-redirects``). As a second layer,
   any result whose host is not the approved target, and any web result on a
   port that was not scanned, is removed from the findings and reported as
   ``off_target_activity``.

Reproducibility: templates come from the pinned ``template_dir`` and are
never updated by the tool (``-disable-update-check``); an optional
``templates_pin`` label is recorded in every result.

Ambient config / HOME: nuclei reads ``~/.config/nuclei/config.yaml``
(and ``~/.config/nuclei/.nuclei-ignore``) by default. A stray or hostile home
config is a real problem for the controls above: a conflicting
``follow-redirects: true`` makes nuclei fatal (``[FTL] both follow redirects
and disable redirects specified``) on every single scan - fail-closed only by
accident - while a NON-conflicting setting (an injected ``header:``, nothing
in ``build_argv`` conflicts with it) would silently take effect, and a
hostile ``.nuclei-ignore`` could silently drop templates (a template-coverage
blind spot). Confirmed live in the lab (RUNBOOK Step 11): a wrapper-owned
``-config`` is always passed now (an empty file when the operator did not
configure one - lab run C, clean), and ``run`` executes nuclei with ``HOME``
and ``XDG_CONFIG_HOME`` pointed at a fresh, per-run, auto-cleaned-up temporary
directory instead of the real one (lab run E confirmed scrubbing the
environment, not ignoring a hostile ``HTTP_PROXY``, is what actually matters -
nuclei does not honor a proxy env var on its own). The environment is built by
``op06d.tools.tool_environment`` (an allowlist of OP-06D's own variables, no
API key, token or proxy setting) plus ``XDG_CONFIG_HOME``; the directory comes
from ``op06d.tools.tool_home``, as nmap's ``HOME`` does.

Resolve-once DNS: this wrapper has no header flag to disable nuclei's own
DNS the way nmap's ``-n`` does, so instead the toolbox never gives it a
hostname to resolve in the first place - ``target`` is always the gate-pinned
IP literal (a hostname target's own resolution happened once, in the gate).
``-u`` is therefore always built from a literal address, which nuclei makes
no request-time lookup for. The one thing that loses is vhost/SNI routing, so
when the approved target *was* a hostname, the toolbox passes it separately
as ``hostname``, and this wrapper restores correctness with ``-H "Host:
<hostname>"`` and ``-sni <hostname>`` - the request still reaches the IP the
gate approved, but is addressed, and TLS-negotiated, as the right site.

Flag names follow nuclei v3; verify them against the pinned nuclei version in the
lab.

Template-coverage instrumentation: the first real lab run
advertised ``exposure``/``misconfig``/``config`` in ``selection.tags`` but the
capture had no way to say how many templates actually loaded - "loaded and
matched nothing" and "never loaded" looked identical. This wrapper now always
passes ``-stats -stats-json -si 1`` (stats go to stderr as periodic JSON lines;
stdout stays pure JSONL, so ``parse_nuclei_jsonl`` is unaffected) and records
the templates-loaded count nuclei itself reports as ``summary.templates_loaded``.
A `0` or unavailable count sets ``coverage_warning`` in the result, so a scan
that quietly loaded nothing can never be mistaken for a clean "no findings" run.

Investigated in the lab against the pinned v10.5.1 template set: the default
tag selection (``tech, detect, panel, exposure, misconfig, config``) genuinely
excludes ``http-missing-security-headers`` and ``cors-misconfig`` - both are
tagged ``misconfig``/``exposure`` upstream AND also ``vuln``, and this wrapper's
``-exclude-tags`` (every intrusive/exploit tag not explicitly selected, incl.
``vuln``) always wins over ``-tags`` in nuclei, regardless of a template's other
tags. Dropping ``vuln`` from the exclude list to recover those two was tested
and rejected: it pulls in ~1,479 additional templates in the pinned set,
including malware C2-panel fingerprints and ~100 templates using POST/fuzzing/
redirects - an unreviewed, unacceptable widening of what "low-impact default"
means. This is a documented, intentional coverage limit, not fixed by widening
the selection - see docs/nuclei-tool.md and lab/PLANTED_VULNS.md correction C-2.

HTTP write-method backstop: the default active-recon pass is read-
oriented but not tag-dependently guaranteed to be - against the pinned
v10.5.1 set (14,104 templates), 52 templates survive ``-exclude-tags`` and
send a non-GET request, all of them query-style ``POST`` (GraphQL
introspection, JSON-RPC reads, API fingerprinting - ``POST`` because the
protocol needs it, not to modify state); zero declare a write method
(``PUT``/``DELETE``/``PATCH``/``PURGE``), because every template that does
also carries a danger tag ``-exclude-tags`` already drops. That is safe
today but tag-dependent, not structural: a future re-pin could add a write-
method template without a danger tag, and it would silently slip into the
default pass. ``-eid``/``-exclude-id`` is therefore now ALWAYS passed with
every id ``op06d.nuclei_method_audit`` finds declaring a write method in
either shape nuclei templates use (an ``http``/``requests`` block's
``method:`` field, or a ``raw:`` request whose request line starts with one
of those verbs) - regardless of tags, and regardless of whether the planner
selected by tag or by curated ``template_ids`` (a write-method id in the
curated manifest is refused at construction time, fail-closed, never
silently run). The id list is a bundled, pinned artifact
(``nuclei_write_method_exclusions.json``, tied to ``templates_pin``) rather
than a 14k-file scan on every construction; `tests/test_nuclei_tool.py`'s
CI-enforced audit is the real guarantee against drift - it fails if any
write-method template is ever selectable in the default pass, synthetic-tree
tested so it is not vacuous. Loading the bundled list is fail-closed: if it
cannot be read/parsed, every run is refused (``method_exclusions_unavailable``)
rather than silently running without the backstop.

The authorization window bounds every call (``op06d.tools``, "Deadline"): the
subprocess timeout is capped at the time left before the call's deadline, and
a call with less than ``MIN_RUN_SECONDS`` left per service is refused as
``window_too_short`` (``window_refusal``, before the gate; ``_run`` refuses it
again). A run cut off by the capped timeout ends as ``deadline_reached``.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Callable, Iterable, Mapping, Sequence
from urllib.parse import urlsplit

from op06d.engagement import PUBLIC_INTERACTSH_DOMAINS, Engagement
from op06d.normalize import url_scheme_port
if TYPE_CHECKING:
    from op06d.toolplugin import BuildContext

from op06d.tools import (
    DEADLINE_REACHED,
    WINDOW_TOO_SHORT,
    ProcessResult,
    Risk,
    ToolOutput,
    argv_target_problem,
    clip as _clip,
    run_subprocess,
    seconds_left,
    tool_environment,
    tool_error as _error,
    tool_home,
)

# The least time left before the deadline that a call is started with. The
# default-tag selection against one host took 49 s at the median and 63 s at
# the 95th percentile over 156 lab runs (2 took more than 90 s); with less
# time, most calls would be cut off and report a partial scan. An action on
# several confirmed services needs it once per service.
MIN_RUN_SECONDS = 90

# What the plan and the run brief show as nuclei's input.
SERVICES_FROM_RUN = ("template checks on the HTTP(S) services httpx confirmed for this target in this run, "
                     "or on ports 80 and 443 when there are none")
# The ports nuclei's own probe tries for a bare address.
BARE_WEB_PORTS = (80, 443)
_SCHEME_PORTS = {"http": 80, "https": 443}
_WEB_TYPES = ("", "http", "headless")  # result types that are about a web service

# --- curated vocabulary -----------------------------------------------------

SEVERITIES = ("info", "low", "medium", "high", "critical")

ACTIVE_TAGS = frozenset(
    {"tech", "detect", "panel", "exposure", "misconfig", "config", "ssl", "dns", "waf", "favicon"}
)
INTRUSIVE_TAGS = frozenset(
    {"cve", "kev", "vuln", "default-login", "bruteforce", "fuzz", "fuzzing", "xss", "sqli", "lfi",
     "rfi", "ssrf", "rce", "ssti", "redirect", "takeover", "auth-bypass", "intrusive", "oast"}
)
EXPLOIT_TAGS = frozenset({"dos", "exploit"})
ALL_TAGS = ACTIVE_TAGS | INTRUSIVE_TAGS | EXPLOIT_TAGS
TAG_RISK: dict[str, Risk] = {
    **{t: Risk.ACTIVE_RECON for t in ACTIVE_TAGS},
    **{t: Risk.INTRUSIVE for t in INTRUSIVE_TAGS},
    **{t: Risk.EXPLOIT for t in EXPLOIT_TAGS},
}
# When the planner selects nothing, only these low-impact detection tags run.
DEFAULT_TAGS = ("tech", "detect", "panel", "exposure", "misconfig", "config")

MAX_RAW_BYTES = 5_000_000
MAX_FINDINGS = 5_000
_ID_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{0,100}")

# The bundled write-method exclusion list, shipped next to this
# module so it resolves whether run from the repo or an installed package.
# Regenerate with scripts/generate_nuclei_write_method_exclusions.py when
# the pinned template set changes.
DEFAULT_WRITE_METHOD_EXCLUSIONS_PATH = os.path.join(
    os.path.dirname(__file__), "nuclei_write_method_exclusions.json",
)


class WriteMethodExclusionsError(Exception):
    """The write-method exclusion list could not be loaded. Fail-closed:
    callers must refuse to run rather than proceed without the backstop."""


def load_write_method_exclusions(path: str) -> frozenset[str]:
    """Load the bundled (or operator-overridden) exclusion-id list. Raises
    ``WriteMethodExclusionsError`` on anything wrong with it - missing,
    unreadable, not JSON, or the wrong shape - so the caller can fail
    closed instead of silently running without the backstop."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as exc:
        raise WriteMethodExclusionsError(
            f"could not read the write-method exclusion list {path!r}: {exc}",
        ) from None
    ids = data.get("write_method_template_ids") if isinstance(data, dict) else None
    if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
        raise WriteMethodExclusionsError(
            f"{path!r} does not have the expected 'write_method_template_ids' list of strings",
        )
    return frozenset(ids)


# The bundled list of known false-positive matches, shipped next to this
# module. Each entry names a template id, one of its matchers and the reason
# that matcher's hit is not reported.
DEFAULT_FALSE_POSITIVES_PATH = os.path.join(
    os.path.dirname(__file__), "nuclei_false_positives.json",
)


class FalsePositiveListError(Exception):
    """The false-positive list could not be loaded. Fail-closed: callers
    must refuse to run rather than report or drop results unchecked."""


def load_false_positive_suppressions(path: str) -> dict[tuple[str, str], str]:
    """Load the false-positive list as ``{(template_id, matcher_name): reason}``.
    Raises ``FalsePositiveListError`` if the file is missing, unreadable, not
    JSON, or any entry lacks a non-empty ``template_id``, ``matcher_name`` or
    ``reason`` string."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as exc:
        raise FalsePositiveListError(
            f"could not read the false-positive list {path!r}: {exc}",
        ) from None
    entries = data.get("suppressions") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise FalsePositiveListError(f"{path!r} does not have the expected 'suppressions' list")
    out: dict[tuple[str, str], str] = {}
    for entry in entries:
        fields = [entry.get(k) if isinstance(entry, dict) else None
                  for k in ("template_id", "matcher_name", "reason")]
        if not all(isinstance(v, str) and v.strip() for v in fields):
            raise FalsePositiveListError(
                f"{path!r} has a suppression entry without a template_id, matcher_name and reason: {entry!r}",
            )
        out[(fields[0].strip(), fields[1].strip())] = fields[2].strip()
    return out


# The bundled list of HTTP templates that request a port of their own, shipped
# next to this module: template id -> those ports. Regenerate with
# scripts/generate_nuclei_fixed_port_templates.py when the pin changes.
DEFAULT_FIXED_PORTS_PATH = os.path.join(
    os.path.dirname(__file__), "nuclei_fixed_port_templates.json",
)


class FixedPortListError(Exception):
    """The fixed-port template list could not be loaded. Fail-closed: callers
    must refuse to run rather than request ports the run did not confirm."""


def load_fixed_port_templates(path: str) -> dict[str, frozenset[int]]:
    """Load the list as ``{template id: ports}``. Raises
    ``FixedPortListError`` if it is missing, unreadable, not JSON or not that
    shape."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as exc:
        raise FixedPortListError(f"could not read the fixed-port template list {path!r}: {exc}") from None
    entries = data.get("fixed_port_templates") if isinstance(data, dict) else None
    if not isinstance(entries, dict) or not all(
            isinstance(ports, list) and ports
            and all(isinstance(n, int) and not isinstance(n, bool) and 1 <= n <= 65535 for n in ports)
            for ports in entries.values()):
        raise FixedPortListError(f"{path!r} does not have the expected 'fixed_port_templates' map of ports")
    return {tid: frozenset(ports) for tid, ports in entries.items()}


def _csv(items: Any) -> str:
    return ",".join(items)


def _tags_of(info: Mapping[str, Any]) -> list[str]:
    tags = info.get("tags")
    if isinstance(tags, str):
        tags = tags.split(",")
    return [_clip(t, 50) for t in tags][:30] if isinstance(tags, list) else []


# --- parsing ----------------------------------------------------------------

def parse_nuclei_jsonl(text: str) -> tuple[list[dict[str, Any]], int]:
    """Parse ``-jsonl`` output: one JSON object per line. Returns (findings,
    number of unparseable non-empty lines)."""
    findings: list[dict[str, Any]] = []
    bad = 0
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line)
        except ValueError:
            bad += 1
            continue
        if not isinstance(d, dict) or "template-id" not in d:
            bad += 1
            continue
        if len(findings) >= MAX_FINDINGS:
            break
        info = d.get("info") if isinstance(d.get("info"), dict) else {}
        cls = info.get("classification") if isinstance(info.get("classification"), dict) else {}
        refs = info.get("reference")
        extracted = d.get("extracted-results")
        findings.append({
            "template_id": _clip(d.get("template-id"), 200),
            "name": _clip(info.get("name"), 300),
            "severity": _clip(info.get("severity"), 20),
            "tags": _tags_of(info),
            "description": _clip(info.get("description"), 1_000),
            "type": _clip(d.get("type"), 30),
            "host": _clip(d.get("host"), 300),
            "matched_at": _clip(d.get("matched-at"), 500),
            "ip": _clip(d.get("ip"), 60),
            "matcher_name": _clip(d.get("matcher-name"), 200),
            "extracted": [_clip(x, 300) for x in extracted][:20] if isinstance(extracted, list) else [],
            "references": [_clip(r, 300) for r in refs][:10] if isinstance(refs, list) else [],
            "cve": _clip(cls.get("cve-id") if not isinstance(cls.get("cve-id"), list)
                         else ",".join(map(str, cls["cve-id"])), 200),
            "cvss_score": cls.get("cvss-score") if isinstance(cls.get("cvss-score"), (int, float)) else None,
            "timestamp": _clip(d.get("timestamp"), 50),
        })
    return findings, bad


# A failed run: a plain sentence for the report and the planner; nuclei's own
# stderr (stats JSON included) is kept beside it as evidence.
MAX_FAILED_STDERR_CHARS = 4_000
NO_TEMPLATES_CAUSE = "no templates matched the selected tags/severity/template ids"
UNKNOWN_FAILURE_CAUSE = "nuclei reported an error (details are kept in the evidence)"
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_LOG_LEVEL_RE = re.compile(r"\[(FTL|ERR)\]\s*(.*)")


# An [ERR] line nuclei prints on every run from the wrapper's fresh home (it has
# no .nuclei-ignore, by design): never the cause of a failure.
_ROUTINE_ERR_RE = re.compile(r"Could not read nuclei-ignore file", re.I)


def failure_cause(stderr: str) -> str:
    """Why nuclei exited non-zero, as words: its own fatal ([FTL]) or error
    ([ERR]) line other than the routine missing-ignore-file one, cleaned of
    colour codes and cut to one sentence; else, when
    its stats say no template matched the selection, that; else a general
    cause. Never JSON: the stats are parsed only to decide."""
    lines = [_ANSI_RE.sub("", line).strip() for line in stderr.splitlines()]
    lines = [line for line in lines if not _ROUTINE_ERR_RE.search(line)]
    for level in ("FTL", "ERR"):
        for line in lines:
            m = _LOG_LEVEL_RE.search(line)
            if m and m.group(1) == level:
                text = m.group(2).split("{", 1)[0].split(". ", 1)[0].strip().rstrip(".:;,")
                text = re.sub(r"\s+", " ", text)
                if text:
                    return text if len(text) <= 200 else text[:197].rstrip() + "..."
    for line in lines:
        if not line.startswith("{"):
            continue
        try:
            stats = json.loads(line)
        except ValueError:
            continue
        if isinstance(stats, dict) and str(stats.get("templates", "")).strip().lower() in ("n/a", "0"):
            return NO_TEMPLATES_CAUSE
    return UNKNOWN_FAILURE_CAUSE


def nuclei_failed(target: str, hostname: str | None, returncode: int, stderr: str, stdout: str) -> ToolOutput:
    """The ``nuclei_failed`` tool error: ``error.message`` is the sentence the
    report's Limitations and the planner show. nuclei's stderr (clipped to
    ``MAX_FAILED_STDERR_CHARS``) travels only in ``raw``, which the planner
    never sees: ``raw`` is ``{"stdout": ..., "stderr": ...}``, and
    normalization stores the stderr with the issue in the evidence store."""
    where = f"{hostname} ({target})" if hostname else target
    message = (f"nuclei on {where} exited with code {returncode}: {failure_cause(stderr)}. "
               "No results from this action should be relied on.")
    return _error("nuclei_failed", message,
                  raw={"stdout": stdout, "stderr": _clip(stderr, MAX_FAILED_STDERR_CHARS)})


_STATS_TEMPLATES_RE = re.compile(r"[Tt]emplates loaded for scan:\s*(\d+)")


def parse_templates_loaded(stderr: str) -> int | None:
    """Extract nuclei's own templates-loaded count from its ``-stats``/
    ``-stats-json`` stderr output (never from stdout - findings stay pure
    JSONL there). Tries every ``-stats-json`` line first: each is a JSON
    object with a ``"templates"`` field (nuclei emits it as a numeric
    *string*, e.g. ``"templates":"2820"`` - handled either way); the LAST
    such line wins, though the count is stable for the whole run since
    templates load once at the start. Falls back to the plain-text
    "Templates loaded for scan: N" line nuclei prints when ``-stats-json``
    never got to tick (a very short scan, or an older/newer nuclei that
    does not support it). Missing or garbled stats -> ``None``, never a
    crash - a quiet nuclei is exactly the case this exists to catch, not to
    choke on."""
    count: int | None = None
    for line in stderr.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("{"):
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if not isinstance(obj, dict):
                continue
            raw = obj.get("templates")
            try:
                if raw is not None:
                    count = int(str(raw).strip())
            except (ValueError, TypeError):
                pass
            continue
        m = _STATS_TEMPLATES_RE.search(line)
        if m:
            count = int(m.group(1))
    return count


# nuclei's max-host-error skip, at any log level: "Skipped <host> from target
# list as found unresponsive <n> times".
_UNRESPONSIVE_RE = re.compile(r"Skipped (\S+) from target list as found unresponsive", re.I)


def parse_request_stats(stderr: str) -> dict[str, Any]:
    """From nuclei's ``-stats-json`` stderr lines (the last one wins): the
    requests it sent and how many failed (``requests``, ``errors``; None when
    no stats line gave them), and whether it skipped the host as unresponsive
    (``unresponsive``, from its max-host-error line). nuclei keys that skip by
    ``host:port``: ``unresponsive_ports`` lists each skipped port with the
    rest of its line (``cause``), at most 10. Never raises."""
    out: dict[str, Any] = {"requests": None, "errors": None, "unresponsive": False, "unresponsive_ports": []}
    for line in stderr.splitlines():
        line = _ANSI_RE.sub("", line).strip()
        m = _UNRESPONSIVE_RE.search(line)
        if m:
            out["unresponsive"] = True
            port = m.group(1).rsplit(":", 1)[-1] if ":" in m.group(1) else ""
            if port.isdigit() and 1 <= int(port) <= 65535 and len(out["unresponsive_ports"]) < 10:
                out["unresponsive_ports"].append({"port": int(port), "cause": _clip(line[m.end():], 300)})
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        try:
            requests, errors = int(str(obj["requests"]).strip()), int(str(obj["errors"]).strip())
        except (KeyError, ValueError, TypeError):
            continue
        if requests >= 0 and errors >= 0:
            out["requests"], out["errors"] = requests, errors
    return out


def _total(counts: Iterable[int | None]) -> int | None:
    """The sum, or None when one of them is unknown."""
    values = list(counts)
    return None if None in values else sum(n for n in values if n is not None)


def _hostname_of(value: str) -> str:
    value = value.strip()
    if "://" not in value:
        value = "//" + value
    try:
        return (urlsplit(value).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def on_target(finding: Mapping[str, Any], target: str) -> bool:
    """True if the finding's host is the approved target (or inside the approved
    network). Anything else means nuclei contacted a host the gate never saw."""
    target = target.lower().rstrip(".")
    try:
        network = ipaddress.ip_network(target, strict=True)
    except ValueError:
        network = None
    for field in ("host", "matched_at"):
        h = _hostname_of(str(finding.get(field, "")))
        if not h:
            return False
        if network is not None and "/" in target:
            try:
                if ipaddress.ip_address(h) not in network:
                    return False
            except ValueError:
                return False  # a name where an address in the network was expected
        else:
            try:
                same = ipaddress.ip_address(h) == ipaddress.ip_address(target)
            except ValueError:
                same = h == target
            if not same:
                return False
    return True


def on_scanned_port(finding: Mapping[str, Any], scanned: frozenset[int],
                    fixed_ports: Mapping[str, frozenset[int]]) -> bool:
    """False for a web result (type http or headless, or none) on a port
    nuclei was not given: neither in ``scanned`` nor one the template names
    itself (``fixed_ports``). A network, SSL, JavaScript or DNS template
    connects to its own port, so its result counts on any."""
    if str(finding.get("type") or "").strip().lower() not in _WEB_TYPES:
        return True
    _, port = url_scheme_port(finding.get("matched_at"))
    return port is None or port in scanned or port in fixed_ports.get(str(finding.get("template_id")), ())


def nothing_selected(stderr: str) -> bool:
    """Whether nuclei ended because no template matched its selection."""
    return "no templates provided for scan" in stderr.lower()


@dataclass(frozen=True)
class ScanPass:
    """One nuclei process of an action: its ``-u`` targets, its template type
    flags, and the template ids it leaves out besides the write-method ones."""

    name: str  # "single", "web", "network" or "tls"
    targets: tuple[str, ...]
    types: tuple[str, ...] = ()
    excluded_ids: frozenset[str] = frozenset()


# --- the tool ---------------------------------------------------------------

class NucleiTool:
    name = "nuclei"
    description = (
        "Templated web and service checks via nuclei, using a curated, pinned template set. "
        "Select with 'severity' (a list from info, low, medium, high, critical) and 'tags' (a list; "
        + ", ".join(sorted(ACTIVE_TAGS)) + " are low impact; intrusive tags need operator approval). "
        "Without 'port' or 'scheme' it scans every HTTP(S) service httpx confirmed on the target in this "
        "run, so run httpx first; with none confirmed it tries only ports 80 and 443. "
        "Optional 'port' (1-65535) and 'scheme' (http, https) scan that one port or scheme "
        "instead; both apply only to the gate-approved target, never a second host. "
        "Default: low-impact detection tags only. Redirects are not followed."
    )
    risk = Risk.ACTIVE_RECON  # baseline; risk_for refines it per invocation
    destructive = False
    allowed_parameters = frozenset({"severity", "tags", "template_ids", "port", "scheme"})
    sensitive_parameters: frozenset[str] = frozenset()
    SCHEMES = ("http", "https")
    optional_http_services_from_run = SERVICES_FROM_RUN

    def __init__(
        self,
        max_rps: int,
        *,
        template_dir: str,
        templates_pin: str = "",
        curated_ids: Mapping[str, Risk] | None = None,
        interactsh_server: str | None = None,
        nuclei_path: str = "nuclei",
        config_path: str | None = None,
        write_method_exclusions_path: str = DEFAULT_WRITE_METHOD_EXCLUSIONS_PATH,
        false_positives_path: str = DEFAULT_FALSE_POSITIVES_PATH,
        fixed_ports_path: str = DEFAULT_FIXED_PORTS_PATH,
        run_timeout_s: float = 900.0,
        request_timeout_s: int = 10,
        runner: Callable[..., ProcessResult] = run_subprocess,
        which: Callable[[str], str | None] = shutil.which,
        isdir: Callable[[str], bool] = os.path.isdir,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        if isinstance(max_rps, bool) or not isinstance(max_rps, int) or max_rps < 1:
            raise ValueError(f"max_rps must be a positive integer, got {max_rps!r}")
        if not template_dir or not isinstance(template_dir, str):
            raise ValueError("template_dir (the pinned, curated template set) is required")
        if interactsh_server is not None:
            host = str(interactsh_server).strip().lower().rstrip(".")
            try:
                ipaddress.ip_address(host)
                is_ip = True
            except ValueError:
                is_ip = False
            if (is_ip or not re.fullmatch(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?", host) or "." not in host
                    or any(host == d or host.endswith("." + d) for d in PUBLIC_INTERACTSH_DOMAINS)):
                raise ValueError("interactsh_server must be a self-hosted hostname, never a public server")
            interactsh_server = host
        # Load once at construction, fail-closed. A missing/corrupt
        # exclusion list stores None (a per-action structured refusal, not a
        # constructor crash - every other NucleiTool failure mode works the
        # same way) UNLESS the operator also supplied curated_ids, in which
        # case we cannot validate them safely and refuse construction
        # outright: refuse it at manifest load.
        try:
            write_method_exclusion_ids: frozenset[str] | None = load_write_method_exclusions(
                write_method_exclusions_path,
            )
        except WriteMethodExclusionsError as exc:
            if curated_ids:
                raise ValueError(
                    f"curated_ids cannot be validated against the write-method backstop: {exc}",
                ) from None
            write_method_exclusion_ids = None
        if write_method_exclusion_ids is not None and curated_ids:
            blocked = sorted(set(curated_ids) & write_method_exclusion_ids)
            if blocked:
                raise ValueError(
                    f"curated_ids includes write-method template(s), refused by the method "
                    f"backstop (never silently run): {blocked}",
                )
        self._write_method_exclusion_ids = write_method_exclusion_ids
        self._write_method_exclusions_path = write_method_exclusions_path
        # Same fail-closed shape: an unloadable list stores None and every
        # run is refused (false_positive_list_unavailable).
        try:
            self._false_positives: dict[tuple[str, str], str] | None = (
                load_false_positive_suppressions(false_positives_path))
        except FalsePositiveListError:
            self._false_positives = None
        self._false_positives_path = false_positives_path
        try:
            self._fixed_ports: dict[str, frozenset[int]] | None = load_fixed_port_templates(fixed_ports_path)
        except FixedPortListError:
            self._fixed_ports = None  # every run is refused (fixed_port_list_unavailable)
        self._fixed_ports_path = fixed_ports_path

        self.max_rps = max_rps
        self._template_dir = template_dir
        self._pin = templates_pin
        self._curated = {k: Risk(v) for k, v in (curated_ids or {}).items()}
        self._interactsh = interactsh_server
        self._nuclei_path = nuclei_path
        self._config = config_path  # operator-supplied; None means the wrapper owns one
        self._run_timeout = float(run_timeout_s)
        self._request_timeout = int(request_timeout_s)
        self._runner, self._which, self._isdir = runner, which, isdir
        self._clock = clock
        # A deterministic, no-I/O placeholder so build_argv() always
        # shows a wrapper-owned -config even when called directly, without
        # ever touching the filesystem itself (build_argv stays pure). The
        # real run always supplies the actual per-run path explicitly instead
        # (see _run): a fresh, auto-cleaned-up temp file when the operator
        # did not configure one, or the operator's own config_path otherwise.
        self._fallback_config_path = os.path.join(
            tempfile.gettempdir(), f"op06d-nuclei-config-{id(self):x}.yaml",
        )

    @classmethod
    def from_engagement(cls, engagement: Engagement, *, template_dir: str, **kwargs: Any) -> "NucleiTool":
        """Rate limit from ``intensity.max_rps``; out-of-band server from the
        engagement (None means out-of-band stays off)."""
        return cls(
            engagement.intensity.max_rps,
            template_dir=template_dir,
            interactsh_server=engagement.interactsh_server,
            **kwargs,
        )

    # -- availability guards --------------------------------------------------
    def check_available(self) -> str:
        path = self._which(self._nuclei_path)
        if not path:
            raise FileNotFoundError(
                f"nuclei was not found ({self._nuclei_path!r} is not on PATH). Install nuclei "
                "(https://github.com/projectdiscovery/nuclei) or configure its path; refusing to run."
            )
        if not self._isdir(self._template_dir):
            raise NotADirectoryError(
                f"the pinned template directory {self._template_dir!r} does not exist. Install the "
                "curated template set there; the tool never downloads or updates templates."
            )
        return path

    # -- hooks used by the toolbox --------------------------------------------
    def parameter_schema(self) -> dict[str, dict[str, Any]]:
        """What ``validate_parameters`` accepts, as JSON-schema fragments built
        from the same constants. ``template_ids`` is offered only when a
        curated list is configured; which ids are curated, and the upper
        bounds on ``tags`` and ``template_ids``, are left to
        ``validate_parameters``."""
        schema: dict[str, dict[str, Any]] = {
            "severity": {"type": "array", "items": {"type": "string", "enum": list(SEVERITIES)},
                         "minItems": 1, "maxItems": len(SEVERITIES)},
            "tags": {"type": "array", "items": {"type": "string", "enum": sorted(ALL_TAGS)}, "minItems": 1},
            "port": {"type": "integer", "minimum": 1, "maximum": 65535},
            "scheme": {"type": "string", "enum": list(self.SCHEMES)},
        }
        if self._curated:
            schema["template_ids"] = {"type": "array", "items": {"type": "string"}, "minItems": 1}
        return schema

    def validate_parameters(self, parameters: Mapping[str, Any]) -> str | None:
        if "severity" in parameters:
            sev = parameters["severity"]
            if (not isinstance(sev, list) or not sev or len(sev) > len(SEVERITIES)
                    or not all(isinstance(s, str) and s in SEVERITIES for s in sev)):
                return f"severity must be a non-empty list from {list(SEVERITIES)}"
        if "tags" in parameters:
            tags = parameters["tags"]
            if (not isinstance(tags, list) or not tags or len(tags) > 20
                    or not all(isinstance(t, str) and t in ALL_TAGS for t in tags)):
                return f"tags must be a non-empty list from the curated set {sorted(ALL_TAGS)}"
        if "template_ids" in parameters:
            ids = parameters["template_ids"]
            if not self._curated:
                return "no curated template-id list is configured; select by severity and tags"
            if (not isinstance(ids, list) or not ids or len(ids) > 50
                    or not all(isinstance(i, str) and _ID_RE.fullmatch(i) and i in self._curated
                               for i in ids)):
                return "template_ids must be a non-empty list of curated template ids"
        if "port" in parameters:
            port = parameters["port"]
            if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
                return "port must be an integer between 1 and 65535"
        if "scheme" in parameters:
            if parameters["scheme"] not in self.SCHEMES:
                return f"scheme must be one of {list(self.SCHEMES)}"
        return None

    def _effective_tags(self, parameters: Mapping[str, Any]) -> list[str]:
        if "tags" in parameters:
            return sorted(set(parameters["tags"]))
        if "template_ids" in parameters:
            return []
        return list(DEFAULT_TAGS)

    def risk_for(self, parameters: Mapping[str, Any]) -> Risk:
        risk = Risk.ACTIVE_RECON
        for t in self._effective_tags(parameters):
            risk = max(risk, TAG_RISK[t])
        for i in parameters.get("template_ids", []) or []:
            risk = max(risk, self._curated[i])
        return risk

    def destructive_for(self, parameters: Mapping[str, Any]) -> bool:
        tags = set(self._effective_tags(parameters))
        return bool(tags & EXPLOIT_TAGS) or any(
            self._curated[i] >= Risk.EXPLOIT for i in parameters.get("template_ids", []) or []
        )

    @staticmethod
    def takes_http_services(parameters: Mapping[str, Any]) -> bool:
        """An explicit ``port`` or ``scheme`` replaces the confirmed services."""
        return "port" not in parameters and "scheme" not in parameters

    def window_refusal(self, parameters: Mapping[str, Any], seconds_left: float, *,
                       http_services: Sequence[tuple[str, int]] | None = None) -> str | None:
        """Refused before the gate and the approval prompt: less than
        ``MIN_RUN_SECONDS`` left before the deadline for each of the
        ``http_services`` the action scans (one when there are none)."""
        short = self._too_short(seconds_left, len(http_services or ()))
        return f"{WINDOW_TOO_SHORT}: {short}" if short else None

    @staticmethod
    def _too_short(seconds_left: float, services: int = 1) -> str | None:
        need = MIN_RUN_SECONDS * max(1, services)
        if seconds_left >= need:
            return None
        what = f" for {services} services" if services > 1 else ""
        return (f"nuclei needs at least {need}s{what}, but only {max(0, int(seconds_left))}s are "
                "left before the deadline, so nuclei was not started. Plan a longer window.")

    def run_timeout_for(self, seconds_left: float | None = None, services: int = 1) -> float:
        """The action's time limit: ``run_timeout_s`` per service, capped at
        the time left before the deadline when ``seconds_left`` is given."""
        limit = self._run_timeout * max(1, services)
        return limit if seconds_left is None else max(0.0, min(limit, seconds_left))

    # -- argv -----------------------------------------------------------------
    @staticmethod
    def target_problem(target: object) -> str | None:
        return argv_target_problem(target)

    @staticmethod
    def _target_url(target: str, parameters: Mapping[str, Any]) -> str:
        """The approved ``target`` only, with an explicit scheme/port when the
        planner asked for one. ``port``/``scheme`` are validated (int 1-65535;
        enum) before this runs, so neither can carry a host of its own -
        the URL's host is always exactly the gate-approved ``target``."""
        port = parameters.get("port")
        scheme = parameters.get("scheme")
        if port is None and scheme is None:
            return target  # the bare target: nuclei probes 80 and 443 itself
        url = f"{scheme or 'https'}://{NucleiTool._url_host(target)}"
        return f"{url}:{port}" if port is not None else url

    @staticmethod
    def _url_host(target: str) -> str:
        return f"[{target}]" if ":" in target and not target.startswith("[") else target

    def _passes(self, target: str, parameters: Mapping[str, Any],
                http_services: Sequence[tuple[str, int]]) -> list[ScanPass]:
        """The nuclei processes of one action, in the order they run (see the
        module docstring). ``http_services`` are the toolbox's, and every URL's
        host is ``target``."""
        if not http_services:
            return [ScanPass("single", (self._target_url(target, parameters),))]
        def url(scheme: str, port: int) -> str:
            return f"{scheme}://{self._url_host(target)}:{port}"

        ports = {port for _, port in http_services}
        elsewhere = frozenset(tid for tid, own in (self._fixed_ports or {}).items() if not own <= ports)
        passes = [
            ScanPass("web", tuple(url(*s) for s in http_services), ("-pt", "http"), elsewhere),
            ScanPass("network", (target,), ("-ept", "http,headless")),
        ]
        tls = tuple(url(scheme, port) for scheme, port in http_services if scheme == "https" and port != 443)
        return passes + ([ScanPass("tls", tls, ("-pt", "ssl"))] if tls else [])

    def build_argv(
        self, nuclei: str, target: str, parameters: Mapping[str, Any], hostname: str | None = None,
        *, config_path: str | None = None, scan: ScanPass | None = None,
    ) -> list[str]:
        """Pure: never touches the filesystem. ``config_path``, when given,
        overrides what ``-config`` points at for this call (``_run`` always
        passes the real per-run path here); otherwise falls back to the
        operator's ``config_path`` or, failing that, a deterministic
        placeholder - either way, ``-config`` is now unconditional. ``scan``
        is the process to build for (default: the run without confirmed
        services)."""
        scan = scan or self._passes(target, parameters, ())[0]
        resolved_config = config_path or self._config or self._fallback_config_path
        concurrency = max(1, min(self.max_rps, 10))
        argv = [nuclei, "-config", resolved_config]
        for one in scan.targets:
            argv += ["-u", one]
        argv += [
            "-t", self._template_dir,  # the operator's pinned set: the only -t
            # No -silent: it hides the max-host-error skip line ("Skipped <host>
            # from target list as found unresponsive"). Results stay JSONL on
            # stdout; nuclei's log goes to stderr.
            "-jsonl", "-no-color",
            "-disable-update-check",
            "-rate-limit", str(self.max_rps),
            "-c", str(concurrency),
            "-bs", "1",
            "-timeout", str(self._request_timeout),
            "-retries", "1",
            "-disable-redirects",
            "-stats", "-stats-json", "-si", "1",  # templates-loaded instrumentation, stderr only
        ]
        excluded_ids = (self._write_method_exclusion_ids or frozenset()) | scan.excluded_ids
        if excluded_ids:
            # Structural, regardless of tags or template_ids - a
            # write-method template is excluded even if it carries no
            # danger tag at all.
            argv += ["-eid", _csv(sorted(excluded_ids))]
        if hostname:
            # ``target`` is the gate-pinned IP, never a hostname (the
            # tool performs no DNS of its own), so vhost routing and TLS SNI
            # have to be told the original hostname explicitly - otherwise a
            # name-based vhost (exactly the lab's juice-shop.lab/dvwa.lab)
            # would answer as the wrong site, or TLS would hand back the
            # default certificate instead of the intended one.
            argv += ["-H", f"Host: {hostname}", "-sni", hostname]
        argv += ["-interactsh-server", self._interactsh] if self._interactsh else ["-no-interactsh"]
        argv += ["-severity", _csv(parameters.get("severity") or SEVERITIES)]
        tags = self._effective_tags(parameters)
        if tags:
            argv += ["-tags", _csv(tags)]
            # never let a low-impact selection pull in a template that also carries
            # a dangerous tag the planner did not ask for
            blocked = sorted((INTRUSIVE_TAGS | EXPLOIT_TAGS) - set(tags))
            argv += ["-exclude-tags", _csv(blocked)]
        if parameters.get("template_ids"):
            argv += ["-id", _csv(sorted(set(parameters["template_ids"])))]
        return argv + list(scan.types)

    # -- run ------------------------------------------------------------------
    def run(self, target: str, parameters: Mapping[str, Any], *, hostname: str | None = None,
            deadline: datetime | None = None,
            http_services: Sequence[tuple[str, int]] | None = None) -> ToolOutput:
        """``http_services``: the ``(scheme, port)`` services httpx confirmed,
        from the toolbox; ignored with an explicit ``port`` or ``scheme``."""
        try:
            return self._run(target, parameters, hostname, deadline, tuple(http_services or ()))
        except Exception as exc:  # a wrapper bug must not kill the loop
            return _error("wrapper_error", f"{type(exc).__name__}: {exc}")

    def _run(self, target: str, parameters: Mapping[str, Any], hostname: str | None = None,
             deadline: datetime | None = None, http_services: tuple[tuple[str, int], ...] = ()) -> ToolOutput:
        problem = self.validate_parameters(parameters) or self.target_problem(target)
        if problem:
            return _error("invalid_input", problem)
        services = http_services if self.takes_http_services(parameters) else ()
        started = self._clock()
        left = seconds_left(deadline, started) if deadline is not None else None
        short = self._too_short(left, len(services)) if left is not None else None
        if short:  # the toolbox refuses this first (window_refusal)
            return _error(WINDOW_TOO_SHORT, short)
        run_timeout = self.run_timeout_for(left, len(services))
        capped = run_timeout < self.run_timeout_for(None, len(services))
        if self._write_method_exclusion_ids is None:
            # Fail-closed. Without the exclusion list we cannot
            # guarantee a write-method template can't run - refuse the
            # whole action rather than silently proceed without the
            # backstop, for every selection path (tags or template_ids).
            return _error(
                "method_exclusions_unavailable",
                f"the write-method exclusion list could not be loaded from "
                f"{self._write_method_exclusions_path!r}; refusing to run without the backstop",
            )
        if self._false_positives is None:
            return _error(
                "false_positive_list_unavailable",
                f"the false-positive list could not be loaded from "
                f"{self._false_positives_path!r}; refusing to run rather than report or drop "
                f"known false positives unchecked",
            )
        if self._fixed_ports is None:
            return _error(
                "fixed_port_list_unavailable",
                f"the fixed-port template list could not be loaded from {self._fixed_ports_path!r}; "
                "refusing to run rather than request ports this run did not confirm",
            )
        try:
            nuclei = self.check_available()
        except FileNotFoundError as exc:
            return _error("nuclei_not_found", str(exc))
        except NotADirectoryError as exc:
            return _error("templates_not_found", str(exc))

        # A fresh, per-run, auto-cleaned-up directory stands in for
        # the ambient $HOME/$XDG_CONFIG_HOME, so nuclei's own
        # ~/.config/nuclei/config.yaml and .nuclei-ignore are never read -
        # neutralizing a stray or hostile one (a conflicting setting like
        # follow-redirects:true used to fatal every scan; a non-conflicting
        # one, e.g. an injected header, would silently take effect; a
        # hostile .nuclei-ignore could silently drop templates, a template-
        # coverage blind spot). Cleaned up even on a timeout/exec error: the
        # context manager's __exit__ still runs on every exception path
        # below, before it propagates.
        stdout = ""
        stats: dict[str, dict[str, Any]] = {}  # request stats, per process
        loaded: dict[str, int | None] = {}  # per process
        nothing: tuple[int, str] | None = None  # (exit code, stderr) of the first process with no templates
        passes = self._passes(target, parameters, services)
        try:
            with tool_home("nuclei") as scrubbed_home:
                if self._config:
                    config_path = self._config  # the operator's own, unchanged
                else:
                    config_path = os.path.join(scrubbed_home, "config.yaml")
                    with open(config_path, "w", encoding="utf-8"):
                        pass  # empty: validated safe against a hostile ambient config (lab Step 11 run C)
                env = tool_environment(home=scrubbed_home, extra={"XDG_CONFIG_HOME": scrubbed_home})
                for scan in passes:
                    argv = self.build_argv(nuclei, target, parameters, hostname, config_path=config_path, scan=scan)
                    remaining = run_timeout - max(0.0, (self._clock() - started).total_seconds())
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(argv, run_timeout)
                    proc = self._runner(argv, remaining, env=env)
                    out = proc.stdout.decode("utf-8", errors="replace")
                    err = proc.stderr.decode("utf-8", errors="replace")
                    stdout += out if not stdout or stdout.endswith("\n") else "\n" + out
                    if len(stdout.encode("utf-8")) > MAX_RAW_BYTES:
                        return _error("output_too_large", f"nuclei output exceeded {MAX_RAW_BYTES} bytes",
                                      raw=stdout[:MAX_RAW_BYTES])
                    if proc.returncode != 0:
                        if len(passes) == 1 or not nothing_selected(err):
                            return nuclei_failed(target, hostname, proc.returncode, err, stdout)
                        nothing = nothing or (proc.returncode, err)  # the selection has none of this type
                        loaded[scan.name] = 0
                    else:
                        loaded[scan.name] = parse_templates_loaded(err)
                    stats[scan.name] = parse_request_stats(err)
        except subprocess.TimeoutExpired as exc:
            partial = exc.stdout if isinstance(exc.stdout, bytes) else b""
            raw = stdout + partial.decode("utf-8", errors="replace")
            if capped:
                return _error(DEADLINE_REACHED, f"nuclei was stopped at its deadline after {run_timeout:.0f}s",
                              raw=raw)
            on = (f" on {len(services)} services. Its partial output is not used, so none of them counts as scanned"
                  if len(services) > 1 else "")
            return _error("timeout", f"nuclei did not finish within {run_timeout:.0f}s{on}", raw=raw)
        except FileNotFoundError:
            return _error("nuclei_not_found", f"could not execute {nuclei!r}; refusing to run")
        except OSError as exc:
            return _error("exec_failed", f"could not start nuclei: {exc}")

        if nothing is not None and not any(n != 0 for n in loaded.values()):
            return nuclei_failed(target, hostname, *nothing, stdout)
        findings, bad = parse_nuclei_jsonl(stdout)
        if bad and not findings:
            return _error("malformed_output", f"{bad} output line(s) were not nuclei JSON results",
                          raw=stdout)

        if services:
            scanned = frozenset(port for _, port in services)
        elif parameters.get("port") is not None:
            scanned = frozenset({parameters["port"]})
        elif parameters.get("scheme") is not None:
            scanned = frozenset({_SCHEME_PORTS[parameters["scheme"]]})
        else:
            scanned = frozenset(BARE_WEB_PORTS)
        kept, removed = [], []
        for f in findings:
            ok = on_target(f, target) and on_scanned_port(f, scanned, {} if services else self._fixed_ports)
            (kept if ok else removed).append(f)
        for f in kept:
            # Marked, not removed: normalization turns a marked result into a
            # stored note instead of a finding.
            reason = self._false_positives.get((f["template_id"], f["matcher_name"]))
            if reason:
                f["suppressed"] = {"reason": reason}
        off = sorted({f["matched_at"] or f["host"] for f in removed})
        # The web and network processes split the selection by template type, so their
        # counts add up; the tls process loads SSL templates the network one has too.
        counts = [n for name, n in loaded.items() if name != "tls"]
        templates_loaded = _total(counts)
        result: dict[str, Any] = {
            "scanner": "nuclei",
            "templates_pin": self._pin,
            "selection": {
                "severity": list(parameters.get("severity") or SEVERITIES),
                "tags": self._effective_tags(parameters),
                "template_ids": list(parameters.get("template_ids") or []),
            },
            "out_of_band": "self-hosted" if self._interactsh else "off",
            "findings": kept,
            "summary": {"findings": len(kept), "off_target": len(removed),
                        "unparsed_lines": bad, "templates_loaded": templates_loaded,
                        "requests": _total(s["requests"] for s in stats.values()),
                        "errors": _total(s["errors"] for s in stats.values()),
                        "unresponsive": any(s["unresponsive"] for s in stats.values()),
                        "unresponsive_ports": [p for s in stats.values() for p in s["unresponsive_ports"]]},
        }
        if hostname:
            result["target_hostname"] = hostname  # which name this pinned IP was
        if "web" in stats:
            # Requests to services httpx confirmed, and nothing else: a health signal.
            result["summary"]["service_requests"] = stats["web"]["requests"]
            result["summary"]["service_errors"] = stats["web"]["errors"]
        tags = self._effective_tags(parameters)
        result["coverage"] = {
            # What this call assessed, for the report's Assessment coverage section.
            "templates_pin": self._pin,
            **self._scanned_facts(target, parameters, passes, loaded),
            "tags": tags,
            "excluded_tags": sorted((INTRUSIVE_TAGS | EXPLOIT_TAGS) - set(tags)) if tags else [],
            "template_ids": len(set(parameters.get("template_ids") or [])),
            "severity": list(parameters.get("severity") or SEVERITIES),
            "templates_loaded": templates_loaded,
            "follows_redirects": False,
        }
        if not templates_loaded:
            # A scan that loaded zero templates (or whose stats we
            # could not read at all) must never look like a clean "no
            # findings" result - that is exactly the blind spot this field
            # closes. Loud, but not a tool error: findings (if any; there
            # should be none) are still reported as-is.
            result["coverage_warning"] = (
                "nuclei reported no templates loaded for this scan"
                if templates_loaded == 0
                else "templates-loaded count was unavailable for this scan (stats could not be read)"
            ) + " - any 'no findings' result here is NOT evidence of a clean scan."
        if off:
            result["status"] = "error"
            result["error"] = {
                "code": "off_target_activity",
                "message": "nuclei produced results for hosts other than the approved target, or for "
                           "ports it was not given; those results were removed. Redirects are meant to be disabled, so "
                           "this needs review.",
            }
            result["off_target_hosts"] = [_clip(h, 300) for h in off[:20]]
            return ToolOutput(result, raw=stdout, status="off_target_activity")
        return ToolOutput(result, raw=stdout, status="ok")

    def _scanned_facts(self, target: str, parameters: Mapping[str, Any], passes: list[ScanPass],
                       loaded: Mapping[str, int | None]) -> dict[str, Any]:
        """The coverage facts that say where nuclei looked: ``urls``, the web
        services it scanned (none when no web template was selected), with
        ``network_templates`` and ``tls_urls`` for the other processes; or, for
        a bare address, ``url`` and the ``web_ports`` it tried."""
        if passes[0].name == "single":
            url = self._target_url(target, parameters)
            return {"url": url, "urls": [url]} if "://" in url else {"url": url, "web_ports": list(BARE_WEB_PORTS)}
        tls = [p for p in passes if p.name == "tls" and loaded.get("tls") != 0]
        return {
            "urls": list(passes[0].targets) if loaded.get("web") != 0 else [],
            "network_templates": loaded.get("network"),
            "tls_urls": list(tls[0].targets) if tls else [],
        }


def build(context: "BuildContext") -> NucleiTool | None:
    """The nuclei plugin's constructor (``op06d.plugins.nuclei``), called only by
    ``op06d.registry.build_tools``. None without a pinned template directory:
    nuclei is then left out of the run."""
    if not context.template_dir:
        return None
    return NucleiTool.from_engagement(
        context.engagement, template_dir=context.template_dir, templates_pin=context.templates_pin,
        **context.options_for("nuclei"),
    )
