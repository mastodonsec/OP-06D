"""nmap tool wrapper.

A ``Tool`` for ``GatedToolbox``. Construct it only through
``op06d.tools.default_tools`` (nothing else imports this module): the
toolbox runs it strictly behind validate -> Gate.check -> approval -> sanitize
-> record, so by the time ``run`` is called the target has been gate-approved.

Security properties, each covered by tests:

* argv, never a shell. nmap is started with an argument list
  (``shell=False``); the target and every parameter value are single argv
  elements, validated against strict patterns first. ``--`` precedes the
  target so it can never be read as an option.
* Parameter allow-list. ``profile``, ``ports``, ``scripts``: none can carry a
  host. ``scripts`` accepts NSE *categories* only (never script names, files,
  expressions or ``--script-args``, which could add targets such as
  ``newtargets``).
* Rate propagation. ``--max-rate`` is always passed, taken from the
  engagement's ``intensity.max_rps``, so the packets nmap emits are bounded,
  not just how often scans start.
* Risk from the profile. ``risk_for`` classifies the actual invocation:
  safe/default/discovery/version scripts and plain port/service scans are
  ACTIVE_RECON; vuln/intrusive/brute/auth/external/fuzzer/malware/broadcast
  scripts or the aggressive (-A) profile are INTRUSIVE; dos/exploit are
  EXPLOIT (and destructive). INTRUSIVE+ trips the operator-approval threshold.
* Approval by volume. ``approval_reason`` asks for operator approval when a
  call scans more ports per host (``port_count``) than the engagement's
  ``intensity.approve_ports_over``, whatever its risk.
* Structured output. nmap's XML (``-oX -``) is parsed with the standard
  library after rejecting DTD entities and oversized documents; the raw XML is
  returned separately as evidence.
* Errors do not raise. Timeout, missing nmap, unresolvable or unreachable
  host, malformed or oversized output come back as a ``ToolOutput`` with a
  non-ok status and a structured error the loop can read.

Resolve-once DNS: the toolbox always hands this wrapper the gate-approved
IP as ``target`` - never a hostname - and ``-n`` is always passed, disabling
nmap's own forward *and* reverse DNS. This closes what used to be a real gap:
nmap resolved a hostname target itself, independently of the gate, so a DNS
change between the gate's check and nmap's own lookup could make it scan an
address the gate never saw. ``hostname``, when given, is recorded in the
result for the report; it is never resolved or used to build the command.

Privilege-degradation surfacing: running unprivileged, the
``aggressive`` profile (``-A``, which implies ``-O`` OS detection) does not
fail - nmap degrades gracefully, falling back from a SYN to a connect scan
and simply omitting OS detection, still exiting 0 with valid XML. Confirmed
live in the lab against the pinned nmap 7.93: stderr was completely empty in
both the privileged and unprivileged case, so the only reliable signal is
structural, not textual: ``-O`` was requested (profile ``aggressive``) but no
``os`` element was parsed for any up host, together with the ``<scaninfo>``
type having fallen back from ``syn`` to ``connect``. A real privilege warning
on stderr, if a different nmap version ever prints one, is treated as an
equally valid, independent trigger. Either way this sets ``degraded: true`` +
``degraded_capabilities`` on the result - status stays ``ok``, since a
reduced-fidelity scan is not itself a tool failure - and ``normalize_nmap``
turns it into a ``NormalizationIssue`` so it reaches the evidence
store and the client report's Limitations section without any report-layer
change. ``summary.scan_types`` records every ``<scaninfo>`` type nmap
actually used (``syn``, ``connect``, ...), the structural sibling of the
``templates_loaded`` coverage count for nuclei. Stderr warnings are now captured whenever
present, not only on a non-zero exit - the exact gap that let a degraded-but-
successful run report ``status=ok`` with no signal at all.

Host timeouts (a silent empty result otherwise): a host nmap gives up on at ``--host-timeout`` is still written to
the XML as up, with no ports, and nmap exits 0. ``parse_nmap_xml`` records
that marker (``timed_out`` on the host, ``summary.hosts_timed_out``) and
``_run`` reports it through the same ``degraded`` path as the privilege fallback; when every
host that answered timed out the status is ``host_timeout``, not ``ok``.
``--host-timeout`` and the subprocess timeout are sized per call from the
port count and ``max_rps`` (``estimate_seconds``); a scan that cannot finish
within ``max_host_timeout_s`` is refused as ``profile_too_slow`` by the
toolbox through ``refusal_for``, before the gate and any approval prompt;
``_run`` refuses it again before nmap is started.

The authorization window bounds every call (``op06d.tools``, "Deadline"): a
call whose ``estimate_seconds`` exceeds the time left before its deadline is
refused as ``window_too_short`` (``window_refusal``, before the gate; ``_run``
refuses it again). Otherwise the subprocess timeout is capped at the time left
and ``--host-timeout`` below it, so nmap still writes its XML; a run cut off by
the capped timeout ends as ``deadline_reached``.

Connect-scan fallback: without raw-socket privileges nmap uses a TCP connect
scan instead of a SYN scan, and its host discovery only tries TCP 80 and 443.
That is reported as degraded for every profile (capabilities ``syn_scan`` and
``host_discovery``), so the report's Limitations say that hosts without either
port open may have been reported as down.

Non-root raw scans (the container image): a second nmap binary carrying the
file capabilities ``cap_net_raw,cap_net_admin`` is named by the environment
variable ``OP06D_NMAP_RAW``. It is used, with ``NMAP_PRIVILEGED=1``, only when
the process is not root, ``no_new_privs`` is off and the capability bounding
set holds both NET_RAW and NET_ADMIN (``--cap-add NET_RAW --cap-add
NET_ADMIN``). Otherwise the plain nmap runs as before: executing a binary
whose file capabilities exceed the bounding set fails outright, so the
capable copy is never run without them.

Environment: nmap runs with ``op06d.tools.tool_environment`` (the tool
allowlist, no API key, token or proxy setting) and an empty per-run ``HOME``
from ``op06d.tools.tool_home``, so no ``~/.nmap`` is read. ``NMAP_PRIVILEGED``
is added for the capable copy, or passed on when the operator set it.
"""

from __future__ import annotations

import math
import os
from datetime import datetime, timezone
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from typing import TYPE_CHECKING, Any, Callable, Mapping

from op06d.engagement import DEFAULT_APPROVE_PORTS_OVER, Engagement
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

# --- vocabulary -------------------------------------------------------------

SAFE_CATEGORIES = frozenset({"safe", "default", "discovery", "version"})
INTRUSIVE_CATEGORIES = frozenset(
    {"auth", "brute", "broadcast", "external", "fuzzer", "intrusive", "malware", "vuln"}
)
EXPLOIT_CATEGORIES = frozenset({"dos", "exploit"})
ALL_CATEGORIES = SAFE_CATEGORIES | INTRUSIVE_CATEGORIES | EXPLOIT_CATEGORIES

# profile -> (nmap flags, risk of the profile itself)
PROFILES: dict[str, tuple[tuple[str, ...], Risk]] = {
    "ping": (("-sn",), Risk.ACTIVE_RECON),
    "quick": (("-F",), Risk.ACTIVE_RECON),
    "default": ((), Risk.ACTIVE_RECON),
    "service": (("-sV",), Risk.ACTIVE_RECON),
    "full": (("-p-", "-sV"), Risk.ACTIVE_RECON),
    "aggressive": (("-A",), Risk.INTRUSIVE),
}
PROFILES_ALLOWING_PORTS = frozenset({"default", "service"})
DEFAULT_PROFILE = "default"

# Redirect observation: scripts the wrapper itself adds, by name, to the profiles that run -sV.
# 'aggressive' (-A) already runs the default category, which includes these.
# A planner can never add a script name: 'scripts' accepts categories only.
FIXED_SERVICE_SCRIPTS: tuple[str, ...] = ("http-title",)
PROFILES_WITH_FIXED_SCRIPTS = frozenset({"service", "full"})

# Timeout sizing: how many ports each profile scans when 'ports' is not
# given (nmap's defaults: -F is the top 100, no -p is the top 1,000, -p- is
# 1-65535; -sn scans none).
PROFILE_PORT_COUNTS: dict[str, int] = {
    "ping": 0, "quick": 100, "default": 1000, "service": 1000, "full": 65535, "aggressive": 1000,
}
# --max-rate caps the probes nmap sends, so a port scan takes at least
# ports / max_rps seconds, and longer once latency makes nmap retransmit.
# Measured: 1,000 ports with -sV at 5 rps took 207 s at 0.25 ms latency (about
# one probe per port plus a few seconds of service detection) and more than
# 300 s at 43 ms. Two probes per port is the working figure.
PROBES_PER_PORT = 2
# Fixed allowances for the phases --max-rate does not pace: -sV service probes;
# -A adds default scripts, OS detection and traceroute; NSE categories.
SERVICE_DETECTION_ALLOWANCE_S = 120
AGGRESSIVE_ALLOWANCE_S = 300
SCRIPTS_ALLOWANCE_S = 180
# Margin on top: a quarter again for latency, plus host discovery and start-up.
LATENCY_FACTOR = 1.25
SLACK_S = 60
# The subprocess timeout is the host timeout plus this, so nmap reaches its own
# --host-timeout (and writes its XML) before the process is killed.
RUN_TIMEOUT_MARGIN_S = 60
DEFAULT_MAX_HOST_TIMEOUT_S = 3600
PROFILE_TOO_SLOW = "profile_too_slow"
# When the window caps the subprocess timeout, --host-timeout stays this much
# below it at least (nmap writes its XML right after it), and at most
# RUN_TIMEOUT_MARGIN_S below it.
DEADLINE_XML_MARGIN_S = 5

MAX_RAW_BYTES = 5_000_000
MAX_HOSTS = 2_048
MAX_PORTS_PER_HOST = 70_000
MAX_SCRIPTS_PER_PORT = 50
MAX_FIELD_CHARS = 2_000

_PORT_PART = r"[0-9]{1,5}(?:-[0-9]{1,5})?"
_PORTS_RE = re.compile(rf"{_PORT_PART}(?:,{_PORT_PART})*")

# nmap did not print anything to stderr for an unprivileged -A fallback
# against the pinned lab version (empty stderr, confirmed live) - this is a
# defensive secondary signal only, for a different nmap version/build that
# does. The structural check (requested OS detection, scaninfo fell back to
# "connect", no <os> element anywhere) is the one actually observed to fire.
_PRIVILEGE_WARNING_RE = re.compile(
    r"requires?\s+root\s+privileges|running?\s+as\s+root|need(?:s)?\s+to\s+(?:be|run\s+as)\s+root",
    re.I,
)


# --- raw-socket privileges --------------------------------------------------

RAW_NMAP_ENV = "OP06D_NMAP_RAW"
CAP_NET_ADMIN = 12
CAP_NET_RAW = 13


def _proc_status(path: str = "/proc/self/status") -> dict[str, str]:
    try:
        with open(path, encoding="ascii", errors="replace") as f:
            return dict(line.rstrip("\n").split(":\t", 1) for line in f if ":\t" in line)
    except OSError:
        return {}


def probe_nmap_privilege(
    environ: Mapping[str, str] | None = None,
    status: Mapping[str, str] | None = None,
    geteuid: Callable[[], int] | None = None,
) -> tuple[str | None, bool | None]:
    """``(raw_nmap, privileged)`` for this process.

    ``raw_nmap`` is the capability-carrying nmap to run instead of the plain
    one, or None. ``privileged`` says whether nmap will have raw-socket
    privileges: True as root, with the capable copy, or with NMAP_PRIVILEGED
    set by the operator; False otherwise; None where it cannot be known
    (no POSIX user ids, e.g. Windows)."""
    environ = os.environ if environ is None else environ
    if geteuid is None:
        try:
            geteuid = os.geteuid
        except AttributeError:  # no POSIX user ids (Windows)
            return None, None
    if geteuid() == 0:
        return None, True
    path = environ.get(RAW_NMAP_ENV)
    if path and os.access(path, os.X_OK):
        st = _proc_status() if status is None else status
        try:
            bounding = int(st.get("CapBnd", "0").strip(), 16)
        except ValueError:
            bounding = 0
        needed = (1 << CAP_NET_RAW) | (1 << CAP_NET_ADMIN)
        if st.get("NoNewPrivs", "1").strip() == "0" and bounding & needed == needed:
            return path, True
    return None, "NMAP_PRIVILEGED" in environ


def _add_degraded(findings: dict[str, Any], capabilities: list[str], reason: str) -> None:
    earlier = findings.get("degraded_capabilities", [])
    findings["degraded"] = True
    findings["degraded_capabilities"] = [*earlier, *(c for c in capabilities if c not in earlier)]
    findings["degraded_reason"] = " ".join(r for r in (findings.get("degraded_reason"), reason) if r)


CONNECT_SCAN_REASON = (
    "nmap ran without raw-socket privileges, so it used a TCP connect scan instead of a SYN "
    "scan, and host discovery used only TCP connections to ports 80 and 443: hosts without "
    "either port open may have been reported as down. Run nmap as root or, in the container "
    "image, with --cap-add NET_RAW --cap-add NET_ADMIN for a SYN scan and full host discovery."
)


# --- parsing ----------------------------------------------------------------

class NmapParseError(Exception):
    pass


def _int(value: object, default: int = 0) -> int:
    try:
        return int(str(value))
    except ValueError:
        return default


def _float(value: object) -> float | None:
    try:
        return float(str(value))
    except ValueError:
        return None


def _script_entry(s: ET.Element) -> dict[str, Any]:
    entry: dict[str, Any] = {"id": _clip(s.get("id"), 100), "output": _clip(s.get("output"))}
    # http-title's redirect target, for the redirect observation in normalize.
    redirect = s.find("elem[@key='redirect_url']")
    if redirect is not None and (redirect.text or "").strip():
        entry["redirect_url"] = _clip(redirect.text.strip())
    return entry


def parse_nmap_xml(text: str) -> dict[str, Any]:
    """Parse nmap ``-oX`` output into plain structured data. Raises
    ``NmapParseError`` on anything malformed, hostile or oversized."""
    if not isinstance(text, str) or not text.strip():
        raise NmapParseError("empty output")
    if len(text) > MAX_RAW_BYTES:
        raise NmapParseError("output too large")
    upper = text.upper()
    if "<!ENTITY" in upper or re.search(r"<!DOCTYPE[^>]*\[", upper):
        raise NmapParseError("DTD entity declarations are not allowed")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise NmapParseError(f"not valid XML: {exc}") from None
    if root.tag != "nmaprun":
        raise NmapParseError("not an nmap XML document")

    hosts: list[dict[str, Any]] = []
    for h in root.findall("host")[:MAX_HOSTS]:
        status = h.find("status")
        addrs = [
            {"address": _clip(a.get("addr"), 100), "type": _clip(a.get("addrtype"), 20)}
            for a in h.findall("address")
        ]
        names = [
            _clip(n.get("name"), 253) for n in h.findall("hostnames/hostname") if n.get("name")
        ]
        ports: list[dict[str, Any]] = []
        for p in h.findall("ports/port")[:MAX_PORTS_PER_HOST]:
            state = p.find("state")
            svc = p.find("service")
            entry: dict[str, Any] = {
                "port": _int(p.get("portid")),
                "protocol": _clip(p.get("protocol"), 10),
                "state": _clip(state.get("state") if state is not None else "unknown", 30),
                "reason": _clip(state.get("reason") if state is not None else "", 50),
            }
            if svc is not None:
                entry["service"] = {
                    "name": _clip(svc.get("name"), 100),
                    "product": _clip(svc.get("product"), 200),
                    "version": _clip(svc.get("version"), 200),
                    "extrainfo": _clip(svc.get("extrainfo"), 200),
                    "tunnel": _clip(svc.get("tunnel"), 20),
                    "cpe": [_clip(c.text, 200) for c in svc.findall("cpe")][:10],
                    # how nmap identified it: "probed" (a probe response matched) or
                    # "table" (the port number alone), and its confidence 0-10
                    "method": _clip(svc.get("method"), 20),
                    "conf": max(0, min(10, _int(svc.get("conf")))) if svc.get("conf") is not None else None,
                }
            scripts = [_script_entry(s) for s in p.findall("script")[:MAX_SCRIPTS_PER_PORT]]
            if scripts:
                entry["scripts"] = scripts
            ports.append(entry)
        host: dict[str, Any] = {
            "status": _clip(status.get("state") if status is not None else "unknown", 20),
            "addresses": addrs,
            "hostnames": names[:20],
            "ports": ports,
        }
        # nmap marks a host it gave up on at --host-timeout with
        # timedout="true" and writes no <ports> for it.
        if (h.get("timedout") or "").strip().lower() == "true":
            host["timed_out"] = True
        os_matches = [
            {"name": _clip(m.get("name"), 200), "accuracy": _int(m.get("accuracy"))}
            for m in h.findall("os/osmatch")[:5]
        ]
        if os_matches:
            host["os"] = os_matches
        host_scripts = [_script_entry(s) for s in h.findall("hostscript/script")[:MAX_SCRIPTS_PER_PORT]]
        if host_scripts:
            host["host_scripts"] = host_scripts
        hosts.append(host)

    up = down = total = 0
    elapsed = None
    stats = root.find("runstats")
    if stats is not None:
        counts = stats.find("hosts")
        if counts is not None:
            up, down, total = (_int(counts.get(k)) for k in ("up", "down", "total"))
        fin = stats.find("finished")
        if fin is not None:
            elapsed = _float(fin.get("elapsed"))
    # Which scan technique(s) nmap actually used (e.g. a connect-scan
    # fallback when unprivileged) - a scan with no port-scan phase at all
    # (the "ping" profile) legitimately has no <scaninfo> element.
    scan_types = sorted({
        _clip(si.get("type"), 20) for si in root.findall("scaninfo") if si.get("type")
    })
    summary: dict[str, Any] = {"hosts_up": up, "hosts_down": down, "hosts_total": total,
                               "elapsed_seconds": elapsed, "scan_types": scan_types}
    timed_out = sum(1 for host in hosts if host.get("timed_out"))
    if timed_out:  # present only when a host timed out, like "degraded"
        summary["hosts_timed_out"] = timed_out
    return {
        "scanner": "nmap",
        "version": _clip(root.get("version"), 30),
        "hosts": hosts,
        "summary": summary,
    }


# --- subprocess -------------------------------------------------------------

# --- the tool ---------------------------------------------------------------

class NmapTool:
    name = "nmap"
    description = (
        "Port, service and (with safe NSE categories) basic host reconnaissance via nmap. "
        "Profiles: " + ", ".join(PROFILES) + ". 'ports' (e.g. \"22,80,8000-8100\") works with "
        "profiles default and service. 'scripts' takes a list of NSE categories only. "
        "'aggressive' includes OS detection, which needs root/raw-socket privileges. Running "
        "unprivileged, nmap falls back to a connect scan (and skips OS detection) - the result "
        "reports this as degraded, it does not fail. Scan time grows with the "
        "port count and shrinks with the engagement's rate cap: a profile that cannot finish "
        "at that rate is refused (profile_too_slow), one that cannot finish before the "
        "authorization window ends is refused (window_too_short), and a host nmap gives up on "
        "is reported as host_timeout or degraded, never as a host with no open ports."
    )
    risk = Risk.ACTIVE_RECON  # baseline; risk_for refines it per invocation
    destructive = False
    allowed_parameters = frozenset({"profile", "ports", "scripts"})
    sensitive_parameters: frozenset[str] = frozenset()

    def __init__(
        self,
        max_rps: int,
        *,
        nmap_path: str = "nmap",
        host_timeout_s: int = 300,
        run_timeout_s: float = 900.0,
        max_host_timeout_s: int = DEFAULT_MAX_HOST_TIMEOUT_S,
        runner: Callable[..., ProcessResult] = run_subprocess,
        which: Callable[[str], str | None] = shutil.which,
        privilege: Callable[[], tuple[str | None, bool | None]] = probe_nmap_privilege,
        approve_ports_over: int = DEFAULT_APPROVE_PORTS_OVER,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        if isinstance(max_rps, bool) or not isinstance(max_rps, int) or max_rps < 1:
            raise ValueError(f"max_rps must be a positive integer, got {max_rps!r}")
        if (isinstance(approve_ports_over, bool) or not isinstance(approve_ports_over, int)
                or approve_ports_over < 1):
            raise ValueError(f"approve_ports_over must be a positive integer, got {approve_ports_over!r}")
        self.max_rps = max_rps
        self.approve_ports_over = approve_ports_over
        self._nmap_path = nmap_path
        # Both are floors; each call sizes its own timeouts above them.
        self._host_timeout = int(host_timeout_s)
        self._run_timeout = float(run_timeout_s)
        self._max_host_timeout = int(max_host_timeout_s)
        self._runner = runner
        self._which = which
        self._privilege = privilege
        self._clock = clock

    @classmethod
    def from_engagement(cls, engagement: Engagement, **kwargs: Any) -> "NmapTool":
        """Derive nmap's own rate limit from the engagement's ``max_rps`` and the
        approval-by-volume limit from ``approve_ports_over``."""
        kwargs.setdefault("approve_ports_over", engagement.intensity.approve_ports_over)
        return cls(engagement.intensity.max_rps, **kwargs)

    # -- availability guard ---------------------------------------------------
    def check_available(self) -> str | None:
        """Return the absolute path of nmap, or raise a clear error."""
        path = self._which(self._nmap_path)
        if not path:
            raise FileNotFoundError(
                f"nmap was not found ({self._nmap_path!r} is not on PATH). Install nmap "
                "(https://nmap.org/download) or configure its path; refusing to run."
            )
        return path

    # -- hooks used by the toolbox --------------------------------------------
    def parameter_schema(self) -> dict[str, dict[str, Any]]:
        """What ``validate_parameters`` accepts, as JSON-schema fragments built
        from the same constants. The ``ports`` syntax and its profile rule are
        left to ``validate_parameters``."""
        return {
            "profile": {"type": "string", "enum": list(PROFILES)},
            "ports": {"type": "string"},
            "scripts": {"type": "array", "items": {"type": "string", "enum": sorted(ALL_CATEGORIES)},
                        "minItems": 1, "maxItems": len(ALL_CATEGORIES)},
        }

    def validate_parameters(self, parameters: Mapping[str, Any]) -> str | None:
        profile = parameters.get("profile", DEFAULT_PROFILE)
        if not isinstance(profile, str) or profile not in PROFILES:
            return f"profile must be one of {sorted(PROFILES)}"
        if "ports" in parameters:
            ports = parameters["ports"]
            if profile not in PROFILES_ALLOWING_PORTS:
                return f"'ports' cannot be combined with profile {profile!r}"
            if not isinstance(ports, str) or len(ports) > 200 or not _PORTS_RE.fullmatch(ports):
                return "ports must look like 22,80,8000-8100"
            for part in ports.split(","):
                lo, _, hi = part.partition("-")
                nums = [int(lo)] + ([int(hi)] if hi else [])
                if any(n < 1 or n > 65535 for n in nums) or (hi and nums[0] > nums[1]):
                    return "ports out of range (1-65535) or reversed"
        if "scripts" in parameters:
            scripts = parameters["scripts"]
            if (not isinstance(scripts, list) or not scripts or len(scripts) > len(ALL_CATEGORIES)
                    or not all(isinstance(s, str) and s in ALL_CATEGORIES for s in scripts)):
                return f"scripts must be a non-empty list of NSE categories from {sorted(ALL_CATEGORIES)}"
        return None

    def _categories(self, parameters: Mapping[str, Any]) -> set[str]:
        return set(parameters.get("scripts", []) or [])

    @staticmethod
    def _requests_os_detection(parameters: Mapping[str, Any]) -> bool:
        # Only "aggressive" (-A) implies -O today; kept as its own check so a
        # future profile/parameter that also requests OS detection has one
        # place to extend, matching degraded_capabilities' own extensibility.
        return parameters.get("profile", DEFAULT_PROFILE) == "aggressive"

    def risk_for(self, parameters: Mapping[str, Any]) -> Risk:
        risk = PROFILES[parameters.get("profile", DEFAULT_PROFILE)][1]
        cats = self._categories(parameters)
        if cats & EXPLOIT_CATEGORIES:
            risk = max(risk, Risk.EXPLOIT)
        if cats & INTRUSIVE_CATEGORIES:
            risk = max(risk, Risk.INTRUSIVE)
        return risk

    def destructive_for(self, parameters: Mapping[str, Any]) -> bool:
        return bool(self._categories(parameters) & EXPLOIT_CATEGORIES)

    def approval_reason(self, parameters: Mapping[str, Any]) -> str | None:
        """Approval by volume: a call scanning more than ``approve_ports_over``
        ports per host needs the operator, whatever its risk."""
        count = self.port_count(parameters)
        if count > self.approve_ports_over:
            return f"{count} ports > {self.approve_ports_over}"
        return None

    def refusal_for(self, parameters: Mapping[str, Any]) -> str | None:
        """Refused before the gate and the approval prompt: a scan that cannot
        finish within ``max_host_timeout_s`` at ``max_rps``. Not in
        ``validate_parameters`` because it depends on the rate, not only on
        the parameter values."""
        too_slow = self._too_slow(parameters)
        return f"{PROFILE_TOO_SLOW}: {too_slow}" if too_slow else None

    def window_refusal(self, parameters: Mapping[str, Any], seconds_left: float) -> str | None:
        """Refused before the gate and the approval prompt: a scan whose
        estimate does not fit in the time left before its deadline."""
        too_long = self._too_long(parameters, seconds_left)
        return f"{WINDOW_TOO_SHORT}: {too_long}" if too_long else None

    def _too_long(self, parameters: Mapping[str, Any], seconds_left: float) -> str | None:
        estimate = self.estimate_seconds(parameters)
        if estimate <= seconds_left:
            return None
        profile = parameters.get("profile", DEFAULT_PROFILE)
        return (
            f"profile {profile!r} scans {self.port_count(parameters)} ports per host; at max_rps "
            f"{self.max_rps} that needs about {estimate}s, but only {max(0, int(seconds_left))}s are "
            "left before the deadline, so nmap was not started. Use the 'quick' profile or a shorter "
            "'ports' list, or plan a longer window."
        )

    def _too_slow(self, parameters: Mapping[str, Any]) -> str | None:
        estimate = self.estimate_seconds(parameters)
        if estimate <= self._max_host_timeout:
            return None
        profile = parameters.get("profile", DEFAULT_PROFILE)
        return (
            f"profile {profile!r} scans {self.port_count(parameters)} ports per host; at max_rps "
            f"{self.max_rps} that needs about {estimate}s, over the {self._max_host_timeout}s limit, "
            "so nmap was not started. Use the 'quick' profile, a shorter 'ports' list, or an "
            "engagement with a higher max_rps."
        )

    # -- timeout sizing ---------------------------------------------------------
    @staticmethod
    def port_count(parameters: Mapping[str, Any]) -> int:
        """How many ports this call scans per host: the ports 'ports' lists
        (ranges expanded, overlaps counted once), else the profile's count."""
        if "ports" in parameters:
            ports: set[int] = set()
            for part in str(parameters["ports"]).split(","):
                lo, _, hi = part.partition("-")
                ports.update(range(int(lo), int(hi or lo) + 1))
            return len(ports)
        return PROFILE_PORT_COUNTS[parameters.get("profile", DEFAULT_PROFILE)]

    def coverage_of(self, parameters: Mapping[str, Any], scan_types: list[str]) -> dict[str, Any]:
        """What this call assessed, for the report's Assessment coverage
        section: the profile, the TCP ports per host, the detection the
        profile adds, the scripts and the scan types nmap used. TCP only."""
        profile = parameters.get("profile", DEFAULT_PROFILE)
        flags = PROFILES[profile][0]
        return {
            "profile": profile,
            "protocol": "tcp",
            "ports": self.port_count(parameters),
            "ports_list": parameters.get("ports"),
            "service_detection": "-sV" in flags or "-A" in flags,
            "os_detection": "-A" in flags,
            "default_scripts": "-A" in flags,
            "script_categories": sorted(self._categories(parameters)),
            "scripts": list(FIXED_SERVICE_SCRIPTS) if profile in PROFILES_WITH_FIXED_SCRIPTS else [],
            "scan_types": list(scan_types),
        }

    @staticmethod
    def _runs_service_detection(parameters: Mapping[str, Any]) -> bool:
        flags = PROFILES[parameters.get("profile", DEFAULT_PROFILE)][0]
        return "-sV" in flags or "-A" in flags

    def estimate_seconds(self, parameters: Mapping[str, Any]) -> int:
        """Seconds one host needs for this call at ``max_rps``: the paced port
        scan, the fixed allowances, then the latency margin and slack."""
        flags = PROFILES[parameters.get("profile", DEFAULT_PROFILE)][0]
        seconds = math.ceil(self.port_count(parameters) * PROBES_PER_PORT / self.max_rps)
        if "-A" in flags:
            seconds += AGGRESSIVE_ALLOWANCE_S
        elif "-sV" in flags:
            seconds += SERVICE_DETECTION_ALLOWANCE_S
        if self._categories(parameters):
            seconds += SCRIPTS_ALLOWANCE_S
        return math.ceil(seconds * LATENCY_FACTOR) + SLACK_S

    def host_timeout_for(self, parameters: Mapping[str, Any], seconds_left: float | None = None) -> int:
        """``--host-timeout`` for this call: the estimate, never below the
        constructor's ``host_timeout_s``. With ``seconds_left`` (the time to the
        deadline), it is also kept below the capped subprocess timeout: by
        what the estimate leaves of it, at least ``DEADLINE_XML_MARGIN_S`` and
        at most ``RUN_TIMEOUT_MARGIN_S``."""
        host = max(self._host_timeout, self.estimate_seconds(parameters))
        if seconds_left is None:
            return host
        run = self.run_timeout_for(parameters, seconds_left)
        margin = min(RUN_TIMEOUT_MARGIN_S,
                     max(DEADLINE_XML_MARGIN_S, run - self.estimate_seconds(parameters)))
        return max(1, min(host, math.floor(run - margin)))

    def run_timeout_for(self, parameters: Mapping[str, Any], seconds_left: float | None = None) -> float:
        """Subprocess timeout for this call: always above ``--host-timeout``,
        never below the constructor's ``run_timeout_s``, and never past the
        time left before the deadline when ``seconds_left`` is given."""
        run = max(self._run_timeout,
                  float(max(self._host_timeout, self.estimate_seconds(parameters)) + RUN_TIMEOUT_MARGIN_S))
        return run if seconds_left is None else max(0.0, min(run, float(seconds_left)))

    # -- argv -----------------------------------------------------------------
    @staticmethod
    def target_problem(target: object) -> str | None:
        """Defense in depth: the gate already approved the target, but the wrapper
        still refuses anything that could be read as an option, a second host,
        or an nmap octet range."""
        return argv_target_problem(target)

    def build_argv(self, nmap: str, target: str, parameters: Mapping[str, Any],
                   host_timeout: int | None = None) -> list[str]:
        profile = parameters.get("profile", DEFAULT_PROFILE)
        if host_timeout is None:
            host_timeout = self.host_timeout_for(parameters)
        argv = [
            nmap,
            "-oX", "-",
            "--no-stylesheet",
            "-n",  # never resolve - target is always the gate-approved IP
            "--max-rate", str(self.max_rps),
            "--host-timeout", f"{host_timeout}s",
            *PROFILES[profile][0],
        ]
        if "ports" in parameters:
            argv += ["-p", parameters["ports"]]
        scripts = sorted(self._categories(parameters))
        if profile in PROFILES_WITH_FIXED_SCRIPTS:
            scripts += [s for s in FIXED_SERVICE_SCRIPTS if s not in scripts]
        if scripts:
            argv.append("--script=" + ",".join(scripts))
        argv += ["--", target]
        return argv

    # -- run ------------------------------------------------------------------
    @staticmethod
    def open_tcp_ports(findings: object) -> dict[str, list[int]]:
        """The open TCP ports of each host this scan finished (``op06d.tools``'s
        ``open_tcp_ports`` hook): every host that was up and not skipped at
        --host-timeout, by its first address, with an empty list when no TCP
        port was open. Pure: reads the parsed result only."""
        out: dict[str, list[int]] = {}
        hosts = findings.get("hosts") if isinstance(findings, dict) else None
        for host in hosts if isinstance(hosts, list) else []:
            if not isinstance(host, dict) or host.get("status") != "up" or host.get("timed_out"):
                continue
            addresses = [a.get("address") for a in host.get("addresses") or []
                         if isinstance(a, dict) and a.get("type") in ("ipv4", "ipv6") and a.get("address")]
            if not addresses:
                continue
            ports = out.setdefault(str(addresses[0]), [])
            for p in host.get("ports") or []:
                if (isinstance(p, dict) and p.get("state") == "open" and p.get("protocol") == "tcp"
                        and isinstance(p.get("port"), int) and p["port"] not in ports):
                    ports.append(p["port"])
        return out

    def run(self, target: str, parameters: Mapping[str, Any], *, hostname: str | None = None,
            deadline: datetime | None = None) -> ToolOutput:
        try:
            return self._run(target, parameters, hostname, deadline)
        except Exception as exc:  # a wrapper bug must not kill the loop
            return _error("wrapper_error", f"{type(exc).__name__}: {exc}")

    def _run(self, target: str, parameters: Mapping[str, Any], hostname: str | None = None,
             deadline: datetime | None = None) -> ToolOutput:
        problem = self.validate_parameters(parameters) or self.target_problem(target)
        if problem:
            return _error("invalid_input", problem)
        too_slow = self._too_slow(parameters)  # the toolbox refuses this first (refusal_for)
        if too_slow:
            return _error(PROFILE_TOO_SLOW, too_slow)
        left = seconds_left(deadline, self._clock()) if deadline is not None else None
        too_long = self._too_long(parameters, left) if left is not None else None
        if too_long:  # the toolbox refuses this first (window_refusal)
            return _error(WINDOW_TOO_SHORT, too_long)
        profile = parameters.get("profile", DEFAULT_PROFILE)
        port_count = self.port_count(parameters)
        try:
            nmap = self.check_available()
        except FileNotFoundError as exc:
            return _error("nmap_not_found", str(exc))
        raw_nmap, privileged = self._privilege()
        host_timeout = self.host_timeout_for(parameters, left)
        run_timeout = self.run_timeout_for(parameters, left)
        capped = left is not None and run_timeout < self.run_timeout_for(parameters)
        argv = self.build_argv(raw_nmap or nmap, target, parameters, host_timeout)

        # nmap gets only the tool allowlist and an empty per-run HOME (no ~/.nmap
        # can change its data files or NSE scripts). NMAP_PRIVILEGED reaches it with
        # the capable copy, or when the operator set it (probe_nmap_privilege counts on it).
        extra: dict[str, str] = {}
        if raw_nmap:
            extra["NMAP_PRIVILEGED"] = "1"
        elif "NMAP_PRIVILEGED" in os.environ:
            extra["NMAP_PRIVILEGED"] = os.environ["NMAP_PRIVILEGED"]
        try:
            with tool_home("nmap") as home:
                proc = self._runner(argv, run_timeout, env=tool_environment(home=home, extra=extra))
        except subprocess.TimeoutExpired as exc:
            partial = exc.stdout if isinstance(exc.stdout, bytes) else b""
            if capped:
                return _error(DEADLINE_REACHED, f"nmap was stopped at its deadline after {run_timeout:.0f}s",
                              raw=partial.decode("utf-8", errors="replace"))
            return _error("timeout", f"nmap did not finish within {run_timeout:.0f}s",
                          raw=partial.decode("utf-8", errors="replace"))
        except FileNotFoundError:
            return _error("nmap_not_found", f"could not execute {nmap!r}; refusing to run")
        except OSError as exc:
            return _error("exec_failed", f"could not start nmap: {exc}")

        stdout = proc.stdout.decode("utf-8", errors="replace")
        stderr = proc.stderr.decode("utf-8", errors="replace")
        if len(proc.stdout) > MAX_RAW_BYTES:
            return _error("output_too_large", f"nmap output exceeded {MAX_RAW_BYTES} bytes",
                          raw=stdout[:MAX_RAW_BYTES])
        if "failed to resolve" in stderr.lower():
            return _error("resolution_failed", f"nmap could not resolve the target: {_clip(stderr, 300)}",
                          raw=stdout)
        if proc.returncode != 0 and not stdout.strip():
            return _error("nmap_failed", f"nmap exited with {proc.returncode}: {_clip(stderr, 300)}")
        try:
            findings = parse_nmap_xml(stdout)
        except NmapParseError as exc:
            return _error("malformed_output", f"could not parse nmap output: {exc}", raw=stdout)

        # Capture stderr warnings whenever present, not only on a
        # non-zero exit - a degraded-but-successful run (exit 0) used to
        # report status=ok with no signal at all.
        warnings: list[str] = []
        stripped_stderr = stderr.strip()
        if stripped_stderr:
            warnings.append(_clip(stripped_stderr, 500))
        if proc.returncode != 0:
            warnings.append(f"nmap exited with {proc.returncode}")
        if warnings:
            findings["warnings"] = warnings

        if hostname:
            findings["target_hostname"] = hostname  # which name this pinned IP was
        findings["coverage"] = self.coverage_of(parameters, findings["summary"].get("scan_types", []))

        # Connect-scan fallback: no raw sockets means a connect scan and
        # host discovery over TCP 80/443 only. scaninfo shows it for a port
        # scan; the ping profile has no scaninfo, so the process's own
        # privilege decides there.
        scan_types = findings["summary"].get("scan_types", [])
        fell_back_to_connect = "connect" in scan_types and "syn" not in scan_types
        if fell_back_to_connect:
            _add_degraded(findings, ["syn_scan", "host_discovery"], CONNECT_SCAN_REASON)
        elif profile == "ping" and privileged is False:
            _add_degraded(findings, ["host_discovery"], CONNECT_SCAN_REASON)

        # Privilege-degradation surfacing. The only case today that
        # requests OS detection is the aggressive profile; if it was asked
        # for but no up host carries an "os" result, that is either a
        # connect-scan fallback (confirmed: nmap prints nothing to stderr for
        # this on the pinned lab version) or, on some other build, an actual
        # stderr privilege warning - either is sufficient on its own.
        up_hosts = [h for h in findings["hosts"] if h["status"] == "up"]
        if self._requests_os_detection(parameters) and up_hosts and not any("os" in h for h in up_hosts):
            stderr_signals_privilege = bool(_PRIVILEGE_WARNING_RE.search(stderr))
            if fell_back_to_connect or stderr_signals_privilege:
                reasons = []
                if fell_back_to_connect:
                    reasons.append("the scan fell back from a SYN to a connect scan (scaninfo type=connect)")
                if stderr_signals_privilege:
                    reasons.append("nmap reported a root-privilege warning")
                _add_degraded(findings, ["os_detection"], (
                    "OS detection (requested via the 'aggressive' profile) was not performed: "
                    + "; ".join(reasons) + " - likely running without root/raw-socket privileges."
                ))

        # A host nmap skipped at --host-timeout has no port results;
        # that must not read as "no open ports".
        timed_out = [h for h in findings["hosts"] if h.get("timed_out")]
        if timed_out:
            addresses = [a["address"] for h in timed_out for a in h["addresses"][:1]]
            named = ", ".join(addresses[:5]) + (f" and {len(addresses) - 5} more" if len(addresses) > 5 else "")
            capabilities = ["port_scan"] if port_count else ["host_discovery"]
            if self._runs_service_detection(parameters):
                capabilities.append("service_detection")
            reason = (
                f"nmap skipped {len(timed_out)} host(s) ({named or 'address not reported'}) at "
                f"--host-timeout {host_timeout}s before the scan finished (profile {profile!r}, "
                f"{port_count} ports per host, max_rps {self.max_rps}). No port or service results "
                "were recorded for them, so the absence of findings does not mean no ports are "
                "open."
            )  # the report adds the remedy, which depends on the planner
            _add_degraded(findings, capabilities, reason)
            if not [h for h in up_hosts if not h.get("timed_out")]:
                findings["status"] = "error"
                findings["error"] = {
                    "code": "host_timeout",
                    "message": f"every host that responded was skipped at --host-timeout "
                               f"{host_timeout}s; the scan is incomplete and reported no ports",
                }
                return ToolOutput(findings, raw=stdout, status="host_timeout")

        if not up_hosts:
            findings["status"] = "error"
            findings["error"] = {"code": "host_unreachable",
                                 "message": "no host responded (down, filtered or unreachable)"}
            return ToolOutput(findings, raw=stdout, status="host_unreachable")
        return ToolOutput(findings, raw=stdout, status="ok")


def build(context: "BuildContext") -> NmapTool:
    """The nmap plugin's constructor (``op06d.plugins.nmap``), called only by
    ``op06d.registry.build_tools``: nmap configured from the engagement."""
    return NmapTool.from_engagement(context.engagement, **context.options_for("nmap"))
