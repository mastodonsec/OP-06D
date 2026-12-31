# SPDX-License-Identifier: AGPL-3.0-or-later
"""The httpx plugin: HTTP(S) probing of the open TCP ports nmap found.

ProjectDiscovery's httpx (not the Python HTTP library of the same name) is
run against the gate-pinned address of one target, on exactly the open TCP
ports this run's port scans found there. The fixed plan runs it once per listed
host name (and on a listed IP by ``intensity.name_and_ip``). For each port it records whether
the port answers HTTPS, HTTP or neither, the status code, page title,
Server header, detected technologies and, over HTTPS, the TLS version,
cipher and certificate subject, issuer and expiry.

The tool class, its parser, its normalizer and its ``ToolPlugin`` all live
here: nothing else in OP-06D names httpx.

The gate rules, as for every tool (``op06d.tools``):

* **Target.** ``run`` gets the address the gate pinned and puts only that in
  the argv (``-u``), with ``-allow`` limiting httpx to it. A hostname target
  is sent only as the ``Host`` header and the TLS SNI name, never resolved or
  connected to.
* **Ports.** The toolbox passes the open TCP ports earlier actions of this
  run found on that address (``open_ports_from_run``); the planner cannot
  set them, since httpx takes no parameters. With none, the toolbox refuses
  the action before the gate (``no_open_ports``).
* **Rate.** ``-rl`` is the engagement's ``max_rps``; ``-t`` (concurrent
  requests) is bounded the same way as nuclei's: at most 10, at most max_rps.
* **Redirects** are never followed (no ``-fr``/``-fhr``): the Location header
  is recorded. A redirect to another host is noted and the site there is
  not assessed; a same-host redirect is a ``redirect_not_followed`` note,
  as for nmap's http-title.
* **Environment.** httpx gets the tool environment allowlist only, with
  ``HOME`` and ``XDG_CONFIG_HOME`` pointed at a fresh per-run directory and
  an empty wrapper-owned ``-config``, so no ambient httpx or ProjectDiscovery
  configuration or credentials are read. The update check is disabled.
* **Identity.** Before probing, ``run`` asks the binary for its version
  (``-version``) and refuses to go on unless it is ProjectDiscovery's httpx.
  The image installs it at the path in ``OP06D_HTTPX``.
* **Window.** A probe that would not finish in the time left is refused
  before the gate, sized for the ports it would probe, and the subprocess
  timeout is capped at the deadline.
"""

from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import shutil
import subprocess
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Callable, Mapping, Sequence
from urllib.parse import urlsplit

from op06d.engagement import Engagement
from op06d.plugins import httpx_identity
from op06d.normalize import (
    Asset,
    Category,
    Finding,
    NormalizationIssue,
    Provenance,
    Severity,
    for_host_name,
    redirect_target_issue,
    same_host_redirect,
    tool_finding,
    tool_issue,
)
from op06d.report import NOT_RECORDED
from op06d.target_health import KIND_PORT, NO_ANSWER, connection_state, failed_connection, no_answer
from op06d.toolplugin import PER_ENTRY, PlanStep, ToolPlugin
from op06d.tools import (
    DEADLINE_REACHED,
    WINDOW_TOO_SHORT,
    ProcessResult,
    Risk,
    ToolOutput,
    clip as _clip,
    run_subprocess,
    seconds_left,
    tool_environment,
    tool_error as _error,
    tool_home,
)

if TYPE_CHECKING:
    from op06d.toolplugin import BuildContext

NAME = "httpx"
# Where the image installs ProjectDiscovery's httpx; "httpx" on PATH otherwise.
PATH_ENV = "OP06D_HTTPX"
PORTS_FROM_RUN = "probe the open TCP ports nmap found for this address in this run"

MAX_RAW_BYTES = 5_000_000
MAX_RESULTS = 2_000
REQUEST_TIMEOUT_S = 10
RETRIES = 1
# Fixed costs of one call: the version check and httpx's own start-up.
STARTUP_SECONDS = 15
IDENTITY_TIMEOUT_S = 30
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_LOG_LEVEL_RE = re.compile(r"\[(FTL|ERR)\]\s*(.*)")


def _host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _port_of(d: Mapping[str, Any]) -> int | None:
    raw = d.get("port")
    if isinstance(raw, str) and raw.isdigit():
        return int(raw)
    if isinstance(raw, int) and not isinstance(raw, bool):
        return raw
    try:
        parts = urlsplit(str(d.get("url") or ""))
        return parts.port or {"http": 80, "https": 443}.get(parts.scheme)
    except ValueError:
        return None


def _input_port(d: Mapping[str, Any]) -> int | None:
    """The port in the record's ``input`` (``host:port`` or a URL), if it names one.
    httpx 1.13.1 puts the bare ``-u`` value there, which names none."""
    raw = d.get("input")
    if not isinstance(raw, str) or not raw:
        return None
    try:
        return urlsplit(raw if "://" in raw else f"//{raw}").port
    except ValueError:
        return None


def _int_or_none(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _tls_of(tls: object) -> dict[str, Any] | None:
    if not isinstance(tls, dict):
        return None
    out: dict[str, Any] = {}
    for key in ("tls_version", "cipher", "subject_cn", "subject_dn", "issuer_cn", "issuer_dn",
                "not_before", "not_after", "sni"):
        if tls.get(key):
            out[key] = _clip(tls[key], 300)
    names = tls.get("subject_an")
    if isinstance(names, list):
        out["subject_an"] = [_clip(n, 253) for n in names][:20]
    for key in ("self_signed", "mismatched", "expired"):
        if isinstance(tls.get(key), bool):
            out[key] = tls[key]
    return out or None


# --- parsing ----------------------------------------------------------------

def parse_httpx_jsonl(text: str) -> tuple[list[dict[str, Any]], int]:
    """Parse ``-json`` output with ``-probe``: one JSON object per probed URL,
    ``failed: true`` for a port that answered neither HTTPS nor HTTP. Returns
    (results, number of unparseable non-empty lines)."""
    results: list[dict[str, Any]] = []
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
        if not isinstance(d, dict) or not isinstance(d.get("url"), str):
            bad += 1
            continue
        if len(results) >= MAX_RESULTS:
            break
        url = _clip(d["url"], 500)
        entry: dict[str, Any] = {"url": url, "host": _host_of(d["url"]), "port": _port_of(d)}
        if d.get("failed") is True:
            entry.update(failed=True, error=_clip(d.get("error"), 300), input_port=_input_port(d))
        else:
            tech = d.get("tech")
            entry.update(
                failed=False,
                scheme=_clip(d.get("scheme") or urlsplit(d["url"]).scheme, 10).lower(),
                status_code=_int_or_none(d.get("status_code")),
                title=_clip(d.get("title"), 300),
                server=_clip(d.get("webserver"), 300),
                technologies=[_clip(t, 100) for t in tech][:30] if isinstance(tech, list) else [],
                content_type=_clip(d.get("content_type"), 100),
                content_length=_int_or_none(d.get("content_length")),
                location=_clip(d.get("location"), 500),
            )
            tls = _tls_of(d.get("tls"))
            if tls:
                entry["tls"] = tls
        results.append(entry)
    return results, bad


def failure_cause(stderr: str) -> str:
    """Why httpx exited non-zero, as words: its own fatal or error line."""
    for level in ("FTL", "ERR"):
        for line in stderr.splitlines():
            m = _LOG_LEVEL_RE.search(_ANSI_RE.sub("", line).strip())
            if m and m.group(1) == level:
                text = " ".join(m.group(2).split()).rstrip(".:;,")
                if text:
                    return text if len(text) <= 200 else text[:197].rstrip() + "..."
    return "httpx reported an error (details are kept in the evidence)"


def _same_address(host: str, target: str) -> bool:
    try:
        return ipaddress.ip_address(host) == ipaddress.ip_address(target)
    except ValueError:
        return False


# --- the tool ---------------------------------------------------------------

class HttpxTool:
    name = NAME
    description = (
        "HTTP(S) probe via ProjectDiscovery httpx of the open TCP ports nmap found on the target's "
        "address earlier in this run: for each port, whether it answers HTTPS, HTTP or neither, the "
        "status code, page title, Server header, detected technologies and, over HTTPS, the TLS "
        "version, cipher and certificate subject and expiry. It takes no parameters: the ports come "
        "from this run's port scans, never from the planner, so run nmap on the target first. "
        "Redirects are not followed."
    )
    risk = Risk.ACTIVE_RECON
    destructive = False
    allowed_parameters: frozenset[str] = frozenset()
    sensitive_parameters: frozenset[str] = frozenset()
    open_ports_from_run = PORTS_FROM_RUN

    def __init__(
        self,
        max_rps: int,
        *,
        httpx_path: str | None = None,
        run_timeout_s: float = 600.0,
        request_timeout_s: int = REQUEST_TIMEOUT_S,
        runner: Callable[..., ProcessResult] = run_subprocess,
        which: Callable[[str], str | None] = shutil.which,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        if isinstance(max_rps, bool) or not isinstance(max_rps, int) or max_rps < 1:
            raise ValueError(f"max_rps must be a positive integer, got {max_rps!r}")
        self.max_rps = max_rps
        self._httpx_path = httpx_path or os.environ.get(PATH_ENV) or "httpx"
        self._run_timeout = float(run_timeout_s)
        self._request_timeout = int(request_timeout_s)
        self._runner, self._which, self._clock = runner, which, clock

    @classmethod
    def from_engagement(cls, engagement: Engagement, **kwargs: Any) -> "HttpxTool":
        """Rate limit from ``intensity.max_rps``."""
        return cls(engagement.intensity.max_rps, **kwargs)

    # -- hooks used by the toolbox --------------------------------------------
    def check_available(self) -> str:
        path = self._which(self._httpx_path)
        if not path:
            raise FileNotFoundError(
                f"httpx was not found ({self._httpx_path!r} is not on PATH). Install ProjectDiscovery's "
                "httpx (https://github.com/projectdiscovery/httpx) or set its path in "
                f"{PATH_ENV}; refusing to run."
            )
        return path

    def parameter_schema(self) -> dict[str, dict[str, Any]]:
        return {}

    def validate_parameters(self, parameters: Mapping[str, Any]) -> str | None:
        if parameters:
            return "httpx takes no parameters: it probes the open TCP ports this run found"
        return None

    @staticmethod
    def target_problem(target: object) -> str | None:
        """Only the pinned address: one IP literal, never a name or a range."""
        if not isinstance(target, str):
            return "target must be an IP address"
        try:
            ipaddress.ip_address(target)
        except ValueError:
            return "httpx probes one IP address (the gate-pinned address), not a name or a range"
        return None

    def concurrency(self) -> int:
        return max(1, min(self.max_rps, 10))

    @staticmethod
    def http_services(findings: object) -> dict[str, list[tuple[str, int]]] | None:
        """The HTTP(S) services an ok probe confirmed on its pinned address, as
        ``(scheme, port)``: each port that answered HTTPS or HTTP, with the
        scheme it answered. The toolbox keeps them for tools that work on
        them (``http_services_from_run``), under the host name it requested."""
        if not isinstance(findings, dict) or findings.get("status") == "error":
            return None
        target, results = findings.get("target"), findings.get("results")
        if not isinstance(target, str) or not isinstance(results, list):
            return None
        return {target: [(r["scheme"], r["port"]) for r in results
                         if isinstance(r, dict) and r.get("answered") is True
                         and r.get("scheme") in ("http", "https") and isinstance(r.get("port"), int)]}

    def estimate_seconds(self, ports: int) -> int:
        """Worst case for ``ports`` ports: each answers neither scheme, so HTTPS
        then HTTP each time out ``RETRIES + 1`` times, ``concurrency`` ports at
        a time; plus the version check and start-up."""
        batches = math.ceil(max(1, ports) / self.concurrency())
        per_port = 2 * (RETRIES + 1) * self._request_timeout
        return STARTUP_SECONDS + batches * per_port

    def window_refusal(self, parameters: Mapping[str, Any], seconds_left: float, *,
                       open_ports: Sequence[int] | None = None) -> str | None:
        """Refused before the gate when the probe would not finish in
        ``seconds_left``: sized for ``open_ports`` when the toolbox knows them,
        else for one port."""
        short = self._too_short(len(open_ports) if open_ports else 1, seconds_left)
        return f"{WINDOW_TOO_SHORT}: {short}" if short else None

    def _too_short(self, ports: int, seconds_left: float) -> str | None:
        need = self.estimate_seconds(ports)
        if seconds_left >= need:
            return None
        return (f"httpx needs about {need}s to probe {ports} port(s), but only {max(0, int(seconds_left))}s "
                "are left before the deadline, so httpx was not started. Plan a longer window.")

    def run_timeout_for(self, ports: int, seconds_left: float | None = None) -> float:
        """Twice the estimate, at most ``run_timeout_s``, capped at the time left."""
        timeout = min(self._run_timeout, 2.0 * self.estimate_seconds(ports))
        return timeout if seconds_left is None else max(0.0, min(timeout, seconds_left))

    # -- argv -----------------------------------------------------------------
    def build_argv(self, httpx: str, target: str, ports: Sequence[int], hostname: str | None = None,
                   *, config_path: str) -> list[str]:
        """Pure. ``target`` is the pinned IP and the only host httpx may
        contact (``-u`` and ``-allow``); ``ports`` are this run's open TCP ports."""
        argv = [
            httpx, "-config", config_path,
            "-u", target, "-p", ",".join(str(p) for p in ports), "-allow", target,
            "-json", "-silent", "-no-color", "-no-stdin", "-disable-update-check",
            "-probe", "-sc", "-title", "-server", "-td", "-tls-grab", "-location", "-ct", "-cl",
            "-rl", str(self.max_rps), "-t", str(self.concurrency()),
            "-timeout", str(self._request_timeout), "-retries", str(RETRIES),
        ]
        if hostname:
            # The pinned IP is what httpx connects to; the name only addresses the site.
            argv += ["-H", f"Host: {hostname}", "-sni", hostname]
        return argv

    @staticmethod
    def version_argv(httpx: str) -> list[str]:
        return [httpx, "-version", "-disable-update-check", "-no-color"]

    # -- run ------------------------------------------------------------------
    def run(self, target: str, parameters: Mapping[str, Any], *, hostname: str | None = None,
            deadline: datetime | None = None, open_ports: Sequence[int] = ()) -> ToolOutput:
        try:
            return self._run(target, parameters, hostname, deadline, open_ports)
        except Exception as exc:  # a wrapper bug must not kill the loop
            return _error("wrapper_error", f"{type(exc).__name__}: {exc}")

    def _identify(self, httpx: str, env: Mapping[str, str]) -> tuple[str | None, str]:
        """``(version, "")`` for ProjectDiscovery's httpx, else ``(None, why)``."""
        try:
            proc = self._runner(self.version_argv(httpx), IDENTITY_TIMEOUT_S, env=env)
        except subprocess.TimeoutExpired:
            return None, f"{httpx} -version did not answer within {IDENTITY_TIMEOUT_S}s"
        version = httpx_identity.projectdiscovery_httpx_version(
            (proc.stdout + proc.stderr).decode("utf-8", errors="replace"))
        if proc.returncode != 0 or version is None:
            return None, (f"{httpx} is not ProjectDiscovery's httpx (its -version output has no "
                          "projectdiscovery.io banner line and Current Version line); refusing to run")
        return version, ""

    def _run(self, target: str, parameters: Mapping[str, Any], hostname: str | None,
             deadline: datetime | None, open_ports: Sequence[int]) -> ToolOutput:
        problem = self.validate_parameters(parameters) or self.target_problem(target)
        if problem:
            return _error("invalid_input", problem)
        ports = sorted(set(open_ports or ()))
        if not ports or not all(isinstance(p, int) and not isinstance(p, bool) and 1 <= p <= 65535
                                for p in ports):
            return _error("invalid_input", "httpx needs the open TCP ports this run found on the "
                                           "target; none were given")
        left = seconds_left(deadline, self._clock()) if deadline is not None else None
        short = self._too_short(len(ports), left) if left is not None else None
        if short:  # the toolbox refuses this first (window_refusal)
            return _error(WINDOW_TOO_SHORT, short)
        run_timeout = self.run_timeout_for(len(ports), left)
        capped = left is not None and run_timeout < self.run_timeout_for(len(ports))
        try:
            httpx = self.check_available()
        except FileNotFoundError as exc:
            return _error("httpx_not_found", str(exc))

        try:
            with tool_home(NAME) as home:
                config_path = os.path.join(home, "config.yaml")
                with open(config_path, "w", encoding="utf-8"):
                    pass  # empty: no ambient httpx configuration is read
                env = tool_environment(home=home, extra={"XDG_CONFIG_HOME": home})
                version, why = self._identify(httpx, env)
                if version is None:
                    return _error("httpx_not_projectdiscovery", why)
                argv = self.build_argv(httpx, target, ports, hostname, config_path=config_path)
                proc = self._runner(argv, run_timeout, env=env)
        except subprocess.TimeoutExpired as exc:
            partial = exc.stdout if isinstance(exc.stdout, bytes) else b""
            text = partial.decode("utf-8", errors="replace")
            if capped:
                return _error(DEADLINE_REACHED, f"httpx was stopped at its deadline after {run_timeout:.0f}s",
                              raw=text)
            return _error("timeout", f"httpx did not finish within {run_timeout:.0f}s", raw=text)
        except FileNotFoundError:
            return _error("httpx_not_found", f"could not execute {httpx!r}; refusing to run")
        except OSError as exc:
            return _error("exec_failed", f"could not start httpx: {exc}")

        stdout = proc.stdout.decode("utf-8", errors="replace")
        stderr = proc.stderr.decode("utf-8", errors="replace")
        if len(proc.stdout) > MAX_RAW_BYTES:
            return _error("output_too_large", f"httpx output exceeded {MAX_RAW_BYTES} bytes",
                          raw=stdout[:MAX_RAW_BYTES])
        if proc.returncode != 0:
            where = f"{hostname} ({target})" if hostname else target
            return _error("httpx_failed",
                          f"httpx on {where} exited with code {proc.returncode}: {failure_cause(stderr)}. "
                          "No results from this action should be relied on.",
                          raw={"stdout": stdout, "stderr": _clip(stderr, 4_000)})
        parsed, bad = parse_httpx_jsonl(stdout)
        if bad and not parsed:
            return _error("malformed_output", f"{bad} output line(s) were not httpx JSON results", raw=stdout)

        wanted = set(ports)
        on_target: list[dict[str, Any]] = []
        strays: list[dict[str, Any]] = []  # failures on the address that name no probed port
        off_urls: set[str] = set()
        for r in parsed:
            if not _same_address(r["host"], target):
                off_urls.add(r["url"])
            elif r["port"] in wanted:
                on_target.append(r)
            elif r["failed"]:
                # A failure carries no response from anywhere. httpx names the
                # scheme's default port when it drops a probed one from the URL
                # (port 80 tried over HTTPS reads https://<ip>:443).
                if r.get("input_port") in wanted:
                    on_target.append({**r, "port": r["input_port"]})
                else:
                    strays.append(r)
            else:
                off_urls.add(r["url"])
        off = sorted(off_urls)
        by_port: dict[int, dict[str, Any]] = {}
        for r in on_target:
            known = by_port.get(r["port"])
            # One entry per port: an answer wins over a failure, HTTPS over HTTP.
            if known is None or (known["failed"] and not r["failed"]) or (
                    not r["failed"] and not known["failed"] and r.get("scheme") == "https"):
                by_port[r["port"]] = r
        if strays:
            # Each probed port httpx gave no record of its own gets the failure:
            # with one port probed, that port; with several, every such port.
            stray = next((s for s in strays if connection_state(s["error"])), strays[0])
            for port in ports:
                by_port.setdefault(port, {**stray, "port": port})
        results = []
        for port in ports:
            r = by_port.get(port)
            if r is None:
                results.append({"port": port, "answered": False, "error": "no response"})
            elif r["failed"]:
                results.append({"port": port, "answered": False, "url": r["url"], "error": r["error"]})
            else:
                results.append({"answered": True, **{k: v for k, v in r.items() if k not in ("failed", "host")}})
        answered = [r for r in results if r["answered"]]
        result: dict[str, Any] = {
            "scanner": NAME,
            "version": version,
            "target": target,
            "ports": ports,
            "results": results,
            "summary": {
                "ports": len(ports),
                "https": sum(r.get("scheme") == "https" for r in answered),
                "http": sum(r.get("scheme") == "http" for r in answered),
                "no_http": len(results) - len(answered),
                "unparsed_lines": bad,
                "off_target": len(off),
            },
            "coverage": {"ports": ports, "follows_redirects": False},
        }
        if hostname:
            result["target_hostname"] = hostname  # which name this pinned IP was
        if off:
            result["status"] = "error"
            result["error"] = {
                "code": "off_target_activity",
                "message": "httpx produced results for hosts or ports other than the approved ones; "
                           "those results were removed and need review.",
            }
            result["off_target_hosts"] = [_clip(u, 300) for u in off[:20]]
            return ToolOutput(result, raw=stdout, status="off_target_activity")
        return ToolOutput(result, raw=stdout, status="ok")


def build(context: "BuildContext") -> HttpxTool:
    """The httpx plugin's constructor, called only by ``op06d.registry.build_tools``."""
    return HttpxTool.from_engagement(context.engagement, **context.options_for(NAME))


# --- normalization ------------------------------------------------------------

def _title(r: Mapping[str, Any]) -> str:
    scheme = "HTTPS" if r.get("scheme") == "https" else "HTTP"
    status = f" {r['status_code']}" if isinstance(r.get("status_code"), int) else ""
    page = f" - {r['title']}" if r.get("title") else ""
    return f"{scheme}{status} on {r.get('port')}/tcp{page}"


def _tls_sentence(tls: Mapping[str, Any]) -> str:
    parts = [p for p in (tls.get("tls_version"), tls.get("cipher")) if p]
    text = f" TLS: {' '.join(parts)}." if parts else ""
    if tls.get("subject_dn") or tls.get("subject_cn"):
        text += f" Certificate subject {tls.get('subject_dn') or tls.get('subject_cn')}"
        if tls.get("not_after"):
            text += f", valid until {tls['not_after']}"
        text += "."
    return text


def normalize_httpx(
    findings: object, *, provenance: Provenance, in_scope: Callable[[str], bool] | None = None,
    severity_mapping: object = None,
) -> tuple[list[Finding], list[NormalizationIssue]]:
    """One finding per port that answered HTTPS or HTTP (informational); per
    probed port that did not, an issue: ``httpx_port_unreachable`` when the
    connection was refused, reset or got no reply, ``httpx_no_answer`` on a
    timeout that names no connection step, else ``httpx_no_http``; a redirect
    is recorded on the finding and, as for nmap's http-title, a same-host one
    is a ``redirect_not_followed`` note and one to a host outside the scope a
    ``redirect_target_not_assessed`` note. Never raises."""
    issues: list[NormalizationIssue] = []
    if not isinstance(findings, dict):
        return [], [tool_issue("malformed_httpx_output", "findings is not a dict", findings)]
    if findings.get("status") == "error":
        err = findings.get("error") if isinstance(findings.get("error"), dict) else {}
        code = str(err.get("code") or "httpx_error")
        raw = findings.get("off_target_hosts") if code == "off_target_activity" else (err or findings)
        issues.append(tool_issue(code, str(err.get("message") or "httpx reported an error"), raw))
    summary = findings.get("summary") if isinstance(findings.get("summary"), dict) else {}
    if isinstance(summary.get("unparsed_lines"), int) and summary["unparsed_lines"] > 0:
        issues.append(tool_issue("httpx_unparsed_lines", f"{summary['unparsed_lines']} unparsed output line(s)"))

    ip = findings.get("target") if isinstance(findings.get("target"), str) else provenance.scanned_ip
    hostname = findings.get("target_hostname") if isinstance(findings.get("target_hostname"), str) else None
    results = findings.get("results")
    if not isinstance(results, list):
        if "results" in findings:
            issues.append(tool_issue("malformed_httpx_results", "'results' is not a list", results))
        results = []
    out: list[Finding] = []
    for r in results:
        if not isinstance(r, dict) or not isinstance(r.get("port"), int):
            issues.append(tool_issue("malformed_httpx_result", "a result entry is not a port result", r))
            continue
        port = r["port"]
        where = for_host_name(f"{ip}:{port}/tcp", hostname)
        if not r.get("answered"):
            error = r.get("error")
            state = connection_state(error)
            if state is not None:
                kind, text = "httpx_port_unreachable", (
                    f"{where} (open in this run's port scan) did not accept httpx's connection ({state}: "
                    f"{error}), so it was not assessed.")
            elif no_answer(error):
                kind, text = "httpx_no_answer", (
                    f"{where} (open in this run's port scan) sent httpx no answer before its timeout "
                    f"({error}), so it was not assessed.")
            else:
                kind, text = "httpx_no_http", (
                    f"{where} (open in this run's port scan) answered neither HTTPS nor HTTP to httpx "
                    f"({error or 'no response'}), so it was not assessed as a web service.")
            issues.append(tool_issue(kind, text, {"port": port, "url": r.get("url"), "error": error}))
            continue
        scheme = "https" if r.get("scheme") == "https" else "http"
        asset = Asset(hostname=hostname, ip=ip, port=port, protocol="tcp", scheme=scheme)
        evidence: dict[str, Any] = {k: r[k] for k in (
            "url", "status_code", "title", "server", "technologies", "content_type", "content_length",
            "location", "tls") if r.get(k) not in (None, "", [])}
        description = f"{r.get('url')} answered over {scheme.upper()}"
        description += (f" with status {r['status_code']}." if isinstance(r.get("status_code"), int) else ".")
        if isinstance(evidence.get("tls"), dict):
            description += _tls_sentence(evidence["tls"])
        location = evidence.get("location")
        if isinstance(location, str) and isinstance(r.get("status_code"), int) and 300 <= r["status_code"] < 400:
            description += f" It redirects to {location}; the redirect was recorded, not followed."
            same = same_host_redirect(location, asset, scheme)
            if same is not None:
                issues.append(same)
            else:
                try:
                    host = (urlsplit(location).hostname or "").rstrip(".")
                except ValueError:
                    host = ""
                if host and not (in_scope is not None and in_scope(host)):
                    issues.append(redirect_target_issue(location, host, f"{ip}:{port}", hostname))
        out.append(tool_finding(
            NAME, Category.SERVICE, _title(r), Severity.INFO, asset, description, evidence, provenance,
            key=f"web {port}/tcp", tags=[scheme], web=True,
        ))
    return out, issues


# --- the report ------------------------------------------------------------------

def coverage_text(c: Mapping[str, Any] | None) -> str:
    """From the coverage facts the wrapper recorded."""
    if not c:
        return NOT_RECORDED
    ports = [str(p) for p in c.get("ports") or []]
    text = (f"HTTPS and HTTP probe of {len(ports)} open TCP port(s) found by this run's port scan "
            f"({', '.join(ports)}): status code, page title, Server header, technologies, and TLS "
            "version, cipher and certificate over HTTPS.")
    if c.get("follows_redirects") is False:
        text += " HTTP redirects are not followed."
    return text


_SHOWN_AS_DETAILS = ("status_code", "title", "server", "technologies", "location", "tls")


def finding_view(title: str, port: int | None, protocol: str | None,
                 evidence: dict[str, Any]) -> tuple[str, list[tuple[str, str]], dict[str, Any]]:
    """Detail lines for what httpx saw on the port; the evidence keeps the rest."""
    details: list[tuple[str, str]] = []
    if isinstance(evidence.get("status_code"), int):
        details.append(("Status", str(evidence["status_code"])))
    for label_, key in (("Title", "title"), ("Server", "server")):
        if evidence.get(key):
            details.append((label_, str(evidence[key])))
    if evidence.get("technologies"):
        details.append(("Technologies", ", ".join(str(t) for t in evidence["technologies"])))
    if evidence.get("location"):
        details.append(("Redirect", f"{evidence['location']} (not followed)"))
    tls = evidence.get("tls")
    if isinstance(tls, dict):
        if tls.get("tls_version") or tls.get("cipher"):
            details.append(("TLS", " ".join(str(tls[k]) for k in ("tls_version", "cipher") if tls.get(k))))
        cert = []
        if tls.get("subject_dn") or tls.get("subject_cn"):
            cert.append(f"subject {tls.get('subject_dn') or tls.get('subject_cn')}")
        if tls.get("issuer_dn") or tls.get("issuer_cn"):
            cert.append(f"issuer {tls.get('issuer_dn') or tls.get('issuer_cn')}")
        if tls.get("not_after"):
            cert.append(f"valid until {tls['not_after']}")
        if tls.get("self_signed"):
            cert.append("self-signed")
        if tls.get("mismatched"):
            cert.append("does not match the name requested")
        if cert:
            details.append(("Certificate", ", ".join(cert)))
    shown = {k: v for k, v in evidence.items() if k not in _SHOWN_AS_DETAILS}
    return title, details, shown


def http_observation(finding: Any) -> dict[str, Any] | None:
    """What the probe saw on the port: its scheme, status and Location."""
    port = finding.asset.port
    scheme = finding.asset.scheme
    if scheme not in ("http", "https") or not isinstance(port, int):
        return None
    seen: dict[str, Any] = {"scheme": scheme, "port": port}
    if isinstance(finding.evidence.get("status_code"), int):
        seen["status"] = finding.evidence["status_code"]
    if finding.evidence.get("location"):
        seen["location"] = finding.evidence["location"]
    return seen


def web_facts(coverage: Mapping[str, Any] | None, findings: list[Any]) -> list[dict[str, Any]]:
    """The base URL's answer on each port that answered (``ToolPlugin.web_facts``)."""
    out: list[dict[str, Any]] = []
    for f in findings:
        if f.scheme not in ("http", "https") or not isinstance(f.port, int):
            continue
        tls = f.evidence.get("tls")
        out.append({"scheme": f.scheme, "port": f.port, "root": {
            "status": f.evidence.get("status_code"), "title": f.evidence.get("title"),
            "certificate": tls.get("subject_cn") if isinstance(tls, dict) else None}})
    return out


def health_signals(findings: object) -> list[dict[str, Any]]:
    """What one httpx result says about the probed address (``ToolPlugin.health_signals``):
    a port that answered is open; one that failed with a connection error is
    refused, reset or silent as the error names it. A timeout that names no
    connection step is ``no_answer`` when no probed port answered (on an
    address that answers elsewhere it is that service's own silence). A port
    that failed after the connection was made says nothing. An httpx run
    that failed with a connection error is ``connection_failed``. Pure: reads
    the result only."""
    if not isinstance(findings, dict):
        return []
    out = failed_connection(findings)
    results = [r for r in findings.get("results") or [] if isinstance(r, dict) and isinstance(r.get("port"), int)]
    alive = any(r.get("answered") is True for r in results)
    for r in results:
        if r.get("answered") is True:
            out.append({"kind": KIND_PORT, "port": r["port"], "state": "open", "detail": "httpx: answered"})
            continue
        state = connection_state(r.get("error"))
        if state is None and not alive and no_answer(r.get("error")):
            state = NO_ANSWER
        if state is not None:
            out.append({"kind": KIND_PORT, "port": r["port"], "state": state, "detail": f"httpx: {r.get('error')}"})
    return out


PLUGIN = ToolPlugin(
    name=NAME,
    plan_order=15,
    build=build,
    normalize=normalize_httpx,
    label=lambda parameters: "HTTP(S) probe (httpx)",
    coverage_text=coverage_text,
    plan_steps=(PlanStep(PER_ENTRY, {}, reason=f"recon: {PORTS_FROM_RUN}", grouped_verb="probed"),),
    status_causes={
        "httpx_failed": "httpx exited with an error",
        "httpx_not_found": "httpx was not found",
        "httpx_not_projectdiscovery": "the httpx found is not ProjectDiscovery's httpx",
    },
    refusal_limitations={"no_open_ports": "httpx_not_run"},
    # nmap's http-title and httpx both see a base URL's same-host redirect; the
    # note reads the same from either, so the report lists it once.
    once_per_run_issue_kinds=frozenset({"redirect_not_followed"}),
    stderr_issue_kind="httpx_failed",
    finding_view=finding_view,
    toolchain_keys=(NAME,),
    version_keys=(NAME,),
    version_display=lambda v: f"httpx {v[NAME]}",
    version_lines=lambda t: [f"httpx {t[NAME]} (ProjectDiscovery)"],
    http_observation=http_observation,
    health_signals=health_signals,
    web_facts=web_facts,
)
