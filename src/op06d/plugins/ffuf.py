# SPDX-License-Identifier: AGPL-3.0-or-later
"""The ffuf plugin: GET path discovery on the HTTP(S) services httpx confirmed.

ffuf is run against the gate-pinned address of one target, on exactly the
HTTP(S) services (scheme and port) httpx confirmed there earlier in this run
for the same host name, with one bundled wordlist. The fixed plan runs it once
per listed host name (and on a listed IP by ``intensity.name_and_ip``). Each path that answers with a status ffuf matches,
and that auto-calibration does not filter as a "page not found" lookalike,
becomes a finding with its status, size, words, lines, content type and
redirect location. The bundled severity mapping's path rules raise a few
kinds of path (VCS and environment files, metrics endpoints, backups, API
docs, file-share directories); everything else is informational.

The tool class, its wordlist, its parser, its normalizer and its
``ToolPlugin`` all live here: nothing else in OP-06D names ffuf.

The gate rules, as for every tool (``op06d.tools``):

* **Target.** ``run`` gets the address the gate pinned and builds every URL
  from it (``-u <scheme>://<pinned ip>:<port>/FUZZ``); ffuf resolves nothing.
  A hostname target is sent only as the ``Host`` header (and the TLS SNI
  name over HTTPS), never resolved or connected to.
* **Services.** The toolbox passes the HTTP(S) services httpx confirmed on
  that address for that host name in this run, kept only on ports this run's port scans found
  open there (``http_services_from_run``); the planner cannot set them, since
  ffuf takes no parameters. With none, the toolbox refuses the action before
  the gate (``no_http_services``). ffuf is never offered to the LLM planner
  (``fixed_plan_only``).
* **Requests.** GET only (``-X GET``), ``FUZZ`` only in the URL path: no
  request body, no header or parameter fuzzing, no recursion, no extensions,
  and a wordlist entry that is not a plain path (a query string, a fragment,
  whitespace, percent-encoding, a ``..`` segment or a non-ASCII character) is
  left out when the list is loaded. One action sends at most (wordlist
  entries + calibration requests) per service.
* **Rate.** ``-rate`` is the engagement's ``max_rps``; ``-t`` (threads) is
  bounded the same way as nuclei's concurrency: at most 10, at most max_rps.
  Services are scanned one after another, so the action never exceeds the
  rate.
* **Redirects** are never followed (no ``-r``): the Location header is
  recorded on the finding. A redirect to a host outside the scope is a
  ``redirect_target_not_assessed`` note.
* **Calibration.** ``-ac``: ffuf first requests a few random paths and
  filters every response that looks like them, which removes the noise of a
  server that answers every path the same way.
* **Environment.** ffuf gets the tool environment allowlist only, with
  ``HOME`` and ``XDG_CONFIG_HOME`` pointed at a fresh per-run directory, an
  empty wrapper-owned ``ffufrc`` there, and ``-config`` naming it, so no
  ambient ffuf configuration, calibration strategy or scraper is read.
* **Identity.** Before scanning, ``run`` asks the binary for its version
  (``-V``) and refuses to go on unless the output is exactly a release ffuf's
  version line. The image installs it at the path in ``OP06D_FFUF``.
* **Window.** An action that would not finish in the time left at
  ``max_rps`` is refused before the gate, sized for its services; each
  service's ``-maxtime`` and subprocess timeout are capped at the deadline.
"""

from __future__ import annotations

import fnmatch
import functools
import hashlib
import ipaddress
import json
import math
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Mapping, Sequence
from urllib.parse import urlsplit

from op06d.engagement import Engagement
from op06d.normalize import (
    Asset,
    Category,
    Finding,
    NormalizationIssue,
    Provenance,
    Severity,
    SeverityRule,
    for_host_name,
    redirect_target_issue,
    tool_finding,
    tool_issue,
)
from op06d.plugins import ffuf_identity
from op06d.report import NOT_RECORDED
from op06d.severity_mapping import SeverityMappingError
from op06d.target_health import KIND_REQUESTS, failed_connection
from op06d.toolplugin import PER_ENTRY, PlanStep, ToolPlugin
from op06d.tools import (
    DEADLINE_REACHED,
    NO_HTTP_SERVICES,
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

NAME = "ffuf"
# Where the image installs ffuf; "ffuf" on PATH otherwise.
PATH_ENV = "OP06D_FFUF"
SERVICES_FROM_RUN = "discover GET paths on the HTTP(S) services httpx confirmed for this target in this run"

# --- the bundled wordlist -------------------------------------------------------


@dataclass(frozen=True)
class WordlistFile:
    """One bundled file: an unedited copy of a SecLists file, pinned to the
    last SecLists commit that changed it, with its sha256 and its number of
    non-empty lines."""

    file: str
    source: str
    commit: str
    sha256: str
    entries: int

    @property
    def url(self) -> str:
        return f"https://github.com/danielmiessler/SecLists/blob/{self.commit}/{self.source}"


WORDLIST_NAME = "SecLists web paths"
WORDLIST_DIR = Path(__file__).with_name("ffuf_wordlists")
# The files in the order ffuf gets their entries; a later file adds only the
# entries the earlier ones lack.
WORDLIST_FILES: tuple[WordlistFile, ...] = (
    WordlistFile("common.txt", "Discovery/Web-Content/common.txt",
                 "0c618cfc28d1e68811b95c61cc9ab05bc10b0a02",
                 "47fb86ca6fb3f97e5491161581900d6d99851fb16764eacddf16aa85617c956a", 4752),
    WordlistFile("quickhits.txt", "Discovery/Web-Content/quickhits.txt",
                 "6d14a8226d649081e692f2529b30902d62c9e6a5",
                 "215bacfe96db21647fd18a762be51047901b16adb86a25d4a82c7c0dcd0c39ed", 2571),
    WordlistFile("api-endpoints.txt", "Discovery/Web-Content/api/api-endpoints.txt",
                 "df3bd4f7903402e39b368a5c99b0fbba90d471b1",
                 "7860e451bec345a022018a4f76c820d2e7e130df480e31b80dc35dda06762a46", 295),
)

# A plain URL path: RFC 3986 path characters without "%" (no percent-encoding),
# so an entry cannot add a query string, a fragment or an encoded character.
_PATH_ENTRY_RE = re.compile(r"[A-Za-z0-9._~!$&'()*+,;=:@/-]+")


class WordlistError(Exception):
    """A bundled wordlist file is missing or is not the pinned file."""


@dataclass(frozen=True)
class Wordlist:
    """The list ffuf gets: the files' plain-path entries, in file order,
    without a leading "/" and without duplicates. ``per_file`` holds, for
    each file, its pin and how many of its entries were added, were already
    in an earlier file, or were left out as not a plain path."""

    entries: tuple[str, ...]
    per_file: tuple[dict[str, Any], ...]

    @property
    def text(self) -> str:
        return "".join(e + "\n" for e in self.entries)

    def summary(self) -> dict[str, Any]:
        return {"name": WORDLIST_NAME, "entries": len(self.entries), "files": [dict(f) for f in self.per_file]}


def _plain_path(entry: str) -> bool:
    return bool(_PATH_ENTRY_RE.fullmatch(entry)) and ".." not in entry.split("/")


def read_wordlist(directory: Path = WORDLIST_DIR,
                  files: Sequence[WordlistFile] = WORDLIST_FILES) -> Wordlist:
    """Build the list from the bundled files. Raises ``WordlistError`` if a
    file is missing, is not the pinned file (its sha256 differs) or has a
    different number of entries than pinned."""
    entries: list[str] = []
    seen: set[str] = set()
    per_file: list[dict[str, Any]] = []
    for f in files:
        try:
            data = (directory / f.file).read_bytes()
        except OSError as exc:
            raise WordlistError(f"the bundled wordlist {f.file} cannot be read: {exc}") from None
        digest = hashlib.sha256(data).hexdigest()
        if digest != f.sha256:
            raise WordlistError(f"the bundled wordlist {f.file} has sha256 {digest}, not the pinned {f.sha256}")
        lines = [line for line in data.decode("utf-8").split("\n") if line]
        if len(lines) != f.entries:
            raise WordlistError(f"the bundled wordlist {f.file} has {len(lines)} entries, not the pinned {f.entries}")
        added = duplicate = left_out = 0
        for line in lines:
            entry = line.lstrip("/")
            if not entry or not _plain_path(entry):
                left_out += 1
            elif entry in seen:
                duplicate += 1
            else:
                seen.add(entry)
                entries.append(entry)
                added += 1
        per_file.append({"file": f.file, "source": f"SecLists {f.source}", "commit": f.commit,
                         "sha256": f.sha256, "entries": f.entries, "added": added,
                         "duplicates": duplicate, "left_out": left_out})
    return Wordlist(tuple(entries), tuple(per_file))


@functools.lru_cache(maxsize=1)
def bundled_wordlist() -> Wordlist:
    """The bundled list, read and checked once per process."""
    return read_wordlist()


def wordlist_facts(wordlist: Wordlist) -> str:
    """The wordlist as the ``action_executed`` audit entry records it."""
    files = ",".join(f"{f['file']}@SecLists:{f['commit']}:sha256={f['sha256']}:entries={f['entries']}"
                     for f in wordlist.per_file)
    return f"wordlist_entries={len(wordlist.entries)} wordlist_files={files}"


# --- running ffuf -----------------------------------------------------------------

MAX_RAW_BYTES = 5_000_000
MAX_RESULTS_PER_SERVICE = 1_000
REQUEST_TIMEOUT_S = 10
# ffuf's "basic" auto-calibration strategy: six requests for random paths per service.
CALIBRATION_REQUESTS = 6
# The statuses ffuf matches: its defaults without 500, written out so the argv
# says them. A 500 says the server failed on the path, not that a resource is
# there, and an application whose error page echoes the path (so each has its
# own size) defeats auto-calibration with one result per word.
MATCH_CODES = "200-299,301,302,307,401,403,405"
# Fixed costs: the version check and start-up of the action, and per service
# ffuf's start-up and the requests still in flight at its end.
STARTUP_SECONDS = 15
PER_SERVICE_SECONDS = 10
IDENTITY_TIMEOUT_S = 30
# How long past its -maxtime a ffuf process may take to stop before it is killed.
STOP_GRACE_S = 15
MAXTIME_MESSAGE = "Maximum running time for entire process reached"
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_PROGRESS_RE = re.compile(r"Progress: \[(\d+)/(\d+)\] :: Job \[\d+/\d+\] :: \d+ req/sec :: "
                          r"Duration: \[[^\]]*\] :: Errors: (\d+)")
_LOG_LEVEL_RE = re.compile(r"\[(ERR|WARN)\]\s*(.*)")


def _int_or_none(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _same_address(host: str, target: str) -> bool:
    try:
        return ipaddress.ip_address(host) == ipaddress.ip_address(target)
    except ValueError:
        return False


def _url_host(address: str) -> str:
    return f"[{address}]" if ":" in address else address


def progress(stderr: str) -> tuple[int | None, int | None, int | None]:
    """``(requests done, wordlist entries, errors)`` from ffuf's last progress
    line, or Nones when it printed none."""
    found = _PROGRESS_RE.findall(_ANSI_RE.sub("", stderr))
    if not found:
        return None, None, None
    done, total, errors = found[-1]
    return int(done), int(total), int(errors)


def failure_cause(stderr: str, stdout: str = "") -> str:
    """Why ffuf exited non-zero, as words: its own error line."""
    for line in (stderr + "\n" + stdout).splitlines():
        text = _ANSI_RE.sub("", line).strip()
        m = _LOG_LEVEL_RE.search(text)
        if m and m.group(1) == "ERR":
            text = m.group(2)
        elif not text.lower().startswith(("encountered error", "encoutered error")):
            continue
        text = " ".join(text.split()).rstrip(".:;,")
        if text:
            return text if len(text) <= 200 else text[:197].rstrip() + "..."
    return "ffuf reported an error (details are kept in the evidence)"


def parse_ffuf_json(text: str) -> tuple[list[dict[str, Any]], dict[str, Any]] | None:
    """The results and the calibration facts from ffuf's ``-of json`` output
    file, or None when it is not that JSON. Each result keeps the URL, the
    fuzzed path, status, size, words, lines, content type and redirect
    location."""
    try:
        data = json.loads(text)
    except ValueError:
        return None
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        return None
    results: list[dict[str, Any]] = []
    for r in data["results"]:
        if not isinstance(r, dict) or not isinstance(r.get("url"), str):
            continue
        fuzz = r.get("input", {}).get("FUZZ") if isinstance(r.get("input"), dict) else None
        results.append({
            "url": _clip(r["url"], 500),
            "path": "/" + _clip(fuzz, 400).lstrip("/") if isinstance(fuzz, str) else None,
            "status": _int_or_none(r.get("status")),
            "size": _int_or_none(r.get("length")),
            "words": _int_or_none(r.get("words")),
            "lines": _int_or_none(r.get("lines")),
            "content_type": _clip(r.get("content-type"), 100) or None,
            "redirect_location": _clip(r.get("redirectlocation"), 500) or None,
        })
    config = data.get("config") if isinstance(data.get("config"), dict) else {}
    matchers = config.get("matchers") if isinstance(config.get("matchers"), dict) else {}
    filters = matchers.get("Filters") if isinstance(matchers.get("Filters"), dict) else {}
    calibration = {
        "calibrated": matchers.get("IsCalibrated") is True,
        "filters": sorted(str(k) for k in filters)[:10],
    }
    return results, calibration


class FfufTool:
    name = NAME
    description = (
        "GET path discovery via ffuf on the HTTP(S) services httpx confirmed on the target's address "
        "earlier in this run, with a bundled wordlist: each path that answers with a matched status "
        "and is not filtered by auto-calibration is reported with its status, size and content type. "
        "It takes no parameters and runs only as a step of the fixed plan. Redirects are not followed."
    )
    risk = Risk.ACTIVE_RECON
    destructive = False
    allowed_parameters: frozenset[str] = frozenset()
    sensitive_parameters: frozenset[str] = frozenset()

    def __init__(
        self,
        max_rps: int,
        *,
        ffuf_path: str | None = None,
        wordlist: Wordlist | None = None,
        request_timeout_s: int = REQUEST_TIMEOUT_S,
        runner: Callable[..., ProcessResult] = run_subprocess,
        which: Callable[[str], str | None] = shutil.which,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        if isinstance(max_rps, bool) or not isinstance(max_rps, int) or max_rps < 1:
            raise ValueError(f"max_rps must be a positive integer, got {max_rps!r}")
        self.max_rps = max_rps
        self._ffuf_path = ffuf_path or os.environ.get(PATH_ENV) or "ffuf"
        self._request_timeout = int(request_timeout_s)
        self._runner, self._which, self._clock = runner, which, clock
        self._wordlist_problem = ""
        if wordlist is None:
            try:
                wordlist = bundled_wordlist()
            except WordlistError as exc:
                self._wordlist_problem = str(exc)
        self._wordlist = wordlist
        size = f"{len(wordlist.entries)} entries" if wordlist else "unavailable"
        # What the plan, the preview and the run brief show as its input.
        self.http_services_from_run = f"{SERVICES_FROM_RUN}, wordlist {WORDLIST_NAME} ({size})"
        self.audit_facts = wordlist_facts(wordlist) if wordlist else ""

    @classmethod
    def from_engagement(cls, engagement: Engagement, **kwargs: Any) -> "FfufTool":
        """Rate limit from ``intensity.max_rps``."""
        return cls(engagement.intensity.max_rps, **kwargs)

    # -- hooks used by the toolbox --------------------------------------------
    def check_available(self) -> str:
        path = self._which(self._ffuf_path)
        if not path:
            raise FileNotFoundError(
                f"ffuf was not found ({self._ffuf_path!r} is not on PATH). Install ffuf "
                f"(https://github.com/ffuf/ffuf) or set its path in {PATH_ENV}; refusing to run."
            )
        return path

    def parameter_schema(self) -> dict[str, dict[str, Any]]:
        return {}

    def validate_parameters(self, parameters: Mapping[str, Any]) -> str | None:
        if parameters:
            return "ffuf takes no parameters: it works on the HTTP(S) services this run confirmed"
        return None

    def refusal_for(self, parameters: Mapping[str, Any]) -> str | None:
        if self._wordlist is None:
            return f"wordlist_unavailable: {self._wordlist_problem}"
        return None

    @staticmethod
    def target_problem(target: object) -> str | None:
        """Only the pinned address: one IP literal, never a name or a range."""
        if not isinstance(target, str):
            return "target must be an IP address"
        try:
            ipaddress.ip_address(target)
        except ValueError:
            return "ffuf works on one IP address (the gate-pinned address), not a name or a range"
        return None

    def concurrency(self) -> int:
        return max(1, min(self.max_rps, 10))

    def requests_per_service(self) -> int:
        """The most requests ffuf sends to one service: every wordlist entry
        once, plus auto-calibration."""
        return (len(self._wordlist.entries) if self._wordlist else 0) + CALIBRATION_REQUESTS

    def service_seconds(self) -> int:
        """One service at ``max_rps``, with its start-up and stop."""
        return math.ceil(self.requests_per_service() / self.max_rps) + PER_SERVICE_SECONDS

    def estimate_seconds(self, services: int) -> int:
        return STARTUP_SECONDS + max(1, services) * self.service_seconds()

    def window_refusal(self, parameters: Mapping[str, Any], seconds_left: float, *,
                       http_services: Sequence[tuple[str, int]] | None = None) -> str | None:
        """Refused before the gate when the action would not finish in
        ``seconds_left`` at ``max_rps``: sized for ``http_services`` when the
        toolbox knows them, else for one service."""
        short = self._too_short(len(http_services) if http_services else 1, seconds_left)
        return f"{WINDOW_TOO_SHORT}: {short}" if short else None

    def _too_short(self, services: int, seconds_left: float) -> str | None:
        need = self.estimate_seconds(services)
        if seconds_left >= need:
            return None
        return (f"ffuf needs about {need}s to send up to {services * self.requests_per_service()} requests "
                f"({services} service(s) x {self.requests_per_service()}) at {self.max_rps} per second, but "
                f"only {max(0, int(seconds_left))}s are left before the deadline, so ffuf was not started. "
                "Plan a longer window.")

    # -- argv -----------------------------------------------------------------
    def build_argv(self, ffuf: str, target: str, scheme: str, port: int, hostname: str | None = None, *,
                   wordlist_path: str, config_path: str, output_path: str, maxtime: int) -> list[str]:
        """Pure. ``target`` is the pinned IP, the only host in the URL;
        ``scheme`` and ``port`` are a service httpx confirmed there."""
        argv = [
            ffuf, "-config", config_path,
            "-u", f"{scheme}://{_url_host(target)}:{port}/FUZZ", "-w", wordlist_path,
            "-X", "GET", "-mc", MATCH_CODES, "-ac",
            "-rate", str(self.max_rps), "-t", str(self.concurrency()),
            "-timeout", str(self._request_timeout), "-maxtime", str(maxtime),
            "-noninteractive", "-o", output_path, "-of", "json",
        ]
        if hostname:
            # The pinned IP is what ffuf connects to; the name only addresses the site.
            argv += ["-H", f"Host: {hostname}"]
            if scheme == "https":
                argv += ["-sni", hostname]
        return argv

    @staticmethod
    def version_argv(ffuf: str) -> list[str]:
        return [ffuf, "-V"]

    # -- run ------------------------------------------------------------------
    def run(self, target: str, parameters: Mapping[str, Any], *, hostname: str | None = None,
            deadline: datetime | None = None, http_services: Sequence[tuple[str, int]] = ()) -> ToolOutput:
        try:
            return self._run(target, parameters, hostname, deadline, http_services)
        except Exception as exc:  # a wrapper bug must not kill the loop
            return _error("wrapper_error", f"{type(exc).__name__}: {exc}")

    def _identify(self, ffuf: str, env: Mapping[str, str]) -> tuple[str | None, str]:
        """``(version, "")`` for a release ffuf, else ``(None, why)``."""
        try:
            proc = self._runner(self.version_argv(ffuf), IDENTITY_TIMEOUT_S, env=env)
        except subprocess.TimeoutExpired:
            return None, f"{ffuf} -V did not answer within {IDENTITY_TIMEOUT_S}s"
        version = ffuf_identity.ffuf_version((proc.stdout + proc.stderr).decode("utf-8", errors="replace"))
        if proc.returncode != 0 or version is None:
            return None, (f"{ffuf} is not a release ffuf (its -V output is not exactly one "
                          "'ffuf version: x.y.z' line); refusing to run")
        return version, ""

    def _run(self, target: str, parameters: Mapping[str, Any], hostname: str | None,
             deadline: datetime | None, http_services: Sequence[tuple[str, int]]) -> ToolOutput:
        problem = self.validate_parameters(parameters) or self.target_problem(target)
        if problem:
            return _error("invalid_input", problem)
        if self._wordlist is None:
            return _error("wordlist_unavailable", self._wordlist_problem)
        services = sorted({(s, p) for s, p in (http_services or ())})
        if not services or not all(s in ("http", "https") and isinstance(p, int) and not isinstance(p, bool)
                                   and 1 <= p <= 65535 for s, p in services):
            return _error("invalid_input", "ffuf needs the HTTP(S) services this run confirmed on the "
                                           "target; none were given")
        left = seconds_left(deadline, self._clock()) if deadline is not None else None
        short = self._too_short(len(services), left) if left is not None else None
        if short:  # the toolbox refuses this first (window_refusal)
            return _error(WINDOW_TOO_SHORT, short)
        try:
            ffuf = self.check_available()
        except FileNotFoundError as exc:
            return _error("ffuf_not_found", str(exc))

        scanned: list[dict[str, Any]] = []
        raw: dict[str, Any] = {}
        try:
            with tool_home(NAME) as home:
                config_dir = os.path.join(home, "ffuf")
                os.makedirs(config_dir)
                config_path = os.path.join(config_dir, "ffufrc")
                with open(config_path, "w", encoding="utf-8"):
                    pass  # empty: no ambient ffuf configuration is read
                wordlist_path = os.path.join(home, "wordlist.txt")
                with open(wordlist_path, "w", encoding="utf-8", newline="\n") as f:
                    f.write(self._wordlist.text)
                env = tool_environment(home=home, extra={"XDG_CONFIG_HOME": home})
                version, why = self._identify(ffuf, env)
                if version is None:
                    return _error("ffuf_not_identified", why)
                for scheme, port in services:
                    outcome = self._scan_one(ffuf, target, scheme, port, hostname, deadline, env, home,
                                             wordlist_path, config_path, raw)
                    if isinstance(outcome, ToolOutput):
                        return outcome
                    scanned.append(outcome)
        except FileNotFoundError:
            return _error("ffuf_not_found", f"could not execute {ffuf!r}; refusing to run")
        except OSError as exc:
            return _error("exec_failed", f"could not start ffuf: {exc}")

        off = sorted({r["url"] for s in scanned for r in s.pop("off_target")})
        wordlist = self._wordlist.summary()
        result: dict[str, Any] = {
            "scanner": NAME,
            "version": version,
            "target": target,
            "services": scanned,
            "summary": {
                "services": len(scanned),
                "paths": sum(len(s["results"]) for s in scanned),
                "requests": sum(s["requests"] or 0 for s in scanned),
                "errors": sum(s["errors"] or 0 for s in scanned),
                "off_target": len(off),
            },
            "coverage": {
                "services": [{k: s[k] for k in ("url", "requests", "planned_requests", "errors",
                                                "stopped_at_maxtime")} for s in scanned],
                "wordlist": wordlist,
                "rate": self.max_rps,
                "threads": self.concurrency(),
                "method": "GET",
                "follows_redirects": False,
                "recursion": False,
                "extensions": [],
                "auto_calibration": True,
            },
        }
        if hostname:
            result["target_hostname"] = hostname  # which name this pinned IP was
        if off:
            result["status"] = "error"
            result["error"] = {
                "code": "off_target_activity",
                "message": "ffuf produced results for hosts or ports other than the approved ones; "
                           "those results were removed and need review.",
            }
            result["off_target_hosts"] = [_clip(u, 300) for u in off[:20]]
            return ToolOutput(result, raw=raw, status="off_target_activity")
        return ToolOutput(result, raw=raw, status="ok")

    def _scan_one(self, ffuf: str, target: str, scheme: str, port: int, hostname: str | None,
                  deadline: datetime | None, env: Mapping[str, str], home: str, wordlist_path: str,
                  config_path: str, raw: dict[str, Any]) -> dict[str, Any] | ToolOutput:
        """One service: ffuf run, its output read and checked. A ToolOutput
        ends the action (an error); a dict is the service's result."""
        base = f"{scheme}://{_url_host(target)}:{port}/"
        budget = 2 * self.service_seconds()
        left = seconds_left(deadline, self._clock()) if deadline is not None else None
        capped = left is not None and left - STOP_GRACE_S < budget
        maxtime = int(min(budget, left - STOP_GRACE_S) if capped and left is not None else budget)
        if maxtime < 1:
            return _error(DEADLINE_REACHED, f"no time was left before the deadline to scan {base}")
        output_path = os.path.join(home, f"ffuf-{scheme}-{port}.json")
        argv = self.build_argv(ffuf, target, scheme, port, hostname, wordlist_path=wordlist_path,
                               config_path=config_path, output_path=output_path, maxtime=maxtime)
        try:
            proc = self._runner(argv, maxtime + STOP_GRACE_S, env=env)
        except subprocess.TimeoutExpired as exc:
            partial = exc.stderr if isinstance(exc.stderr, bytes) else b""
            raw[base] = {"stderr": _clip(partial.decode("utf-8", errors="replace"), 4_000)}
            if capped:
                return _error(DEADLINE_REACHED, f"ffuf on {base} was stopped at its deadline", raw=raw)
            return _error("timeout", f"ffuf on {base} did not stop within {maxtime + STOP_GRACE_S}s", raw=raw)
        stdout = proc.stdout.decode("utf-8", errors="replace")
        stderr = _ANSI_RE.sub("", proc.stderr.decode("utf-8", errors="replace"))
        try:
            with open(output_path, encoding="utf-8") as f:
                output = f.read(MAX_RAW_BYTES + 1)
        except OSError:
            output = ""
        raw[base] = {"output": output[:MAX_RAW_BYTES], "stderr": _clip(stderr, 20_000)}
        if len(output) > MAX_RAW_BYTES:
            return _error("output_too_large", f"ffuf output for {base} exceeded {MAX_RAW_BYTES} bytes", raw=raw)
        if proc.returncode != 0:
            where = f"{hostname} ({base})" if hostname else base
            return _error("ffuf_failed",
                          f"ffuf on {where} exited with code {proc.returncode}: {failure_cause(stderr, stdout)}. "
                          "No results from this action should be relied on.",
                          raw={"stdout": _clip(stdout, 4_000), "stderr": _clip(stderr, 4_000)})
        parsed = parse_ffuf_json(output)
        if parsed is None:
            return _error("malformed_output", f"ffuf's output for {base} is not ffuf JSON", raw=raw)
        results, calibration = parsed
        done, total, errors = progress(stderr)
        on_target, off_target = [], []
        for r in results:
            try:
                parts = urlsplit(r["url"])
                ok = (_same_address(parts.hostname or "", target) and parts.port == port
                      and parts.scheme == scheme)
            except ValueError:
                ok = False
            (on_target if ok else off_target).append(r)
        truncated = len(on_target) > MAX_RESULTS_PER_SERVICE
        return {
            "url": base,
            "scheme": scheme,
            "port": port,
            "requests": done,
            "planned_requests": self.requests_per_service(),
            "wordlist_entries": total,
            "errors": errors,
            "maxtime": maxtime,
            "stopped_at_maxtime": MAXTIME_MESSAGE in stderr,
            "stopped_at_deadline": capped and MAXTIME_MESSAGE in stderr,
            "calibration": calibration,
            "results": on_target[:MAX_RESULTS_PER_SERVICE],
            "results_truncated": truncated,
            "off_target": off_target,
        }


def build(context: "BuildContext") -> FfufTool:
    """The ffuf plugin's constructor, called only by ``op06d.registry.build_tools``."""
    return FfufTool.from_engagement(context.engagement, **context.options_for(NAME))


# --- severity rules -----------------------------------------------------------------

PATH_CONDITION = "path_matches"
RULE_KEYS = ("path_patterns", "statuses")
_RAISING_SEVERITIES = tuple(s.value for s in Severity if s is not Severity.INFO)
_PATTERN_RE = re.compile(r"[a-z0-9._~!$&'()*+,;=:@/?\[\]-]+")


def severity_rule(entry: dict, where: str, common: dict) -> SeverityRule:
    """A path rule: condition ``path_matches``, a non-empty ``path_patterns``
    list of lower-case glob patterns on the URL path (each starting with "/"
    or "*"), a non-empty ``statuses`` list of HTTP statuses, and a severity
    above info. It reads only what ffuf recorded: no rule sends a request."""
    if entry["condition"] != PATH_CONDITION:
        raise SeverityMappingError(f"{where} has condition {entry['condition']!r}; expected {PATH_CONDITION!r}")
    patterns = entry.get("path_patterns")
    if not isinstance(patterns, list) or not patterns:
        raise SeverityMappingError(f"{where} needs a non-empty path_patterns list")
    for pattern in patterns:
        if (not isinstance(pattern, str) or not _PATTERN_RE.fullmatch(pattern)
                or not pattern.startswith(("/", "*"))):
            raise SeverityMappingError(
                f"{where} has path pattern {pattern!r}; use a lower-case glob on the URL path starting "
                "with '/' or '*'")
    if len(set(patterns)) != len(patterns):
        raise SeverityMappingError(f"{where} lists a path pattern twice")
    statuses = entry.get("statuses")
    if (not isinstance(statuses, list) or not statuses
            or any(isinstance(s, bool) or not isinstance(s, int) or not 100 <= s <= 599 for s in statuses)):
        raise SeverityMappingError(f"{where} needs a non-empty statuses list of HTTP statuses (100-599)")
    if len(set(statuses)) != len(statuses):
        raise SeverityMappingError(f"{where} lists a status twice")
    if entry["severity"] not in _RAISING_SEVERITIES:
        raise SeverityMappingError(
            f"{where} has severity {entry['severity']!r}; expected one of {list(_RAISING_SEVERITIES)}")
    return SeverityRule(**common, condition=PATH_CONDITION, path_patterns=tuple(patterns),
                        statuses=tuple(statuses), severity=Severity(entry["severity"]))


_RANK = {s: i for i, s in enumerate(Severity)}


def _match_path(path: str) -> str:
    """The form a rule's patterns match: lower case, no trailing "/" (but "/")."""
    path = path.lower()
    return path.rstrip("/") or "/"


def matching_rule(path: str, status: int | None, rules: Sequence[SeverityRule]) -> SeverityRule | None:
    """The highest-severity path rule that matches ``path`` with ``status``
    (the first in the file on a tie), or None."""
    best: SeverityRule | None = None
    shown = _match_path(path)
    for rule in rules:
        if rule.condition != PATH_CONDITION or status not in rule.statuses:
            continue
        if any(fnmatch.fnmatchcase(shown, p) for p in rule.path_patterns):
            if best is None or _RANK[rule.severity] > _RANK[best.severity]:
                best = rule
    return best


# --- normalization ------------------------------------------------------------------

def _same_site(location: str, asset: Asset) -> tuple[bool, str]:
    """Whether a redirect stays on the scanned host, and the host it names."""
    try:
        host = (urlsplit(location).hostname or "").rstrip(".").lower()
    except ValueError:
        return False, ""
    if not host:
        return True, ""
    names = {n.lower().rstrip(".") for n in (asset.ip, asset.hostname) if n}
    return host in names, host


def _size_text(r: Mapping[str, Any]) -> str:
    parts = [f"{r[k]} {label}" for k, label in (("size", "bytes"), ("words", "words"), ("lines", "lines"))
             if isinstance(r.get(k), int)]
    return ", ".join(parts)


def normalize_ffuf(
    findings: object, *, provenance: Provenance, in_scope: Callable[[str], bool] | None = None,
    severity_mapping: object = None,
) -> tuple[list[Finding], list[NormalizationIssue]]:
    """One finding per discovered path, informational unless a path rule of
    the severity mapping raises it; a redirect is recorded on its finding,
    and one to a host outside the scope is a ``redirect_target_not_assessed``
    note. Notes for a service where ffuf stopped at its time limit
    (``ffuf_stopped_at_maxtime``), where auto-calibration filtered every
    response (``ffuf_calibration_filtered_all``) or where requests failed
    (``ffuf_request_errors``). Never raises."""
    issues: list[NormalizationIssue] = []
    if not isinstance(findings, dict):
        return [], [tool_issue("malformed_ffuf_output", "findings is not a dict", findings)]
    if findings.get("status") == "error":
        err = findings.get("error") if isinstance(findings.get("error"), dict) else {}
        code = str(err.get("code") or "ffuf_error")
        raw = findings.get("off_target_hosts") if code == "off_target_activity" else (err or findings)
        issues.append(tool_issue(code, str(err.get("message") or "ffuf reported an error"), raw))

    rules = [r for r in getattr(severity_mapping, "rules", ()) if r.source_tool == NAME]
    ip = findings.get("target") if isinstance(findings.get("target"), str) else provenance.scanned_ip
    hostname = findings.get("target_hostname") if isinstance(findings.get("target_hostname"), str) else None
    services = findings.get("services")
    if not isinstance(services, list):
        if "services" in findings:
            issues.append(tool_issue("malformed_ffuf_services", "'services' is not a list", services))
        services = []
    out: list[Finding] = []
    for s in services:
        if not isinstance(s, dict) or not isinstance(s.get("port"), int) or s.get("scheme") not in ("http", "https"):
            issues.append(tool_issue("malformed_ffuf_service", "a service entry is not a scanned service", s))
            continue
        scheme, port, base = s["scheme"], s["port"], s.get("url") or f"{s['scheme']}://{ip}:{s['port']}/"
        shown = for_host_name(base, hostname)
        results = s.get("results") if isinstance(s.get("results"), list) else []
        requests, planned = s.get("requests"), s.get("planned_requests")
        if s.get("stopped_at_maxtime"):
            issues.append(tool_issue(
                "ffuf_stopped_at_maxtime",
                f"ffuf on {shown} stopped at its time limit ({s.get('maxtime')}s) after "
                f"{requests if isinstance(requests, int) else 'an unknown number of'} of {planned} planned "
                "requests, so the paths later in the wordlist were not tried there.",
                {"url": base, "requests": requests, "planned_requests": planned, "maxtime": s.get("maxtime")},
            ))
        calibration = s.get("calibration") if isinstance(s.get("calibration"), dict) else {}
        if not results and calibration.get("calibrated") and calibration.get("filters"):
            issues.append(tool_issue(
                "ffuf_calibration_filtered_all",
                f"{shown} answers paths that do not exist the same way as real ones, and ffuf's "
                f"auto-calibration filtered every response (by {', '.join(calibration['filters'])}), so "
                "no path could be told apart there. Paths on this service were not assessed.",
                {"url": base, "filters": calibration.get("filters")},
            ))
        if isinstance(s.get("errors"), int) and s["errors"] > 0:
            issues.append(tool_issue(
                "ffuf_request_errors",
                f"{s['errors']} of ffuf's requests to {shown} failed (timeout or connection error), so "
                "those paths were not assessed there.",
                {"url": base, "errors": s["errors"]},
            ))
        if s.get("results_truncated"):
            issues.append(tool_issue(
                "ffuf_results_truncated",
                f"ffuf found more than {MAX_RESULTS_PER_SERVICE} paths on {shown}; only the first "
                f"{MAX_RESULTS_PER_SERVICE} are reported.", {"url": base}))
        asset = Asset(hostname=hostname, ip=ip, port=port, protocol="tcp", scheme=scheme)
        for r in results:
            if not isinstance(r, dict) or not isinstance(r.get("path"), str) or not isinstance(r.get("url"), str):
                issues.append(tool_issue("malformed_ffuf_result", "a result entry is not a discovered path", r))
                continue
            path, status = r["path"], _int_or_none(r.get("status"))
            evidence: dict[str, Any] = {k: r[k] for k in (
                "url", "path", "status", "size", "words", "lines", "content_type", "redirect_location")
                if r.get(k) not in (None, "")}
            description = f"GET {r['url']} answered"
            description += f" with status {status}" if status is not None else ""
            sizes = _size_text(r)
            description += f" ({sizes})." if sizes else "."
            location = r.get("redirect_location")
            if isinstance(location, str) and location:
                same, host = _same_site(location, asset)
                if same:
                    description += f" It redirects to {location} on the same host; the redirect was not followed."
                else:
                    description += f" It redirects to {location}; the redirect was not followed."
                    if host and not (in_scope is not None and in_scope(host)):
                        issues.append(redirect_target_issue(location, host, f"{ip}:{port}", hostname))
            severity, category = Severity.INFO, Category.EXPOSURE
            rule = matching_rule(path, status, rules)
            if rule is not None:
                evidence["source_severity"] = Severity.INFO.value
                evidence["severity_rule"] = {"id": rule.id, "reason": rule.reason}
                severity, category = rule.severity, rule.category or category
            title = f"Web path {path}" + (f" (HTTP {status})" if status is not None else "")
            out.append(tool_finding(
                NAME, category, title, severity, asset, description, evidence, provenance,
                key=f"path {scheme}:{port} {path}", tags=[scheme, "path"], web=True,
            ))
    return out, issues


# --- the report -----------------------------------------------------------------------

def coverage_text(c: Mapping[str, Any] | None) -> str:
    """From the coverage facts the wrapper recorded."""
    if not c:
        return NOT_RECORDED
    services = [s for s in c.get("services") or [] if isinstance(s, dict)]
    urls = ", ".join(str(s.get("url")) for s in services) or "no service"
    sent = [s.get("requests") for s in services]
    planned = sum(s.get("planned_requests") or 0 for s in services)
    sent_text = (f"{sum(sent)} of up to {planned} requests sent" if all(isinstance(n, int) for n in sent)
                 else f"up to {planned} requests (the number sent was not recorded)")
    wordlist = c.get("wordlist") if isinstance(c.get("wordlist"), dict) else {}
    files = "; ".join(
        f"{f.get('source')} at commit {f.get('commit')} (sha256 {f.get('sha256')}, {f.get('entries')} entries)"
        for f in wordlist.get("files") or [] if isinstance(f, dict))
    text = (f"GET path discovery on {urls} with the wordlist {wordlist.get('name', WORDLIST_NAME)} "
            f"({wordlist.get('entries')} entries, duplicates and entries that are not a plain path left out; "
            f"from {files}): {sent_text}, at most {c.get('rate')} per second.")
    if c.get("auto_calibration"):
        text += " Auto-calibration filtered responses that look like a missing page."
    if c.get("follows_redirects") is False:
        text += " HTTP redirects are not followed; no recursion and no extensions; only the URL path varies."
    stopped = [str(s.get("url")) for s in services if s.get("stopped_at_maxtime")]
    if stopped:
        text += f" Stopped at its time limit on {', '.join(stopped)} before the end of the wordlist."
    return text


_SHOWN_AS_DETAILS = ("status", "size", "words", "lines", "content_type", "redirect_location")


def finding_view(title: str, port: int | None, protocol: str | None,
                 evidence: dict[str, Any]) -> tuple[str, list[tuple[str, str]], dict[str, Any]]:
    """Detail lines for what ffuf saw at the path; the evidence keeps the rest."""
    details: list[tuple[str, str]] = []
    if isinstance(evidence.get("status"), int):
        details.append(("Status", str(evidence["status"])))
    sizes = _size_text(evidence)
    if sizes:
        details.append(("Size", sizes))
    if evidence.get("content_type"):
        details.append(("Content type", str(evidence["content_type"])))
    if evidence.get("redirect_location"):
        details.append(("Redirect", f"{evidence['redirect_location']} (not followed)"))
    shown = {k: v for k, v in evidence.items() if k not in _SHOWN_AS_DETAILS}
    return title, details, shown


def version_display(v: Mapping[str, Any]) -> str:
    try:
        size = f", {len(bundled_wordlist().entries)} entries"
    except WordlistError:
        size = ""
    return f"ffuf {v[NAME]} (wordlist {WORDLIST_NAME}{size})"


def web_facts(coverage: Mapping[str, Any] | None, findings: list[Any]) -> list[dict[str, Any]]:
    """The path search on each service (``ToolPlugin.web_facts``). It ran to its
    end unless ffuf stopped at its time limit or every request failed."""
    out: list[dict[str, Any]] = []
    for s in (coverage or {}).get("services") or []:
        try:
            parts = urlsplit(s["url"])
            scheme, port = parts.scheme, parts.port
        except (KeyError, TypeError, ValueError):
            continue
        if scheme not in ("http", "https") or port is None:
            continue
        requests, errors = _int_or_none(s.get("requests")), _int_or_none(s.get("errors")) or 0
        failed = requests is not None and errors >= requests
        out.append({"scheme": scheme, "port": port, "url": s["url"],
                    "searched": not s.get("stopped_at_maxtime") and not failed,
                    "paths": sum(f.scheme == scheme and f.port == port for f in findings),
                    "requests": requests, "errors": errors})
    return out


def health_signals(findings: object) -> list[dict[str, Any]]:
    """What one ffuf result says about the target (``ToolPlugin.health_signals``):
    the requests it sent over all its services, how many failed and how many
    it planned, whether it stopped at its own time limit (-maxtime, not the
    action's deadline), and that it is paced at max_rps. An ffuf run that
    failed with a connection error is ``connection_failed``. Pure: reads the
    result only."""
    if not isinstance(findings, dict):
        return []
    out = failed_connection(findings)
    services = [s for s in findings.get("services") or [] if isinstance(s, dict)]
    counts = [(s.get("requests"), s.get("errors"), s.get("planned_requests")) for s in services]
    if counts and all(isinstance(v, int) and not isinstance(v, bool) for c in counts for v in c):
        out.append({
            "kind": KIND_REQUESTS,
            "sent": sum(c[0] for c in counts), "errors": sum(c[1] for c in counts),
            "planned": sum(c[2] for c in counts),
            "stopped_at_time_limit": any(s.get("stopped_at_maxtime") and not s.get("stopped_at_deadline")
                                         for s in services),
            "paced": True,
        })
    return out


PLUGIN = ToolPlugin(
    name=NAME,
    plan_order=18,
    build=build,
    normalize=normalize_ffuf,
    label=lambda parameters: "web path discovery (ffuf)",
    coverage_text=coverage_text,
    plan_steps=(PlanStep(PER_ENTRY, {}, reason=f"recon: {SERVICES_FROM_RUN}",
                         grouped_verb="searched for web paths"),),
    status_causes={
        "ffuf_failed": "ffuf exited with an error",
        "ffuf_not_found": "ffuf was not found",
        "ffuf_not_identified": "the ffuf found is not a release ffuf",
        "wordlist_unavailable": "the bundled ffuf wordlist is not the pinned one",
    },
    refusal_limitations={NO_HTTP_SERVICES: "ffuf_not_run"},
    stderr_issue_kind="ffuf_failed",
    finding_view=finding_view,
    toolchain_keys=(NAME,),
    version_keys=(NAME,),
    version_display=version_display,
    version_lines=lambda t: [f"ffuf {t[NAME]}"],
    severity_source=NAME,
    severity_rule_keys=RULE_KEYS,
    severity_rule=severity_rule,
    fixed_plan_only=True,
    performs=("web content and directory discovery",),
    health_signals=health_signals,
    web_facts=web_facts,
)
