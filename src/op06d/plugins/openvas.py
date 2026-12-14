# SPDX-License-Identifier: AGPL-3.0-or-later
"""The openvas plugin: an OpenVAS (Greenbone) vulnerability scan of one address.

OpenVAS is a long-running remote tool (``op06d.remote``, docs/long-running-tools.md):
OP-06D drives Greenbone's gvmd over GMP on its Unix socket with python-gvm,
and gvmd's scanner sends the packets. The plugin is opt-in: it is built and
planned only when the engagement file's ``tool_options.openvas`` names the
gvmd socket and the ``tool_credentials`` entry that holds the GMP password.

One action scans the gate-pinned address on exactly the open TCP ports this
run's port scans found there (``open_ports_from_run``):

* **Readiness.** Before anything is created, gvmd must report no feed
  loading, its OpenVAS scanner must answer, and Full and fast must hold VTs.
  Otherwise the action fails with ``OpenVAS not ready: <why>``; it does not
  wait.
* **Scan config.** ``OP-06D active``: a copy of Full and fast with only the
  active tier's families of the versioned list ``openvas_families.json``:
  enumeration and vulnerability detection only. Never Brute force attacks,
  Default Accounts or Denial of Service, and not the intrusive tier (Buffer
  overflow, Gain a shell remotely, Privilege escalation, Remote file access,
  Web application abuses). New NVTs and families not
  added (growing off), safe checks on and virtual-host expansion off. An
  existing config of that name is reused when its families and settings hash
  to the same value, and replaced otherwise. Its id, families and hash go
  into ``scan_started`` and the report.
* **What is created.** A port list of exactly those ports, a target of
  exactly the pinned address (alive test ``Consider Alive``, no reverse
  lookups), and a task with ``max_hosts`` and ``max_checks`` from the rate
  mapping. After the action is stored, ``cleanup`` deletes the task, the
  target and the port list; the config stays.
* **Results.** Results with a QoD of 70 or more (Greenbone's default filter),
  one finding each, rated by Greenbone's CVSS score in Greenbone's bands.

Every GMP call is a method of ``OpenvasHandle`` or ``recovery_stop``: the
only places a long-running plugin may use the network
(docs/plugin-boundary.md). docs/openvas-tool.md describes it for operators.
"""

from __future__ import annotations

import functools
import hashlib
import json
import re
import time
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any, Mapping, Sequence

from op06d.normalize import (
    Asset,
    Category,
    Finding,
    NormalizationIssue,
    Provenance,
    Severity,
    tool_finding,
    tool_issue,
)
from op06d.remote import MAX_RESULT_ROWS, RecoveryRequest, RemoteHandle, RemoteRequest, RemoteStatus
from op06d.remote import NotReady as RemoteNotReady
from op06d.report import NOT_RECORDED
from op06d.toolplugin import PER_ADDRESS, LongRunning, PlanStep, ToolPlugin
from op06d.tools import NO_OPEN_PORTS, Risk

if TYPE_CHECKING:
    from op06d.engagement import Intensity
    from op06d.toolplugin import BuildContext

NAME = "openvas"
CREDENTIAL = "openvas"  # the tool_credentials name of the GMP password
DEFAULT_USERNAME = "admin"
PORTS_FROM_RUN = "scan the open TCP ports nmap found for this address in this run"

CONFIG_NAME = "OP-06D active"
BASE_CONFIG_ID = "daba56c8-73ec-11df-a475-002264764cea"  # Greenbone's "Full and fast"
SCANNER_ID = "08b69003-5fc2-4037-a479-93b440211c73"  # Greenbone's "OpenVAS Default" scanner
ALIVE_TEST = "Consider Alive"
SCANNER_PREFERENCES = {"safe_checks": "yes", "expand_vhosts": "no"}
MIN_QOD = 70  # Greenbone's default result filter
GMP_TIMEOUT_S = 60
RESULTS_PAGE = 500
CLEANUP_WAIT_S = 30.0
CLEANUP_POLL_S = 2.0
# gvmd task states in which the task no longer runs.
ENDED_STATES = frozenset({"Done", "Stopped", "Interrupted"})
FEED_TYPES = ("NVT", "SCAP", "CERT", "GVMD_DATA")

FAMILIES_FILE = Path(__file__).with_name("openvas_families.json")
# Families that guess credentials or aim to take a service down: never in any config.
EXCLUDED_FAMILIES = frozenset({"Brute force attacks", "Default Accounts", "Denial of Service"})
# The intrusive tier: families whose checks try to gain access (overflows, shells,
# privilege escalation, file access, web-application attacks). Not in the active
# tier's config, and not selectable here.
INTRUSIVE_FAMILIES = frozenset({"Buffer overflow", "Gain a shell remotely", "Privilege escalation",
                                "Remote file access", "Web application abuses"})
# Never in the OP-06D active config.
LEFT_OUT_FAMILIES = EXCLUDED_FAMILIES | INTRUSIVE_FAMILIES

ODBL_NOTICE = ("Contains information from the Greenbone Community Feed, made available under the "
               "Open Database License (ODbL) v1.0: https://opendatacommons.org/licenses/odbl/1-0/")
CERT_BUND_NOTICE = ("CERT-Bund advisories: the Federal Office for Information Security (BSI), Germany, "
                    "as distributed in the Greenbone Community Feed")
DFN_CERT_NOTICE = "DFN-CERT advisories: DFN-CERT Services GmbH, as distributed in the Greenbone Community Feed"


# --- the family list -------------------------------------------------------------------

class FamilyListError(ValueError):
    """The bundled family list is not usable."""


@functools.lru_cache(maxsize=1)
def family_list() -> dict[str, Any]:
    """The versioned family list, checked: a version, the active tier's
    families (sorted, unique), the always-excluded families and the intrusive
    tier's families, none of which may be listed among the active ones."""
    try:
        data = json.loads(FAMILIES_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise FamilyListError(f"{FAMILIES_FILE.name} cannot be read ({type(exc).__name__})") from None
    families = data.get("families") if isinstance(data, dict) else None
    version = data.get("version") if isinstance(data, dict) else None
    if (not isinstance(version, int) or isinstance(version, bool) or not isinstance(families, list)
            or not families or not all(isinstance(f, str) and f for f in families)):
        raise FamilyListError(f"{FAMILIES_FILE.name} needs a version and a non-empty families list")
    if families != sorted(set(families)):
        raise FamilyListError(f"{FAMILIES_FILE.name}: families must be sorted and unique")
    excluded = set(data.get("excluded") or [])
    if excluded != EXCLUDED_FAMILIES:
        raise FamilyListError(f"{FAMILIES_FILE.name}: excluded must be exactly {sorted(EXCLUDED_FAMILIES)}")
    intrusive = set(data.get("intrusive") or [])
    if intrusive != INTRUSIVE_FAMILIES:
        raise FamilyListError(f"{FAMILIES_FILE.name}: intrusive must be exactly {sorted(INTRUSIVE_FAMILIES)}")
    listed = sorted(set(families) & EXCLUDED_FAMILIES)
    if listed:
        raise FamilyListError(f"{FAMILIES_FILE.name} lists excluded families: {', '.join(listed)}")
    listed = sorted(set(families) & INTRUSIVE_FAMILIES)
    if listed:
        raise FamilyListError(f"{FAMILIES_FILE.name} lists intrusive families in the active tier: "
                              f"{', '.join(listed)}")
    return {"version": version, "families": tuple(families), "excluded": tuple(sorted(excluded)),
            "intrusive": tuple(sorted(intrusive))}


def config_hash(families: Sequence[str], growing: bool, preferences: Mapping[str, str]) -> str:
    """The hash a config is reused by: its selected families, whether new NVTs
    or families are added, and the scanner preferences OP-06D sets."""
    canonical = json.dumps({"families": sorted(families), "growing": bool(growing),
                            "scanner_preferences": {k: preferences.get(k) for k in sorted(SCANNER_PREFERENCES)}},
                           sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# --- GMP responses (pure) ----------------------------------------------------------------

class GmpError(RuntimeError):
    """gvmd answered a command with an error status."""


class NotReady(RemoteNotReady):
    """gvmd or its scanner cannot run a scan yet."""


def _xml(response: object, what: str) -> ET.Element:
    """A GMP response, parsed, with a 2xx status; else ``GmpError``."""
    text = response if isinstance(response, str) else (response.decode("utf-8", errors="replace")
                                                       if isinstance(response, bytes) else str(response))
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        raise GmpError(f"{what}: gvmd's answer is not GMP XML") from None
    status = root.get("status", "")
    if not status.startswith("2"):
        raise GmpError(f"{what}: gvmd answered {status or 'no status'} {root.get('status_text', '')}".strip())
    return root


def _text(el: ET.Element | None, limit: int = 500) -> str:
    if el is None:
        return ""
    return " ".join((el.text or "").split())[:limit]


def _int(text: str, default: int = 0) -> int:
    try:
        return int(text.strip())
    except (ValueError, AttributeError):
        return default


def feed_state(root: ET.Element) -> tuple[dict[str, str | None], str | None]:
    """From ``get_feeds``: each feed type's version, and why the feeds are not
    ready (one is loading, or the NVT feed is not there), or None."""
    versions: dict[str, str | None] = {t: None for t in FEED_TYPES}
    why = None
    for feed in root.findall("feed"):
        kind = _text(feed.find("type"), 40)
        if kind in versions:
            versions[kind] = _text(feed.find("version"), 80) or None
        if feed.find("currently_syncing") is not None and why is None:
            why = f"the {kind or 'unnamed'} feed is still loading"
        if kind == "NVT" and feed.find("sync_not_available") is not None and why is None:
            why = "the NVT feed is not available to gvmd"
    if why is None and versions["NVT"] is None:
        why = "gvmd reports no NVT feed"
    return versions, why


def config_state(config: ET.Element) -> dict[str, Any]:
    """A scan config as gvmd reports it: its id and name, the families with
    NVTs selected, whether anything grows, its scanner preferences and NVT count."""
    families, growing = [], _text(config.find("family_count/growing")) == "1"
    for family in config.findall("families/family"):
        name = _text(family.find("name"), 200)
        if name and _int(_text(family.find("nvt_count")), 0) > 0:
            families.append(name)
        growing = growing or _text(family.find("growing")) == "1"
    preferences: dict[str, str] = {}
    for preference in config.findall("preferences/preference"):
        nvt = preference.find("nvt")
        if nvt is not None and (nvt.get("oid") or "").strip():
            continue
        name = _text(preference.find("name"), 100)
        if name in SCANNER_PREFERENCES:
            preferences[name] = _text(preference.find("value"), 100)
    return {"id": config.get("id", ""), "name": _text(config.find("name"), 200), "families": sorted(families),
            "growing": growing, "preferences": preferences,
            "nvt_count": _int((config.find("nvt_count").text or "") if config.find("nvt_count") is not None else "")}


def task_status(root: ET.Element) -> RemoteStatus:
    task = root.find("task")
    state = _text(task.find("status") if task is not None else None, 40) or "unknown"
    progress = _int(_text(task.find("progress") if task is not None else None), -1)
    percent = 100 if state == "Done" else (progress if 0 <= progress <= 100 else None)
    return RemoteStatus(state, percent, state in ENDED_STATES)


_PORT_RE = re.compile(r"^(\d{1,5})/(tcp|udp)$")


def _refs(nvt: ET.Element | None, kind: str) -> list[str]:
    if nvt is None:
        return []
    return sorted({(r.get("id") or "").strip()[:200] for r in nvt.findall("refs/ref")
                   if (r.get("type") or "").lower() == kind and (r.get("id") or "").strip()})


def _tags(nvt: ET.Element | None) -> dict[str, str]:
    raw = _text(nvt.find("tags") if nvt is not None else None, 8000)
    out: dict[str, str] = {}
    for part in raw.split("|"):
        key, _, value = part.partition("=")
        if key.strip() and value.strip():
            out[key.strip()] = value.strip()
    return out


def parse_result(result: ET.Element) -> dict[str, Any]:
    """One ``<result>`` as the row the toolbox keeps."""
    nvt = result.find("nvt")
    host_el = result.find("host")
    port_text = _text(result.find("port"), 40)
    m = _PORT_RE.match(port_text)
    try:
        severity = float(_text(result.find("severity"), 10) or _text(nvt.find("cvss_base") if nvt is not None
                                                                     else None, 10) or 0)
    except ValueError:
        severity = 0.0
    solution = nvt.find("solution") if nvt is not None else None
    tags = _tags(nvt)
    return {
        "host": (host_el.text or "").strip() if host_el is not None else "",
        "port": int(m.group(1)) if m else None,
        "protocol": m.group(2) if m else (port_text.partition("/")[2] or None),
        "port_text": port_text,
        "oid": (nvt.get("oid") or "")[:100] if nvt is not None else "",
        "name": _text(nvt.find("name") if nvt is not None else None, 300) or _text(result.find("name"), 300),
        "family": _text(nvt.find("family") if nvt is not None else None, 200),
        "severity": severity,
        "qod": _int(_text(result.find("qod/value")), 0),
        "qod_type": _text(result.find("qod/type"), 60),
        "cves": _refs(nvt, "cve"),
        "cert_bund": _refs(nvt, "cert-bund"),
        "dfn_cert": _refs(nvt, "dfn-cert"),
        "urls": _refs(nvt, "url")[:20],
        "solution": _text(solution, 2000),
        "solution_type": (solution.get("type") or "")[:40] if solution is not None else "",
        "summary": tags.get("summary", "")[:2000],
        "cvss_vector": tags.get("cvss_base_vector", "")[:200],
        "detection": " ".join((result.findtext("description") or "").split())[:2000],
        "result_id": (result.get("id") or "")[:100],
    }


# --- options -------------------------------------------------------------------------------

_USERNAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,63}")
_OPTION_KEYS = ("gmp_socket", "credential", "gmp_username")


def check_options(options: Mapping[str, Any], credentials: frozenset[str]) -> dict[str, Any]:
    """``tool_options.openvas``: ``gmp_socket`` (gvmd's socket, an absolute
    path), ``credential`` (the ``tool_credentials`` name of the GMP password)
    and optionally ``gmp_username`` (default ``admin``)."""
    unknown = sorted(set(options) - set(_OPTION_KEYS))
    if unknown:
        raise ValueError(f"unknown option(s) {', '.join(unknown)} (accepted: {', '.join(_OPTION_KEYS)})")
    socket_path = options.get("gmp_socket")
    if not isinstance(socket_path, str) or not PurePosixPath(socket_path).is_absolute() \
            or not socket_path.isprintable() or len(socket_path) > 200 or "@" in socket_path:
        raise ValueError("gmp_socket must be the absolute path of gvmd's Unix socket, such as /run/gvmd/gvmd.sock")
    credential = options.get("credential")
    if credential != CREDENTIAL:
        raise ValueError(f"credential must be {CREDENTIAL!r}, the tool_credentials entry of the GMP password")
    if credential not in credentials:
        raise ValueError(f"credential {credential!r} is not under tool_credentials")
    username = options.get("gmp_username", DEFAULT_USERNAME)
    if not isinstance(username, str) or not _USERNAME_RE.fullmatch(username):
        raise ValueError("gmp_username must be 1-64 characters of [A-Za-z0-9._@-]")
    return {"gmp_socket": socket_path, "credential": credential, "gmp_username": username}


def endpoint_ref(socket_path: str, username: str) -> str:
    """Where gvmd is and who logs in, with no secret: ``gmp:<user>@unix:<path>``."""
    return f"gmp:{username}@unix:{socket_path}"


def parse_endpoint(ref: str) -> tuple[str, str]:
    """``(socket path, username)`` from ``endpoint_ref``; ``ValueError`` otherwise."""
    if not ref.startswith("gmp:") or "@unix:" not in ref:
        raise ValueError(f"not an openvas endpoint: {ref!r}")
    username, _, path = ref[len("gmp:"):].partition("@unix:")
    if not _USERNAME_RE.fullmatch(username) or not PurePosixPath(path).is_absolute():
        raise ValueError(f"not an openvas endpoint: {ref!r}")
    return path, username


# --- the rate mapping ----------------------------------------------------------------------

RATE_FLOOR = 10


def rate_mapping(intensity: "Intensity") -> dict[str, int]:
    """One host at a time; ``max_checks`` (VTs run at once on it) grows with
    ``max_rps``: 1 below 25, 2 below 50, 3 below 100, else 4."""
    rps = intensity.max_rps
    checks = 1 if rps < 25 else 2 if rps < 50 else 3 if rps < 100 else 4
    return {"max_hosts": 1, "max_checks": checks}


# --- the tool --------------------------------------------------------------------------------

class OpenvasTool:
    name = NAME
    description = (
        "OpenVAS (Greenbone) vulnerability scan of the target's address on the open TCP ports nmap "
        "found there earlier in this run, with the OP-06D active scan config (no credential guessing, "
        "no denial-of-service checks, no checks that try to gain access, safe checks on). It takes no parameters and runs only as a step "
        "of the fixed plan."
    )
    risk = Risk.ACTIVE_RECON
    destructive = False
    allowed_parameters: frozenset[str] = frozenset()
    sensitive_parameters: frozenset[str] = frozenset()
    open_ports_from_run = PORTS_FROM_RUN

    def __init__(self, socket_path: str, username: str, credential: Any) -> None:
        self.socket_path = socket_path
        self.username = username
        self.credential = credential
        self.endpoint = endpoint_ref(socket_path, username)

    def parameter_schema(self) -> dict[str, dict[str, Any]]:
        return {}

    def validate_parameters(self, parameters: Mapping[str, Any]) -> str | None:
        if parameters:
            return "openvas takes no parameters: it scans the open TCP ports this run found"
        return None

    def refusal_for(self, parameters: Mapping[str, Any]) -> str | None:
        if self.credential is None:
            return f"credential_unavailable: tool_credentials.{CREDENTIAL} was not read"
        try:
            family_list()
        except FamilyListError as exc:
            return f"family_list_unavailable: {exc}"
        return None


def build(context: "BuildContext") -> OpenvasTool | None:
    """Only for an engagement whose ``tool_options.openvas`` enables it."""
    options = context.engagement.tool_options_for(NAME)
    if options is None:
        return None
    return OpenvasTool(options["gmp_socket"], options["gmp_username"], context.credential(options["credential"]))


# --- the remote handle: every GMP call ---------------------------------------------------------

class OpenvasHandle(RemoteHandle):
    """One scan on gvmd. The status and result calls use one session; a stop,
    the cleanup and recovery each open their own, so a stop never shares a
    socket with a poll in progress."""

    def __init__(self, tool: OpenvasTool, request: RemoteRequest) -> None:
        self._tool = tool
        self._request = request
        self._ports = tuple(sorted({p for p in request.open_ports if isinstance(p, int) and 1 <= p <= 65535}))
        self._limits = dict(request.limits)
        self._gmp: Any = None
        self.endpoint_ref = tool.endpoint
        self.config_name = CONFIG_NAME
        self.facts: dict[str, Any] = {}
        self.task_id: str | None = None
        self.target_id: str | None = None
        self.port_list_id: str | None = None

    # -- sessions
    @staticmethod
    def _gvm_connect(socket_path: str) -> Any:
        """A connected GMP session on gvmd's socket (python-gvm)."""
        try:
            from gvm.connections import UnixSocketConnection
            from gvm.protocols.gmp import GMP
        except ImportError:
            raise RuntimeError("python-gvm is not installed: install OP-06D with its openvas extra") from None
        return GMP(UnixSocketConnection(path=socket_path, timeout=GMP_TIMEOUT_S)).__enter__()

    @staticmethod
    def _open(socket_path: str, username: str, password: str) -> Any:
        gmp = OpenvasHandle._gvm_connect(socket_path)
        try:
            _xml(gmp.authenticate(username, password), "authenticate")
        except Exception:
            OpenvasHandle._disconnect(gmp)
            raise
        return gmp

    @staticmethod
    def _disconnect(gmp: Any) -> None:
        try:
            gmp.disconnect()
        except Exception:
            pass

    def _password(self) -> str:
        if self._tool.credential is None:
            raise RuntimeError(f"tool_credentials.{CREDENTIAL} was not read")
        return self._tool.credential.reveal()

    def _session(self) -> Any:
        if self._gmp is None:
            self._gmp = self._open(self._tool.socket_path, self._tool.username, self._password())
        return self._gmp

    # -- the plugin's remote calls
    def targets(self) -> list[str]:
        return [self._request.target]

    def create(self, targets: tuple[str, ...]) -> str:
        if not self._ports:
            raise ValueError("no open TCP ports were given to scan")
        gmp = self._session()
        feeds, base = self._readiness(gmp)
        config = self._ensure_config(gmp, base)
        self.facts = {"feeds": feeds, "config": config, "ports": list(self._ports), "alive_test": ALIVE_TEST,
                      "min_qod": MIN_QOD, "limits": dict(self._limits)}
        try:
            self.facts["gvmd"] = _text(_xml(gmp.get_version(), "get_version").find("version"), 40)
        except Exception:
            pass
        label = f"OP-06D {targets[0]} {uuid.uuid4().hex[:12]}"
        self.port_list_id = _xml(gmp.create_port_list(
            label, "T:" + ",".join(map(str, self._ports)), comment="created by OP-06D for one scan"),
            "create_port_list").get("id")
        self.target_id = _xml(gmp.create_target(
            label, hosts=[targets[0]], port_list_id=self.port_list_id, alive_test=ALIVE_TEST,
            reverse_lookup_only=False, reverse_lookup_unify=False, allow_simultaneous_ips=False,
            comment="created by OP-06D for one scan"), "create_target").get("id")
        self.task_id = _xml(gmp.create_task(
            label, config["id"], self.target_id, SCANNER_ID,
            preferences={"max_hosts": self._limits.get("max_hosts", 1),
                         "max_checks": self._limits.get("max_checks", 1),
                         "in_assets": "no", "auto_delete": "no"},
            comment="created by OP-06D for one scan"), "create_task").get("id")
        if not self.task_id:
            raise GmpError("create_task: gvmd returned no task id")
        return self.task_id

    @staticmethod
    def _readiness(gmp: Any) -> tuple[dict[str, str | None], ET.Element]:
        """The feed versions and Full and fast, once gvmd and its scanner can scan; else ``NotReady``."""
        feeds, why = feed_state(_xml(gmp.get_feeds(), "get_feeds"))
        if why is None:
            try:
                _xml(gmp.verify_scanner(SCANNER_ID), "verify_scanner")
            except GmpError as exc:
                why = f"the OpenVAS scanner does not answer ({exc})"
        base = None
        if why is None:
            base = _xml(gmp.get_scan_config(BASE_CONFIG_ID), "get_scan_config").find("config")
            if base is None or config_state(base)["nvt_count"] < 1:
                why = "no VTs are loaded (Full and fast has none)"
        if why is not None:
            raise NotReady(f"OpenVAS not ready: {why}; wait for the feed and VT load to finish and run again")
        assert base is not None
        return feeds, base

    def _ensure_config(self, gmp: Any, base: ET.Element) -> dict[str, Any]:
        """The ``OP-06D active`` config: reused when its families and settings
        hash to the list's, otherwise (re)created. Never one with an excluded or intrusive family."""
        listed = family_list()
        in_base = set(config_state(base)["families"]) | {
            _text(f.find("name"), 200) for f in base.findall("families/family")}
        wanted = sorted(f for f in listed["families"] if f in in_base)
        if not wanted:
            raise GmpError("Full and fast has none of the families on OP-06D's family list")
        target_hash = config_hash(wanted, False, SCANNER_PREFERENCES)
        facts = {"name": CONFIG_NAME, "families": wanted, "families_sha256": target_hash,
                 "family_list_version": listed["version"], "excluded": list(listed["excluded"]),
                 "intrusive": list(listed["intrusive"]),
                 "not_in_feed": sorted(set(listed["families"]) - in_base),
                 "not_listed": sorted(in_base - set(listed["families"]) - LEFT_OUT_FAMILIES),
                 **SCANNER_PREFERENCES}
        found = _xml(gmp.get_scan_configs(filter_string=f'name="{CONFIG_NAME}" rows=-1', details=True),
                     "get_scan_configs")
        for config in found.findall("config"):
            if _text(config.find("name"), 200) != CONFIG_NAME:
                continue
            state = config_state(config)
            if (not set(state["families"]) & LEFT_OUT_FAMILIES
                    and config_hash(state["families"], state["growing"], state["preferences"]) == target_hash):
                return {**facts, "id": state["id"], "reused": True}
            _xml(gmp.delete_scan_config(state["id"], ultimate=True), "delete_scan_config")
        config_id = _xml(gmp.create_scan_config(
            BASE_CONFIG_ID, CONFIG_NAME,
            comment=f"OP-06D active tier: Full and fast without {', '.join(sorted(LEFT_OUT_FAMILIES))}; "
                    f"family list v{listed['version']}; sha256 {target_hash}"), "create_scan_config").get("id")
        if not config_id:
            raise GmpError("create_scan_config: gvmd returned no config id")
        try:
            _xml(gmp.modify_scan_config_set_family_selection(
                config_id, [(f, False, True) for f in wanted], auto_add_new_families=False),
                "modify_scan_config_set_family_selection")
            for name, value in SCANNER_PREFERENCES.items():
                _xml(gmp.modify_scan_config_set_scanner_preference(config_id, name, value=value),
                     "modify_scan_config_set_scanner_preference")
            made = _xml(gmp.get_scan_config(config_id), "get_scan_config").find("config")
            state = config_state(made) if made is not None else None
            if state is None or set(state["families"]) & LEFT_OUT_FAMILIES:
                raise GmpError(f"the new {CONFIG_NAME} config holds an excluded or intrusive family")
            if config_hash(state["families"], state["growing"], state["preferences"]) != target_hash:
                raise GmpError(f"the new {CONFIG_NAME} config is not the family list's selection")
        except Exception:
            try:
                gmp.delete_scan_config(config_id, ultimate=True)
            except Exception:
                pass
            raise
        return {**facts, "id": config_id, "reused": False}

    def start(self) -> None:
        _xml(self._session().start_task(self.task_id), "start_task")

    def status(self) -> RemoteStatus:
        return task_status(_xml(self._session().get_task(self.task_id), "get_task"))

    def results(self) -> list[dict[str, Any]]:
        """Up to one more row than the result cap (so the toolbox sees a cut),
        QoD 70 or more, page by page."""
        rows: list[dict[str, Any]] = []
        first, total = 1, None
        gmp = self._session()
        while len(rows) <= MAX_RESULT_ROWS:
            page = _xml(gmp.get_results(
                task_id=self.task_id, details=True,
                filter_string=(f"task_id={self.task_id} min_qod={MIN_QOD} apply_overrides=0 "
                               f"rows={RESULTS_PAGE} first={first} sort=nvt")), "get_results")
            if total is None:
                total = _int(_text(page.find("result_count/filtered")), -1)
            found = [parse_result(r) for r in page.findall("result")]
            rows += [r for r in found if r["qod"] >= MIN_QOD]
            if len(found) < RESULTS_PAGE:
                break
            first += RESULTS_PAGE
        if total is not None and total >= 0:
            self.facts["results_total"] = total
        return rows[:MAX_RESULT_ROWS + 1]

    def stop_remote(self) -> None:
        if self.task_id is None:
            return
        gmp = self._open(self._tool.socket_path, self._tool.username, self._password())
        try:
            _xml(gmp.stop_task(self.task_id), "stop_task")
        finally:
            self._disconnect(gmp)

    def close(self) -> None:
        if self._gmp is not None:
            self._disconnect(self._gmp)
            self._gmp = None

    def cleanup(self) -> str:
        """Delete the task, the target and the port list this action created,
        once the task has ended (waiting up to ``CLEANUP_WAIT_S`` for a stop to
        finish). The config stays."""
        if not (self.task_id or self.target_id or self.port_list_id):
            return ""
        gmp = self._open(self._tool.socket_path, self._tool.username, self._password())
        removed: list[str] = []
        try:
            if self.task_id:
                waited = 0.0
                state = task_status(_xml(gmp.get_task(self.task_id), "get_task"))
                while not state.done and state.state != "New" and waited < CLEANUP_WAIT_S:
                    time.sleep(CLEANUP_POLL_S)
                    waited += CLEANUP_POLL_S
                    state = task_status(_xml(gmp.get_task(self.task_id), "get_task"))
                if not state.done and state.state != "New":
                    return (f"nothing: task {self.task_id} is still {state.state} on the service; its target "
                            "and port list stay with it")
                _xml(gmp.delete_task(self.task_id, ultimate=True), "delete_task")
                removed.append(f"task {self.task_id}")
            if self.target_id:
                _xml(gmp.delete_target(self.target_id, ultimate=True), "delete_target")
                removed.append(f"target {self.target_id}")
            if self.port_list_id:
                _xml(gmp.delete_port_list(self.port_list_id, ultimate=True), "delete_port_list")
                removed.append(f"port list {self.port_list_id}")
        finally:
            self._disconnect(gmp)
        return ", ".join(removed)


def recovery_stop(request: RecoveryRequest) -> str:
    """Stop a task a run left on gvmd, by its id, through the same socket and credential."""
    socket_path, username = parse_endpoint(request.endpoint_ref)
    credential = request.credentials.get(CREDENTIAL)
    if credential is None:
        raise RuntimeError(f"tool_credentials.{CREDENTIAL} was not given")
    gmp = OpenvasHandle._open(socket_path, username, credential.reveal())
    try:
        try:
            state = task_status(_xml(gmp.get_task(request.task_id), "get_task"))
        except GmpError as exc:
            if " 404" in str(exc):
                return "not found on the service"
            raise
        if state.done:
            return f"already {state.state.lower()}"
        _xml(gmp.stop_task(request.task_id), "stop_task")
        return "stopped"
    finally:
        OpenvasHandle._disconnect(gmp)


# --- normalization ---------------------------------------------------------------------------

def severity_band(score: float) -> Severity:
    """Greenbone's bands: High 7.0 and above, Medium 4.0 and above, Low above 0, Log (0) as Info."""
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0:
        return Severity.LOW
    return Severity.INFO


RATE_NOT_CAPPED = "openvas_rate_not_capped"
MAY_DISRUPT = "openvas_may_disrupt"
NOT_READY = "openvas_not_ready"


def normalize_openvas(findings: object, *, provenance: Provenance, in_scope=None,
                      severity_mapping=None) -> tuple[list[Finding], list[NormalizationIssue]]:
    """One finding per result, never merged. Every executed action also notes
    that the rate is not capped and that the scan can disrupt fragile
    services; a scan gvmd was not ready for is noted as such. Never raises."""
    if not isinstance(findings, dict):
        return [], [tool_issue("malformed_openvas_output", "findings is not a dict", findings)]
    issues: list[NormalizationIssue] = []
    limits = findings.get("limits") if isinstance(findings.get("limits"), dict) else {}
    task = findings.get("remote_task") if isinstance(findings.get("remote_task"), dict) else {}
    if task.get("task_id"):  # a task was created on the service: the scan ran or was about to
        issues.append(tool_issue(RATE_NOT_CAPPED, (
            "OpenVAS has no packets-per-second cap: OP-06D limits it to max_hosts="
            f"{limits.get('max_hosts', '?')} and max_checks={limits.get('max_checks', '?')} (from the "
            "engagement's max_rps), but the request rate itself was not capped."), dict(limits)))
        issues.append(tool_issue(MAY_DISRUPT, (
            "OpenVAS's active checks can exhaust or crash fragile services, even with safe checks on and "
            "without the denial-of-service, credential-guessing and intrusive-tier families.")))
    err = findings.get("error") if isinstance(findings.get("error"), dict) else {}
    if "OpenVAS not ready" in str(err.get("message") or ""):
        issues.append(tool_issue(NOT_READY, str(err["message"]), {"code": err.get("code")}))
    out: list[Finding] = []
    for r in findings.get("results") or []:
        if not isinstance(r, dict) or not isinstance(r.get("host"), str) or not r.get("oid"):
            issues.append(tool_issue("malformed_openvas_result", "a result is not an OpenVAS result", r))
            continue
        score = float(r.get("severity") or 0)
        severity = severity_band(score)
        port = r.get("port") if isinstance(r.get("port"), int) else None
        asset = Asset(ip=r["host"], port=port, protocol=r.get("protocol") or None)
        evidence = {k: r[k] for k in ("oid", "family", "qod", "qod_type", "cvss_vector", "solution",
                                      "solution_type", "detection", "result_id", "port_text")
                    if r.get(k) not in (None, "", [])}
        evidence["cvss"] = score
        for kind in ("cert_bund", "dfn_cert"):
            if r.get(kind):
                evidence[kind] = list(r[kind])
        finding = tool_finding(
            NAME, Category.VULNERABILITY if score > 0 else Category.OTHER, str(r.get("name") or r["oid"]),
            severity, asset, str(r.get("summary") or "") or None, evidence, provenance,
            key=f"{r['oid']} {r.get('port_text') or port}", tags=[NAME])
        references = list(r.get("urls") or []) + [f"CERT-Bund {c}" for c in r.get("cert_bund") or []] \
            + [f"DFN-CERT {c}" for c in r.get("dfn_cert") or []]
        out.append(finding.model_copy(update={"cve": list(r.get("cves") or []), "cvss_score": score,
                                              "references": references}))
    return out, issues


# --- the report ------------------------------------------------------------------------------

def coverage_text(c: Mapping[str, Any] | None) -> str:
    if not c:
        return NOT_RECORDED
    facts = c.get("facts") if isinstance(c.get("facts"), dict) else {}
    config = facts.get("config") if isinstance(facts.get("config"), dict) else {}
    ports = ", ".join(str(p) for p in facts.get("ports") or []) or "not recorded"
    limits = c.get("limits") if isinstance(c.get("limits"), dict) else {}
    text = (f"OpenVAS scan of {', '.join(c.get('hosts') or [])} on TCP port(s) {ports} with the scan config "
            f"{c.get('config') or CONFIG_NAME}")
    if config.get("id"):
        text += f" (id {config['id']}, families sha256 {config.get('families_sha256')})"
    text += (f", alive test {facts.get('alive_test') or ALIVE_TEST}, max_hosts={limits.get('max_hosts')}, "
             f"max_checks={limits.get('max_checks')}: {c.get('results', 0)} result(s) with a QoD of "
             f"{facts.get('min_qod', MIN_QOD)} or more.")
    return text


def methodology(coverages: list[Mapping[str, Any]], findings: list[Any]) -> list[str]:
    """The scan config, the feed versions, the load settings, how results are
    kept and rated, and the data notices."""
    facts = next((c["facts"] for c in coverages if isinstance(c.get("facts"), dict) and c["facts"]), {})
    config = facts.get("config") if isinstance(facts.get("config"), dict) else {}
    lines: list[str] = []
    if config:
        excluded = config.get("excluded") or sorted(EXCLUDED_FAMILIES)
        intrusive = config.get("intrusive") or sorted(INTRUSIVE_FAMILIES)
        lines.append(
            f"Scan config {config.get('name', CONFIG_NAME)} (id {config.get('id')}), the active tier "
            "(enumeration and vulnerability detection only): Full and fast without the families that guess "
            f"credentials or deny service ({', '.join(excluded)}) and without the intrusive tier's families, "
            f"whose checks try to gain access ({', '.join(intrusive)}); "
            f"{len(config.get('families') or [])} families from OP-06D's family list version "
            f"{config.get('family_list_version')} (sha256 {config.get('families_sha256')}); new NVTs and families "
            f"are not added; safe checks {'on' if config.get('safe_checks') == 'yes' else 'off'}; virtual-host "
            f"expansion {'off' if config.get('expand_vhosts') == 'no' else 'on'}.")
        if config.get("not_listed"):
            lines.append("Families in this feed's Full and fast that the family list does not name, so not "
                         f"scanned: {', '.join(config['not_listed'])}.")
    feeds = facts.get("feeds") if isinstance(facts.get("feeds"), dict) else {}
    if feeds:
        lines.append("Feed versions: " + ", ".join(f"{k} {feeds.get(k) or 'not reported'}" for k in FEED_TYPES)
                     + (f" (gvmd {facts['gvmd']})" if facts.get("gvmd") else "") + ".")
    limits = facts.get("limits") if isinstance(facts.get("limits"), dict) else {}
    if limits:
        lines.append(f"Load settings: max_hosts={limits.get('max_hosts')}, max_checks={limits.get('max_checks')} "
                     "(from the engagement's max_rps); OpenVAS has no packets-per-second cap.")
    lines.append(f"Results kept: QoD {facts.get('min_qod', MIN_QOD)} or more (Greenbone's default filter), one "
                 "finding each; severity from Greenbone's CVSS score in Greenbone's bands: High 7.0 and above, "
                 "Medium 4.0 to 6.9, Low above 0, Log as Info.")
    lines.append(ODBL_NOTICE + ".")
    if any(f.evidence.get("cert_bund") for f in findings):
        lines.append(CERT_BUND_NOTICE + ".")
    if any(f.evidence.get("dfn_cert") for f in findings):
        lines.append(DFN_CERT_NOTICE + ".")
    return lines


_SHOWN_AS_DETAILS = ("cvss", "cvss_vector", "qod", "qod_type", "oid", "family", "solution", "solution_type")


def finding_view(title: str, port: int | None, protocol: str | None,
                 evidence: dict[str, Any]) -> tuple[str, list[tuple[str, str]], dict[str, Any]]:
    details: list[tuple[str, str]] = []
    if evidence.get("cvss_vector"):  # the score itself is the finding's CVSS line
        details.append(("CVSS vector", str(evidence["cvss_vector"])))
    if evidence.get("qod") is not None:
        details.append(("QoD", f"{evidence['qod']}%" + (f" ({evidence['qod_type']})"
                                                       if evidence.get("qod_type") else "")))
    if evidence.get("oid"):
        details.append(("NVT", str(evidence["oid"]) + (f" ({evidence['family']})" if evidence.get("family") else "")))
    if evidence.get("solution"):
        details.append(("Solution", (f"{evidence['solution_type']}: " if evidence.get("solution_type") else "")
                        + str(evidence["solution"])))
    return title, details, {k: v for k, v in evidence.items() if k not in _SHOWN_AS_DETAILS}


LONG_RUNNING = LongRunning(
    handle_factory=OpenvasHandle,
    min_run_seconds=600,
    stop_lead_seconds=60,
    rate_mapping=rate_mapping,
    rate_floor=RATE_FLOOR,
    recovery_stop=recovery_stop,
    has_packet_rate_cap=False,
    credential_names=(CREDENTIAL,),
    poll_interval_s=30.0,
)

PLUGIN = ToolPlugin(
    name=NAME,
    plan_order=30,
    build=build,
    normalize=normalize_openvas,
    label=lambda parameters: "vulnerability scan (OpenVAS)",
    coverage_text=coverage_text,
    plan_steps=(PlanStep(PER_ADDRESS, {}, reason=f"recon: OpenVAS vulnerability scan; {PORTS_FROM_RUN}",
                         grouped_verb="vulnerability-scanned"),),
    status_causes={},
    refusal_limitations={NO_OPEN_PORTS: f"{NAME}_not_run"},
    once_per_run_issue_kinds=frozenset({RATE_NOT_CAPPED, MAY_DISRUPT}),
    finding_view=finding_view,
    fixed_plan_only=True,
    long_running=LONG_RUNNING,
    check_options=check_options,
    opt_in=True,
    methodology=methodology,
)
