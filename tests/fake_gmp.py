# SPDX-License-Identifier: AGPL-3.0-or-later
"""A fake gvmd speaking the parts of GMP the openvas plugin uses, for tests only.

``FakeGvmd`` holds the state (feeds, scanner, scan configs, port lists,
targets, tasks and their results) and records every call. ``connect`` stands
in for ``OpenvasHandle._gvm_connect``: it returns a ``FakeGmp`` session whose
methods take python-gvm's arguments and answer with GMP XML strings, as
python-gvm's default string transform does. Nothing here touches a socket.

Scan configs behave as gvmd 26 does: a family selection whose family is
static but includes all its VTs is refused with gvmd's 400 status text, and
scanner preferences are stored but never reported (neither in
``get_scan_config`` nor in ``get_scan_config_preferences``).

A task advances ``step`` percent on every ``get_task`` after ``start_task``
and is ``Done`` at 100; ``stop_task`` leaves it ``Stopped`` with the results
it had reached (each result has the percent at which it appears).
"""

from __future__ import annotations

import itertools
import json
import re
import threading
from dataclasses import dataclass, field
from typing import Any
from xml.sax.saxutils import escape, quoteattr

from op06d.plugins import openvas

SECRET = "s3cret-gvmd-admin-password"
SOCKET = "/run/gvmd/gvmd.sock"
GMP_VERSION = "22.7"  # what get_version answers: the GMP protocol version
FEEDS = {"NVT": "202612130605", "SCAP": "202612130233", "CERT": "202612130154", "GVMD_DATA": "202612110958"}


def _listed() -> list[str]:
    return json.loads(openvas.FAMILIES_FILE.read_text(encoding="utf-8"))["families"]


# Full and fast in this fake feed: the listed families but one, the excluded
# and intrusive ones, and one the list does not name.
MISSING_FROM_FEED = "IT-Grundschutz-deprecated"
UNLISTED = "Credentials"


def base_families() -> list[str]:
    return sorted([f for f in _listed() if f != MISSING_FROM_FEED] + sorted(openvas.EXCLUDED_FAMILIES)
                  + sorted(openvas.INTRUSIVE_FAMILIES) + [UNLISTED])


@dataclass
class Result:
    oid: str
    name: str
    port: str = "80/tcp"
    severity: float = 5.0
    qod: int = 80
    percent: int = 50  # the task progress at which it appears
    host: str | None = None  # None: the task's target
    family: str = "Web Servers"
    cves: tuple[str, ...] = ()
    cert_bund: tuple[str, ...] = ()
    dfn_cert: tuple[str, ...] = ()
    solution: str = "Update to the latest version."
    solution_type: str = "VendorFix"
    summary: str = ""


def default_results() -> list[Result]:
    return [
        Result("1.3.6.1.4.1.25623.1.0.117491", "Apache HTTP Server < 2.4.49 Multiple Vulnerabilities",
               severity=9.8, percent=40, cves=("CVE-2021-39275", "CVE-2021-40438"),
               cert_bund=("WID-SEC-2023-0123",), dfn_cert=("DFN-CERT-2021-1883",),
               summary="Apache HTTP Server is prone to multiple vulnerabilities."),
        Result("1.3.6.1.4.1.25623.1.0.108440", "Cleartext Transmission of Sensitive Information via HTTP",
               severity=4.8, percent=60, solution="Enforce HTTPS.", solution_type="Workaround"),
        Result("1.3.6.1.4.1.25623.1.0.11213", "HTTP Debugging Methods (TRACE/TRACK) Enabled",
               severity=2.6, percent=70, qod=99),
        Result("1.3.6.1.4.1.25623.1.0.10107", "HTTP Server type and version", severity=0.0, percent=80,
               family="Product detection", solution="", solution_type=""),
        Result("1.3.6.1.4.1.25623.1.0.900001", "A guess below the QoD threshold", severity=7.5, percent=50,
               qod=30),
    ]


@dataclass
class Task:
    name: str
    config_id: str
    target_id: str
    scanner_id: str
    preferences: dict[str, Any]
    state: str = "New"
    progress: int = 0


@dataclass
class FakeGvmd:
    password: str = SECRET
    feeds: dict[str, str] = field(default_factory=lambda: dict(FEEDS))
    syncing: str | None = None  # a feed type shown as currently_syncing
    nvt_unavailable: bool = False
    scanner_ok: bool = True
    nvt_count: int = 92_000
    families: list[str] = field(default_factory=base_families)
    results: list[Result] = field(default_factory=default_results)
    step: int = 25
    stop_ignored: bool = False  # stop_task answers OK but the task stays Stop Requested
    stop_fails: bool = False  # stop_task answers an error
    add_on_create: str | None = None  # a family gvmd's copy keeps selected whatever is asked
    preference_fails: bool = False  # modify_scan_config_set_scanner_preference answers an error
    honour_min_qod: bool = True
    calls: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    configs: dict[str, dict[str, Any]] = field(default_factory=dict)
    port_lists: dict[str, dict[str, Any]] = field(default_factory=dict)
    targets: dict[str, dict[str, Any]] = field(default_factory=dict)
    tasks: dict[str, Task] = field(default_factory=dict)
    sessions: int = 0
    _ids: Any = field(default_factory=lambda: itertools.count(1))
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def __post_init__(self) -> None:
        self.configs[openvas.BASE_CONFIG_ID] = {
            "name": "Full and fast", "families": {f: True for f in self.families}, "growing_all": True,
            "preferences": {"safe_checks": "yes", "expand_vhosts": "yes"}, "predefined": True}

    # -- helpers for tests
    def connect(self, socket_path: str) -> "FakeGmp":
        self.calls.append(("connect", {"path": socket_path}))
        self.sessions += 1
        return FakeGmp(self)

    def names(self) -> list[str]:
        return [name for name, _ in self.calls]

    def args(self, name: str) -> list[dict[str, Any]]:
        return [a for n, a in self.calls if n == name]

    def new_id(self, kind: str) -> str:
        with self._lock:
            return f"{kind}-{next(self._ids):04d}"

    def visible(self, task: Task) -> list[Result]:
        return [r for r in self.results if r.percent <= task.progress]

    def add_config(self, name: str, families: list[str], *, growing: bool = True,
                   new_families: bool = False, preferences: dict[str, str] | None = None) -> str:
        """A config already on gvmd, as someone else might have left it."""
        config_id = self.new_id("config")
        self.configs[config_id] = {"name": name, "families": {f: growing for f in families},
                                   "growing_all": new_families,
                                   "preferences": dict(preferences or openvas.SCANNER_PREFERENCES)}
        return config_id


def _ok(tag: str, status: str = "200", **attrs: str) -> str:
    extra = "".join(f" {k}={quoteattr(v)}" for k, v in attrs.items())
    return f'<{tag} status="{status}" status_text="OK"{extra}/>'


def _err(tag: str, status: str, text: str) -> str:
    return f"<{tag} status={quoteattr(status)} status_text={quoteattr(text)}/>"


class FakeGmp:
    """One GMP session. Every method records its call and answers with XML."""

    def __init__(self, gvmd: FakeGvmd) -> None:
        self.g = gvmd
        self.authenticated = False

    def _rec(self, _call: str, **kwargs: Any) -> None:
        self.g.calls.append((_call, kwargs))

    def disconnect(self) -> None:
        self._rec("disconnect")

    def authenticate(self, username: str, password: str) -> str:
        self._rec("authenticate", username=username)  # the password is never recorded
        if password != self.g.password:
            return _err("authenticate_response", "400", "Authentication failed")
        self.authenticated = True
        return '<authenticate_response status="200" status_text="OK"><role>Admin</role></authenticate_response>'

    def get_version(self) -> str:
        self._rec("get_version")
        return (f'<get_version_response status="200" status_text="OK"><version>{GMP_VERSION}</version>'
                "</get_version_response>")

    def get_feeds(self) -> str:
        self._rec("get_feeds")
        parts = []
        for kind, version in self.g.feeds.items():
            body = f"<type>{kind}</type><name>Greenbone Community {kind}</name><version>{version}</version>"
            if self.g.syncing == kind:
                body += "<currently_syncing><timestamp>2026-12-13T12:00:00Z</timestamp></currently_syncing>"
            if kind == "NVT" and self.g.nvt_unavailable:
                body += "<sync_not_available><error>no NVTs</error></sync_not_available>"
            parts.append(f"<feed>{body}</feed>")
        return f'<get_feeds_response status="200" status_text="OK">{"".join(parts)}</get_feeds_response>'

    def verify_scanner(self, scanner_id: str) -> str:
        self._rec("verify_scanner", scanner_id=scanner_id)
        if not self.g.scanner_ok:
            return _err("verify_scanner_response", "503", "Service temporarily down")
        return '<verify_scanner_response status="200" status_text="OK"><version>OSP 22.7</version></verify_scanner_response>'

    # -- scan configs
    def _config_xml(self, config_id: str, details: bool = True) -> str:
        c = self.g.configs[config_id]
        fams = "".join(
            f"<family><name>{escape(name)}</name><nvt_count>{(self.g.nvt_count // max(len(self.g.families), 1))}"
            f"</nvt_count><max_nvt_count>1</max_nvt_count><growing>{1 if growing else 0}</growing></family>"
            for name, growing in sorted(c["families"].items()))
        # gvmd 26 lists only VT preferences here (each with its VT's OID), never scanner preferences.
        prefs = ('<preference><nvt oid="1.3.6.1.4.1.25623.1.0.100315"><name>Ping Host</name></nvt>'
                 "<name>Report about unrechable Hosts</name><value>no</value></preference>")
        nvts = self.g.nvt_count if c["families"] else 0
        if config_id == openvas.BASE_CONFIG_ID:
            nvts = self.g.nvt_count
        return (f'<config id="{config_id}"><name>{escape(c["name"])}</name><nvt_count>{nvts}</nvt_count>'
                f'<family_count>{len(c["families"])}<growing>{1 if c["growing_all"] else 0}</growing></family_count>'
                + (f"<families>{fams}</families><preferences>{prefs}</preferences>" if details else "")
                + "</config>")

    def get_scan_config(self, config_id: str) -> str:
        self._rec("get_scan_config", config_id=config_id)
        if config_id not in self.g.configs:
            return _err("get_configs_response", "404", "Failed to find config")
        return f'<get_configs_response status="200" status_text="OK">{self._config_xml(config_id)}</get_configs_response>'

    def get_scan_config_preferences(self, *, nvt_oid: str | None = None, config_id: str | None = None) -> str:
        self._rec("get_scan_config_preferences", nvt_oid=nvt_oid, config_id=config_id)
        return ('<get_preferences_response status="200" status_text="OK"><preference>'
                '<nvt oid="1.3.6.1.4.1.25623.1.0.100315"><name>Ping Host</name></nvt>'
                "<name>Report about unrechable Hosts</name><value>no</value></preference>"
                "</get_preferences_response>")

    def get_scan_configs(self, *, filter_string: str | None = None, details: bool | None = None, **_: Any) -> str:
        self._rec("get_scan_configs", filter_string=filter_string, details=details)
        m = re.search(r'name="([^"]*)"', filter_string or "")
        ids = [i for i, c in self.g.configs.items() if m is None or c["name"] == m.group(1)]
        body = "".join(self._config_xml(i, bool(details)) for i in ids)
        return f'<get_configs_response status="200" status_text="OK">{body}</get_configs_response>'

    def create_scan_config(self, config_id: str, name: str, *, comment: str | None = None) -> str:
        self._rec("create_scan_config", config_id=config_id, name=name, comment=comment)
        base = self.g.configs[config_id]
        new = self.g.new_id("config")
        self.g.configs[new] = {"name": name, "families": dict(base["families"]), "growing_all": base["growing_all"],
                               "preferences": dict(base["preferences"])}
        return _ok("create_config_response", "201", id=new)

    def modify_scan_config_set_family_selection(self, config_id: str, families: list, *,
                                                auto_add_new_families: bool | None = None) -> str:
        self._rec("modify_scan_config_set_family_selection", config_id=config_id, families=list(families),
                  auto_add_new_families=auto_add_new_families)
        c = self.g.configs[config_id]
        for name, growing, every in families:
            if not growing and every:
                return _err("modify_config_response", "400", f'Family "{name}" must be growing and include all '
                                                              "VTs or it must be static and empty.")
        c["families"] = {name: bool(growing) for name, growing, _all in families}
        c["growing_all"] = bool(auto_add_new_families)
        if self.g.add_on_create:
            c["families"][self.g.add_on_create] = False
        return _ok("modify_config_response")

    def modify_scan_config_set_scanner_preference(self, config_id: str, name: str, *, value: str | None = None) -> str:
        self._rec("modify_scan_config_set_scanner_preference", config_id=config_id, name=name, value=value)
        if self.g.preference_fails:
            return _err("modify_config_response", "400", "Failed to modify scanner preference")
        self.g.configs[config_id]["preferences"][name] = value
        return _ok("modify_config_response")

    def delete_scan_config(self, config_id: str, *, ultimate: bool = False) -> str:
        self._rec("delete_scan_config", config_id=config_id, ultimate=ultimate)
        self.g.configs.pop(config_id, None)
        return _ok("delete_config_response")

    # -- port lists, targets, tasks
    def create_port_list(self, name: str, port_range: str, *, comment: str | None = None) -> str:
        self._rec("create_port_list", name=name, port_range=port_range, comment=comment)
        new = self.g.new_id("portlist")
        self.g.port_lists[new] = {"name": name, "port_range": port_range}
        return _ok("create_port_list_response", "201", id=new)

    def create_target(self, name: str, **kwargs: Any) -> str:
        self._rec("create_target", name=name, **kwargs)
        new = self.g.new_id("target")
        self.g.targets[new] = {"name": name, **kwargs}
        return _ok("create_target_response", "201", id=new)

    def create_task(self, name: str, config_id: str, target_id: str, scanner_id: str, **kwargs: Any) -> str:
        self._rec("create_task", name=name, config_id=config_id, target_id=target_id, scanner_id=scanner_id,
                  **kwargs)
        new = self.g.new_id("task")
        self.g.tasks[new] = Task(name, config_id, target_id, scanner_id, dict(kwargs.get("preferences") or {}))
        return _ok("create_task_response", "201", id=new)

    def start_task(self, task_id: str) -> str:
        self._rec("start_task", task_id=task_id)
        self.g.tasks[task_id].state = "Requested"
        return '<start_task_response status="202" status_text="OK, request submitted"><report_id>r1</report_id></start_task_response>'

    def get_task(self, task_id: str) -> str:
        self._rec("get_task", task_id=task_id)
        task = self.g.tasks.get(task_id)
        if task is None:
            return _err("get_tasks_response", "404", f"Failed to find task '{task_id}'")
        if task.state in ("Requested", "Queued", "Running"):
            task.progress = min(100, task.progress + self.g.step)
            task.state = "Done" if task.progress >= 100 else "Running"
        progress = -1 if task.state == "Done" else task.progress
        return (f'<get_tasks_response status="200" status_text="OK"><task id="{task_id}">'
                f"<name>{escape(task.name)}</name><status>{task.state}</status><progress>{progress}</progress>"
                "</task></get_tasks_response>")

    def stop_task(self, task_id: str) -> str:
        self._rec("stop_task", task_id=task_id)
        if self.g.stop_fails:
            return _err("stop_task_response", "503", "Service temporarily down")
        task = self.g.tasks.get(task_id)
        if task is None:
            return _err("stop_task_response", "404", f"Failed to find task '{task_id}'")
        if task.state not in openvas.ENDED_STATES:
            task.state = "Stop Requested" if self.g.stop_ignored else "Stopped"
        return _ok("stop_task_response", "202")

    def get_results(self, *, filter_string: str | None = None, task_id: str | None = None,
                    details: bool | None = None, **_: Any) -> str:
        self._rec("get_results", filter_string=filter_string, task_id=task_id, details=details)
        f = filter_string or ""
        task_m = re.search(r"task_id=(\S+)", f)
        task = self.g.tasks.get(task_m.group(1)) if task_m else None
        rows = self.g.visible(task) if task is not None else []
        qod_m = re.search(r"min_qod=(\d+)", f)
        if qod_m and self.g.honour_min_qod:
            rows = [r for r in rows if r.qod >= int(qod_m.group(1))]
        first = int(re.search(r"first=(\d+)", f).group(1)) if "first=" in f else 1
        count = int(re.search(r"rows=(-?\d+)", f).group(1)) if "rows=" in f else 10
        filtered = len(rows)
        page = rows[first - 1:first - 1 + count] if count > 0 else rows
        target = self.g.targets.get(task.target_id) if task is not None else None
        default_host = (target or {}).get("hosts", ["?"])[0]
        body = "".join(self._result_xml(r, default_host, i) for i, r in enumerate(page, start=first))
        return (f'<get_results_response status="200" status_text="OK">{body}'
                f"<result_count>{filtered}<filtered>{filtered}</filtered><page>{len(page)}</page></result_count>"
                "</get_results_response>")

    @staticmethod
    def _result_xml(r: Result, default_host: str, n: int) -> str:
        refs = "".join(f'<ref type="cve" id="{c}"/>' for c in r.cves)
        refs += "".join(f'<ref type="cert-bund" id="{c}"/>' for c in r.cert_bund)
        refs += "".join(f'<ref type="dfn-cert" id="{c}"/>' for c in r.dfn_cert)
        refs += '<ref type="url" id="https://example.test/advisory"/>' if r.cves else ""
        tags = f"cvss_base_vector=AV:N/AC:L/Au:N/C:P/I:P/A:P|summary={r.summary}|insight=x" if r.summary else ""
        solution = (f'<solution type="{r.solution_type}">{escape(r.solution)}</solution>' if r.solution else "")
        return (f'<result id="result-{n:04d}"><name>{escape(r.name)}</name><host>{r.host or default_host}'
                f"<asset asset_id=\"a\"/><hostname/></host><port>{r.port}</port>"
                f'<nvt oid="{r.oid}"><type>nvt</type><name>{escape(r.name)}</name><family>{escape(r.family)}</family>'
                f"<cvss_base>{r.severity}</cvss_base><tags>{escape(tags)}</tags>{solution}<refs>{refs}</refs></nvt>"
                f"<severity>{r.severity}</severity><qod><value>{r.qod}</value><type>remote_banner</type></qod>"
                f"<description>Installed version: 2.4.25</description></result>")

    def delete_task(self, task_id: str, *, ultimate: bool = False) -> str:
        self._rec("delete_task", task_id=task_id, ultimate=ultimate)
        self.g.tasks.pop(task_id, None)
        return _ok("delete_task_response")

    def delete_target(self, target_id: str, *, ultimate: bool = False) -> str:
        self._rec("delete_target", target_id=target_id, ultimate=ultimate)
        self.g.targets.pop(target_id, None)
        return _ok("delete_target_response")

    def delete_port_list(self, port_list_id: str, *, ultimate: bool = False) -> str:
        self._rec("delete_port_list", port_list_id=port_list_id, ultimate=ultimate)
        self.g.port_lists.pop(port_list_id, None)
        return _ok("delete_port_list_response")
