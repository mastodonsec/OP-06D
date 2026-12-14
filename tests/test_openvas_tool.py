# SPDX-License-Identifier: AGPL-3.0-or-later
"""The openvas plugin against the fake gvmd in ``tests/fake_gmp.py``: opt-in,
readiness, exactly what is created on gvmd, the OP-06D active config
(created, reused, recreated, never with an excluded family), the rate mapping
and floor, approval on every run, stop, recovery and cleanup, QoD filtering,
severity bands, the report text and the credential rules."""

from __future__ import annotations

import ast
import dataclasses
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

import fake_gmp
import op06d.registry
from fake_remote_tool import FakeClock
from op06d.audit import AuditLog, read_log
from op06d.engagement import parse_engagement
from op06d.gate import Gate
from op06d.normalize import Provenance, Severity
from op06d.nmap_tool import NmapTool
from op06d.plugins import openvas
from op06d.redaction import scrub_text
from op06d.registry import SHIPPED_PLUGINS, build_tools
from op06d.remote import RecoveryRequest
from op06d.targets import plan_targets
from op06d.toolchain import TOOLCHAIN_ENV
from op06d.toolplugin import Registry
from op06d.tools import GatedToolbox, Outcome, Risk, ToolAction, ToolOutput

IP = "172.31.77.11"
OUT = "172.31.77.20"
ENV = "OP06D_TEST_GMP_PASSWORD"
STOP_LEAD = 6  # remote.MIN_STOP_LEAD_S: the real-time wait for an unconfirmed stop
# Never in the OP-06D active config: the always-excluded families and the intrusive tier.
LEFT_OUT = {"Brute force attacks", "Default Accounts", "Denial of Service", "Buffer overflow",
            "Gain a shell remotely", "Privilege escalation", "Remote file access", "Web application abuses"}


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.delenv(TOOLCHAIN_ENV, raising=False)
    monkeypatch.setenv(ENV, fake_gmp.SECRET)
    monkeypatch.setattr(openvas, "CLEANUP_POLL_S", 0.001)
    monkeypatch.setattr(openvas, "CLEANUP_WAIT_S", 0.01)
    openvas.family_list.cache_clear()
    yield
    openvas.family_list.cache_clear()


@pytest.fixture
def gvmd(monkeypatch):
    service = fake_gmp.FakeGvmd()
    monkeypatch.setattr(openvas.OpenvasHandle, "_gvm_connect", staticmethod(service.connect))
    return service


@pytest.fixture
def short_stop(monkeypatch):
    """The plugin with the stop-lead floor, so an unconfirmed stop waits seconds, not a minute."""
    plugin = dataclasses.replace(openvas.PLUGIN, long_running=dataclasses.replace(
        openvas.LONG_RUNNING, stop_lead_seconds=STOP_LEAD))
    monkeypatch.setattr(op06d.registry, "REGISTRY",
                        Registry(tuple(plugin if p.name == openvas.NAME else p for p in SHIPPED_PLUGINS)))


def _data(start: datetime, end: datetime, *, max_rps: int = 25, enabled: bool = True,
          options: dict | None = None) -> dict:
    data = {
        "engagement": "openvas-test",
        "authorization": {"client": "Test", "signed_scope_ref": "SOW-1", "authorized_by": "ops@example.com",
                          "window": [start.isoformat(), end.isoformat()]},
        "scope": {"in_scope": ["dvwa.lab", IP], "out_of_scope": [OUT]},
        "intensity": {"max_rps": max_rps, "destructive": False},
        "objective": "recon",
        "tool_credentials": {"openvas": {"ref": "gvmd-admin", "source": f"env:{ENV}"}},
    }
    if enabled:
        data["tool_options"] = {"openvas": options or {"gmp_socket": fake_gmp.SOCKET, "credential": "openvas"}}
    return data


def _engagement(clock=None, seconds_left: float = 7200, **kw):
    now = clock() if clock is not None else datetime.now(timezone.utc)
    return parse_engagement(yaml.safe_dump(_data(now - timedelta(hours=1), now + timedelta(seconds=seconds_left),
                                                 **kw)))


class FakeNmap:
    name, description, risk, destructive = "nmap", "fake nmap", Risk.ACTIVE_RECON, False
    allowed_parameters = frozenset({"profile"})
    open_tcp_ports = staticmethod(NmapTool.open_tcp_ports)

    def __init__(self, ports=(22, 80)):
        self.ports = ports

    def run(self, target, parameters, *, hostname=None, deadline=None):
        return ToolOutput({"scanner": "nmap", "hosts": [{
            "status": "up", "addresses": [{"address": target, "type": "ipv4"}], "hostnames": [],
            "ports": [{"port": p, "protocol": "tcp", "state": "open", "service": {"name": "http"}}
                      for p in self.ports]}], "summary": {}}, raw="<x/>", status="ok")


class Approver:
    def __init__(self, answer: bool = True) -> None:
        self.answer, self.requests = answer, []

    def approve(self, request) -> bool:
        self.requests.append(request)
        return self.answer


@dataclasses.dataclass
class Box:
    box: GatedToolbox
    log: AuditLog
    clock: FakeClock
    approver: Approver

    def scan(self, target: str = IP, *, ports_first: bool = True):
        if ports_first:
            assert self.box.execute(ToolAction("nmap", target, {"profile": "service"}), iteration=1).executed
        return self.box.execute(ToolAction(openvas.NAME, target, {}), iteration=2)

    def events(self):
        return read_log(self.log.path)


def _box(tmp_path, *, seconds_left: float = 7200, max_rps: int = 25, ports=(22, 80),
         approver: Approver | None = None) -> Box:
    clock = FakeClock()
    eng = _engagement(clock, seconds_left, max_rps=max_rps)
    [tool] = [t for t in build_tools(eng) if t.name == openvas.NAME]
    log = AuditLog.for_engagement(eng, tmp_path / "audit", clock=clock)
    gate = Gate(eng, resolver=lambda h: [IP], audit_pin=log.record_dns_pin, now=clock)
    approver = approver or Approver()
    box = GatedToolbox(eng, gate, log, [FakeNmap(ports), tool], approver=approver,
                       sleep=lambda s: clock.advance(s))
    return Box(box, log, clock, approver)


def _creates(gvmd) -> list[str]:
    return [n for n in gvmd.names() if n.startswith("create_")]


# --- opt-in and options -----------------------------------------------------------------------

def test_without_tool_options_openvas_is_not_built_or_planned():
    eng = _engagement(enabled=False)
    assert openvas.NAME not in [t.name for t in build_tools(eng)]
    plan = plan_targets(eng, preview=lambda t: [IP])
    assert plan.plan_line() == "plan: 1 nmap + 1 httpx + 1 ffuf + 1 nuclei"
    assert [a.tool for a in plan.actions] == ["nmap", "httpx", "ffuf", "nuclei"]


def test_with_tool_options_openvas_runs_once_per_address_after_nuclei():
    eng = _engagement()
    assert openvas.NAME in [t.name for t in build_tools(eng)]
    plan = plan_targets(eng, preview=lambda t: [IP])
    assert plan.plan_line() == "plan: 1 nmap + 1 httpx + 1 ffuf + 1 nuclei + 1 openvas"
    assert [a.tool for a in plan.actions] == ["nmap", "httpx", "ffuf", "nuclei", "openvas"]
    [scan] = [a for a in plan.actions if a.tool == openvas.NAME]
    assert scan.target == "dvwa.lab" and scan.parameters == {} and "OpenVAS vulnerability scan" in scan.reason


def test_the_llm_planner_never_gets_openvas():
    assert openvas.NAME not in [t.name for t in build_tools(_engagement(), planner="llm")]


@pytest.mark.parametrize("options, message", [
    ({"gmp_socket": "run/gvmd.sock", "credential": "openvas"}, "gmp_socket must be the absolute path"),
    ({"gmp_socket": "@abstract", "credential": "openvas"}, "gmp_socket must be the absolute path"),
    ({"gmp_socket": fake_gmp.SOCKET, "credential": "other"}, "credential must be 'openvas'"),
    ({"gmp_socket": fake_gmp.SOCKET}, "credential must be 'openvas'"),
    ({"gmp_socket": fake_gmp.SOCKET, "credential": "openvas", "gmp_username": "bad user"}, "gmp_username must be"),
    ({"gmp_socket": fake_gmp.SOCKET, "credential": "openvas", "host": "x"}, "unknown option(s) host"),
])
def test_bad_tool_options_are_refused_at_load(options, message):
    with pytest.raises(Exception, match=r"tool_options\.openvas: " + message.replace("(", r"\(").replace(")", r"\)")):
        _engagement(options=options)


def test_tool_options_need_the_credential_under_tool_credentials():
    now = datetime.now(timezone.utc)
    data = _data(now - timedelta(hours=1), now + timedelta(hours=1))
    del data["tool_credentials"]
    with pytest.raises(Exception, match="credential 'openvas' is not under tool_credentials"):
        parse_engagement(yaml.safe_dump(data))


def test_tool_options_for_a_plugin_that_takes_none_are_refused():
    now = datetime.now(timezone.utc)
    data = _data(now - timedelta(hours=1), now + timedelta(hours=1))
    data["tool_options"]["nmap"] = {}
    with pytest.raises(Exception, match=r"tool_options: no plugin named 'nmap' takes options \(accepted: openvas\)"):
        parse_engagement(yaml.safe_dump(data))


def test_the_username_defaults_to_admin_and_the_endpoint_holds_no_secret():
    eng = _engagement()
    assert eng.tool_options_for(openvas.NAME) == {"gmp_socket": fake_gmp.SOCKET, "credential": "openvas",
                                                  "gmp_username": "admin"}
    [tool] = [t for t in build_tools(eng) if t.name == openvas.NAME]
    assert tool.endpoint == "gmp:admin@unix:/run/gvmd/gvmd.sock"
    assert openvas.parse_endpoint(tool.endpoint) == ("/run/gvmd/gvmd.sock", "admin")
    assert fake_gmp.SECRET not in repr(tool.credential) and tool.credential.reveal() == fake_gmp.SECRET


# --- readiness --------------------------------------------------------------------------------

@pytest.mark.parametrize("change, why", [
    ({"syncing": "NVT"}, "the NVT feed is still loading"),
    ({"syncing": "SCAP"}, "the SCAP feed is still loading"),
    ({"nvt_unavailable": True}, "the NVT feed is not available to gvmd"),
    ({"scanner_ok": False}, "the OpenVAS scanner does not answer"),
    ({"nvt_count": 0}, "no VTs are loaded"),
])
def test_a_gvmd_that_is_not_ready_is_refused_without_waiting_or_creating_anything(gvmd, tmp_path, change, why):
    for k, v in change.items():
        setattr(gvmd, k, v)
    b = _box(tmp_path)
    result = b.scan()
    assert result.executed and result.status == "remote_error"
    message = result.findings["error"]["message"]
    assert message.startswith("the remote task could not be created: OpenVAS not ready: " + why)
    assert message.endswith("; wait for the feed and VT load to finish and run again")
    assert gvmd.names().count("get_feeds") == 1  # it did not wait
    assert _creates(gvmd) == [] and "start_task" not in gvmd.names()
    findings, issues = openvas.normalize_openvas(result.findings, provenance=_prov())
    assert [i.kind for i in issues] == [openvas.NOT_READY] and findings == []
    assert "scan_started" not in [e.event for e in b.events()]


def test_no_feed_at_all_is_not_ready(gvmd, tmp_path):
    gvmd.feeds = {}
    result = _box(tmp_path).scan()
    assert "OpenVAS not ready: gvmd reports no NVT feed" in result.findings["error"]["message"]


# --- what is created --------------------------------------------------------------------------

def test_the_port_list_target_and_task_are_exactly_the_pinned_address_and_its_open_ports(gvmd, tmp_path):
    b = _box(tmp_path, ports=(80, 22, 443))
    result = b.scan()
    assert result.executed and result.status == "ok", result.findings.get("error")
    [pl] = gvmd.args("create_port_list")
    assert pl["port_range"] == "T:22,80,443"
    [target] = gvmd.args("create_target")
    assert target["hosts"] == [IP]
    assert target["alive_test"] == "Consider Alive"
    assert target["reverse_lookup_only"] is False and target["reverse_lookup_unify"] is False
    assert target["allow_simultaneous_ips"] is False
    assert target["port_list_id"] in gvmd.port_lists
    [task] = gvmd.args("create_task")
    assert task["scanner_id"] == openvas.SCANNER_ID and task["target_id"].startswith("target-")
    assert gvmd.configs[task["config_id"]]["name"] == "OP-06D active"
    assert task["preferences"] == {"max_hosts": 1, "max_checks": 2, "in_assets": "no", "auto_delete": "no"}
    # vhost expansion off in the config the task uses
    assert gvmd.configs[task["config_id"]]["preferences"]["expand_vhosts"] == "no"
    assert gvmd.configs[task["config_id"]]["preferences"]["safe_checks"] == "yes"


def test_with_no_open_ports_openvas_is_not_run_and_gets_a_limitation(gvmd, tmp_path):
    b = _box(tmp_path, ports=())
    result = b.scan()
    assert not result.executed and "no_open_ports" in result.decision.reason
    assert gvmd.calls == []
    assert openvas.PLUGIN.refusal_limitations["no_open_ports"] == "openvas_not_run"


def test_without_a_port_scan_first_nothing_is_sent(gvmd, tmp_path):
    result = _box(tmp_path).scan(ports_first=False)
    assert not result.executed and "no_open_ports" in result.decision.reason and gvmd.calls == []


def test_an_out_of_scope_target_is_refused_at_the_gate_and_gvmd_never_hears_of_it(gvmd, tmp_path):
    b = _box(tmp_path)
    result = b.box.execute(ToolAction(openvas.NAME, OUT, {}), iteration=1)
    assert result.outcome is Outcome.DENIED and not result.executed
    assert gvmd.calls == [] and b.approver.requests == []
    assert any(e.event == "gate_decision" and e.allowed is False for e in b.events())


def test_targets_are_exactly_the_pinned_address():
    tool = openvas.OpenvasTool(fake_gmp.SOCKET, "admin", None)
    handle = openvas.OpenvasHandle(tool, _request())
    assert handle.targets() == [IP]


def _request(ports=(80,)):
    from op06d.remote import RemoteRequest
    return RemoteRequest(target=IP, hostname=None, parameters={}, limits={"max_hosts": 1, "max_checks": 2},
                         deadline=datetime.now(timezone.utc) + timedelta(hours=1), open_ports=tuple(ports))


# --- the scan config --------------------------------------------------------------------------

def _active(gvmd) -> list[str]:
    return [i for i, c in gvmd.configs.items() if c["name"] == openvas.CONFIG_NAME]


def test_the_config_is_full_and_fast_without_the_excluded_families(gvmd, tmp_path):
    result = _box(tmp_path).scan()
    [config_id] = _active(gvmd)
    config = gvmd.configs[config_id]
    families = set(config["families"])
    assert not families & openvas.EXCLUDED_FAMILIES and not families & openvas.INTRUSIVE_FAMILIES
    assert fake_gmp.UNLISTED not in families  # a family the list does not name is not scanned
    assert families == (set(fake_gmp.base_families()) - openvas.EXCLUDED_FAMILIES - openvas.INTRUSIVE_FAMILIES
                        - {fake_gmp.UNLISTED})
    assert config["growing_all"] is False and not any(config["families"].values())
    [create] = gvmd.args("create_scan_config")
    assert create["config_id"] == openvas.BASE_CONFIG_ID
    [select] = gvmd.args("modify_scan_config_set_family_selection")
    assert select["auto_add_new_families"] is False
    assert all(growing is False and every is True for _, growing, every in select["families"])
    facts = result.findings["coverage"]["facts"]["config"]
    assert facts["id"] == config_id and facts["reused"] is False
    assert facts["not_listed"] == [fake_gmp.UNLISTED] and facts["not_in_feed"] == [fake_gmp.MISSING_FROM_FEED]
    assert facts["families_sha256"] == openvas.config_hash(sorted(families), False, openvas.SCANNER_PREFERENCES)


def test_a_matching_config_is_reused_and_a_changed_one_recreated(gvmd, tmp_path):
    _box(tmp_path / "1").scan()
    [first] = _active(gvmd)
    _box(tmp_path / "2").scan()
    assert _active(gvmd) == [first] and len(gvmd.args("create_scan_config")) == 1
    # someone turns a family on by hand: the hash no longer matches
    gvmd.configs[first]["families"]["Brute force attacks"] = False
    result = _box(tmp_path / "3").scan()
    [second] = _active(gvmd)
    assert second != first and {"config_id": first, "ultimate": True} in gvmd.args("delete_scan_config")
    assert result.findings["coverage"]["facts"]["config"]["reused"] is False
    # growing switched on by hand: recreated too
    gvmd.configs[second]["growing_all"] = True
    _box(tmp_path / "4").scan()
    assert _active(gvmd) != [second]


def test_a_v1_config_is_replaced_by_the_v2_active_tier(gvmd, tmp_path):
    # what family list v1 selected: the active tier plus the five intrusive families
    v1_families = sorted(set(openvas.family_list()["families"]) - {fake_gmp.MISSING_FROM_FEED}
                         | openvas.INTRUSIVE_FAMILIES)
    v1 = gvmd.add_config(openvas.CONFIG_NAME, v1_families)
    result = _box(tmp_path).scan()
    assert v1 not in gvmd.configs and {"config_id": v1, "ultimate": True} in gvmd.args("delete_scan_config")
    [new] = _active(gvmd)
    assert not set(gvmd.configs[new]["families"]) & LEFT_OUT
    assert result.findings["coverage"]["facts"]["config"]["reused"] is False


@pytest.mark.parametrize("family", sorted(LEFT_OUT))
def test_the_active_config_never_contains_a_left_out_family(gvmd, tmp_path, monkeypatch, family):
    # a same-named config that matches except for one left-out family is replaced, not reused
    families = sorted((set(fake_gmp.base_families()) - LEFT_OUT - {fake_gmp.UNLISTED}) | {family})
    rogue = gvmd.add_config(openvas.CONFIG_NAME, families)
    _box(tmp_path / "a").scan()
    assert rogue not in gvmd.configs
    # gvmd's copy keeping the family selected is refused and deleted before any task
    gvmd2 = fake_gmp.FakeGvmd(add_on_create=family)
    monkeypatch.setattr(openvas.OpenvasHandle, "_gvm_connect", staticmethod(gvmd2.connect))
    result = _box(tmp_path / "b").scan()
    assert result.status == "remote_error" and "create_task" not in gvmd2.names()
    assert _active(gvmd2) == []
    for config in list(gvmd.configs.values()):
        if config["name"] == openvas.CONFIG_NAME:
            assert not set(config["families"]) & LEFT_OUT


def test_a_same_named_config_with_another_selection_is_never_used(gvmd, tmp_path):
    rogue = gvmd.add_config(openvas.CONFIG_NAME, ["Default Accounts", "Web Servers"])
    _box(tmp_path).scan()
    assert rogue not in gvmd.configs
    [task] = gvmd.args("create_task")
    assert task["config_id"] != rogue
    assert not set(gvmd.configs[task["config_id"]]["families"]) & openvas.EXCLUDED_FAMILIES


def test_a_config_gvmd_creates_with_an_excluded_family_is_deleted_and_nothing_scans(gvmd, tmp_path):
    gvmd.add_on_create = "Brute force attacks"
    result = _box(tmp_path).scan()
    assert result.status == "remote_error"
    assert "holds an excluded or intrusive family" in result.findings["error"]["message"]
    assert _active(gvmd) == [] and "create_task" not in gvmd.names() and "start_task" not in gvmd.names()


@pytest.mark.parametrize("family, message", [(f, "lists excluded families") for f in sorted(openvas.EXCLUDED_FAMILIES)]
                         + [(f, "lists intrusive families in the active tier")
                            for f in sorted(openvas.INTRUSIVE_FAMILIES)])
def test_a_family_list_naming_a_left_out_family_refuses_every_scan(gvmd, tmp_path, monkeypatch, family, message):
    data = json.loads(openvas.FAMILIES_FILE.read_text(encoding="utf-8"))
    data["families"] = sorted({*data["families"], family})
    bad = tmp_path / "families.json"
    bad.write_text(json.dumps(data), encoding="utf-8")
    monkeypatch.setattr(openvas, "FAMILIES_FILE", bad)
    openvas.family_list.cache_clear()
    with pytest.raises(openvas.FamilyListError, match=message):
        openvas.family_list()
    result = _box(tmp_path).scan()
    assert not result.executed and "family_list_unavailable" in result.decision.reason
    assert gvmd.calls == []


@pytest.mark.parametrize("change", [
    lambda d: d.update(excluded=["Brute force attacks"]),
    lambda d: d.update(intrusive=["Buffer overflow"]),
    lambda d: d.pop("intrusive"),
    lambda d: d.update(families=list(reversed(d["families"]))),
    lambda d: d.update(version="1"),
    lambda d: d.update(families=[]),
])
def test_a_malformed_family_list_is_refused(tmp_path, monkeypatch, change):
    data = json.loads(openvas.FAMILIES_FILE.read_text(encoding="utf-8"))
    change(data)
    bad = tmp_path / "families.json"
    bad.write_text(json.dumps(data), encoding="utf-8")
    monkeypatch.setattr(openvas, "FAMILIES_FILE", bad)
    openvas.family_list.cache_clear()
    with pytest.raises(openvas.FamilyListError):
        openvas.family_list()


def test_family_list_v2_loads_with_the_active_tier_only():
    listed = openvas.family_list()
    assert listed["version"] == 2 and len(listed["families"]) == 55
    assert set(listed["excluded"]) == {"Brute force attacks", "Default Accounts", "Denial of Service"}
    assert set(listed["intrusive"]) == {"Buffer overflow", "Gain a shell remotely", "Privilege escalation",
                                        "Remote file access", "Web application abuses"}
    assert openvas.LEFT_OUT_FAMILIES == LEFT_OUT and not set(listed["families"]) & LEFT_OUT


def test_the_shipped_family_list_has_no_credential_guessing_or_dos_family():
    listed = openvas.family_list()
    assert not set(listed["families"]) & openvas.EXCLUDED_FAMILIES
    assert set(listed["excluded"]) == {"Brute force attacks", "Default Accounts", "Denial of Service"}
    guessing = [f for f in listed["families"] if any(w in f.lower() for w in ("brute", "default account",
                                                                              "denial", "credential"))]
    assert guessing == []


def test_the_config_hash_depends_on_families_growing_and_preferences():
    base = openvas.config_hash(["A", "B"], False, openvas.SCANNER_PREFERENCES)
    assert base == openvas.config_hash(["B", "A"], False, openvas.SCANNER_PREFERENCES)
    assert base != openvas.config_hash(["A"], False, openvas.SCANNER_PREFERENCES)
    assert base != openvas.config_hash(["A", "B"], True, openvas.SCANNER_PREFERENCES)
    assert base != openvas.config_hash(["A", "B"], False, {"safe_checks": "no", "expand_vhosts": "no"})


def test_scan_started_and_the_report_carry_the_config_id_families_and_hash(gvmd, tmp_path):
    b = _box(tmp_path)
    result = b.scan()
    started = next(e for e in b.events() if e.event == "scan_started")
    facts = started.parameters["facts"]
    config = facts["config"]
    assert started.parameters["config"] == "OP-06D active"
    assert config["id"] == result.findings["coverage"]["facts"]["config"]["id"]
    assert config["families"] and config["families_sha256"] and config["family_list_version"] == 2
    assert config["excluded"] == sorted(openvas.EXCLUDED_FAMILIES)
    assert config["intrusive"] == sorted(openvas.INTRUSIVE_FAMILIES)
    assert facts["feeds"] == fake_gmp.FEEDS and facts["gvmd"] == fake_gmp.GVMD_VERSION
    assert facts["ports"] == [22, 80] and facts["alive_test"] == "Consider Alive" and facts["min_qod"] == 70
    lines = openvas.methodology([result.findings["coverage"]], [])
    assert any(f"(id {config['id']})" in ln and config["families_sha256"] in ln for ln in lines)


# --- rate, floor and approval -----------------------------------------------------------------

@pytest.mark.parametrize("max_rps, checks", [(10, 1), (24, 1), (25, 2), (49, 2), (50, 3), (99, 3), (100, 4),
                                             (1000, 4)])
def test_the_rate_mapping(max_rps, checks):
    assert openvas.rate_mapping(_engagement(max_rps=max_rps).intensity) == {"max_hosts": 1, "max_checks": checks}


def test_a_rate_below_the_floor_is_refused_before_the_gate(gvmd, tmp_path):
    b = _box(tmp_path, max_rps=9)
    result = b.scan()
    assert not result.executed and "rate_below_floor" in result.decision.reason
    assert gvmd.calls == [] and b.approver.requests == []


def test_every_run_asks_for_approval_and_shows_the_limits(gvmd, tmp_path):
    b = _box(tmp_path, max_rps=60)
    b.scan()
    b.scan()
    assert len(b.approver.requests) == 2
    for request in b.approver.requests:
        assert ("openvas has no packets-per-second cap; max_rps=60 sets its limits to max_checks=3,max_hosts=1"
                in request.approval_reasons)
    assert [a["preferences"]["max_checks"] for a in gvmd.args("create_task")] == [3, 3]


def test_a_declined_approval_sends_nothing(gvmd, tmp_path):
    b = _box(tmp_path, approver=Approver(False))
    result = b.scan()
    assert not result.executed and gvmd.calls == []


def test_the_long_running_settings():
    lr = openvas.LONG_RUNNING
    assert (lr.min_run_seconds, lr.stop_lead_seconds, lr.poll_interval_s, lr.rate_floor) == (600, 60, 30.0, 10)
    assert lr.has_packet_rate_cap is False and lr.credential_names == ("openvas",)
    assert openvas.PLUGIN.fixed_plan_only and openvas.PLUGIN.opt_in and openvas.PLUGIN.plan_order == 30


# --- results ----------------------------------------------------------------------------------

def _prov():
    return Provenance(engagement="openvas-test", scanner="openvas", scanned_ip=IP, target=IP)


def test_results_below_qod_70_are_dropped_even_if_gvmd_returns_them(gvmd, tmp_path):
    gvmd.honour_min_qod = False
    result = _box(tmp_path).scan()
    names = [r["name"] for r in result.findings["results"]]
    assert "A guess below the QoD threshold" not in names and len(names) == 4
    [request] = gvmd.args("get_results")
    assert "min_qod=70" in request["filter_string"]
    assert f"task_id={next(iter(gvmd.tasks))} " in request["filter_string"]


def test_one_finding_per_result_with_greenbone_severity_cves_and_solution(gvmd, tmp_path):
    result = _box(tmp_path).scan()
    findings, issues = openvas.normalize_openvas(result.findings, provenance=_prov())
    assert len(findings) == 4
    by_name = {f.title: f for f in findings}
    apache = by_name["Apache HTTP Server < 2.4.49 Multiple Vulnerabilities"]
    assert apache.severity is Severity.HIGH and apache.cvss_score == 9.8
    assert apache.cve == ["CVE-2021-39275", "CVE-2021-40438"]
    assert "CERT-Bund WID-SEC-2023-0123" in apache.references and "DFN-CERT DFN-CERT-2021-1883" in apache.references
    assert apache.evidence["oid"] == "1.3.6.1.4.1.25623.1.0.117491" and apache.evidence["qod"] == 80
    assert apache.evidence["solution"] == "Update to the latest version."
    assert apache.asset.ip == IP and apache.asset.port == 80
    assert by_name["Cleartext Transmission of Sensitive Information via HTTP"].severity is Severity.MEDIUM
    assert by_name["HTTP Debugging Methods (TRACE/TRACK) Enabled"].severity is Severity.LOW
    assert by_name["HTTP Server type and version"].severity is Severity.INFO
    assert sorted(i.kind for i in issues) == [openvas.MAY_DISRUPT, openvas.RATE_NOT_CAPPED]


def test_the_same_nvt_on_two_ports_is_two_findings(gvmd, tmp_path):
    gvmd.results = [fake_gmp.Result("1.2.3", "Same check", port="80/tcp", percent=10),
                    fake_gmp.Result("1.2.3", "Same check", port="443/tcp", percent=10),
                    fake_gmp.Result("1.2.4", "Other check", port="80/tcp", percent=10)]
    result = _box(tmp_path, ports=(80, 443)).scan()
    findings, _ = openvas.normalize_openvas(result.findings, provenance=_prov())
    assert len(findings) == 3  # never merged


@pytest.mark.parametrize("score, band", [(10.0, Severity.HIGH), (7.0, Severity.HIGH), (6.9, Severity.MEDIUM),
                                         (4.0, Severity.MEDIUM), (3.9, Severity.LOW), (0.1, Severity.LOW),
                                         (0.0, Severity.INFO)])
def test_severity_bands(score, band):
    assert openvas.severity_band(score) is band


# --- stop, recovery and cleanup ---------------------------------------------------------------

def test_cleanup_deletes_the_task_target_and_port_list_after_the_store_and_keeps_the_config(gvmd, tmp_path):
    b = _box(tmp_path)
    result = b.scan()
    task_id = next(iter(gvmd.tasks))
    assert "delete_task" not in gvmd.names()  # not before the result is stored
    assert result.after_store is not None
    result.after_store()
    assert gvmd.tasks == {} and gvmd.targets == {} and gvmd.port_lists == {}
    assert len(_active(gvmd)) == 1 and "delete_scan_config" not in gvmd.names()
    assert all(a["ultimate"] for n in ("delete_task", "delete_target", "delete_port_list") for a in gvmd.args(n))
    events = b.events()
    kinds = [e.event for e in events]
    assert kinds.index("scan_cleanup") > kinds.index("action_executed")
    cleanup = next(e for e in events if e.event == "scan_cleanup")
    assert cleanup.parameters["task_id"] == task_id and cleanup.parameters["removed"].startswith(f"task {task_id}")


def test_a_deadline_stop_stops_the_task_by_id_and_keeps_partial_results(gvmd, tmp_path):
    gvmd.step = 2
    b = _box(tmp_path, seconds_left=900)
    result = b.scan()
    assert result.status == "deadline_reached" and result.findings["partial"] is True
    [task_id] = list(gvmd.tasks)
    assert gvmd.args("stop_task") and all(a["task_id"] == task_id for a in gvmd.args("stop_task"))
    assert gvmd.tasks[task_id].state == "Stopped"
    assert 0 < len(result.findings["results"]) < 4
    stopped = next(e for e in b.events() if e.event == "scan_stopped")
    assert stopped.parameters["remote_stop"] == "confirmed"
    result.after_store()
    assert gvmd.tasks == {}


def test_an_unconfirmed_stop_is_not_cleaned_up_and_keeps_its_task(gvmd, tmp_path, short_stop):
    gvmd.step = 1
    gvmd.stop_fails = True
    b = _box(tmp_path, seconds_left=700)
    result = b.scan()
    assert result.status == "deadline_reached"
    kinds = [i["kind"] for i in result.findings.get("limitations", [])]
    assert "openvas_stop_not_confirmed" in kinds
    result.after_store()
    assert "delete_task" not in gvmd.names() and len(gvmd.tasks) == 1
    assert "scan_cleanup" not in [e.event for e in b.events()]


def test_a_task_still_running_after_a_stop_is_left_with_its_target_and_port_list(gvmd, tmp_path):
    gvmd.step = 1
    gvmd.stop_ignored = True  # gvmd accepts the stop but the task does not end
    b = _box(tmp_path, seconds_left=700)
    result = b.scan()
    result.after_store()
    assert "delete_task" not in gvmd.names() and gvmd.targets and gvmd.port_lists
    cleanup = next(e for e in b.events() if e.event == "scan_cleanup")
    assert cleanup.parameters["removed"].startswith("nothing: task ") and "is still Stop Requested" in cleanup.parameters["removed"]


def _credential():
    from op06d.engagement import read_credential
    return read_credential("openvas", "gvmd-admin", f"env:{ENV}")


def test_recovery_stops_a_task_by_id_through_the_same_socket_and_credential(gvmd):
    handle = openvas.OpenvasHandle(openvas.OpenvasTool(fake_gmp.SOCKET, "admin", _credential()), _request())
    task_id = handle.create((IP,))
    handle.start()
    handle.status()
    handle.close()
    request = RecoveryRequest(task_id=task_id, endpoint_ref=handle.endpoint_ref, credentials={"openvas": _credential()})
    assert openvas.recovery_stop(request) == "stopped"
    assert gvmd.args("stop_task") == [{"task_id": task_id}]
    assert gvmd.args("connect")[-1] == {"path": fake_gmp.SOCKET}
    assert openvas.recovery_stop(request) == "already stopped"
    gvmd.tasks.clear()
    assert openvas.recovery_stop(request) == "not found on the service"


def test_recovery_without_the_credential_says_so(gvmd):
    request = RecoveryRequest(task_id="task-1", endpoint_ref="gmp:admin@unix:/run/gvmd/gvmd.sock")
    with pytest.raises(RuntimeError, match="tool_credentials.openvas was not given"):
        openvas.recovery_stop(request)
    assert gvmd.calls == []


def test_a_failed_create_still_cleans_up_what_it_made(gvmd, tmp_path, monkeypatch):
    def broken(self, *a, **kw):
        return fake_gmp._err("create_task_response", "400", "Bogus")
    monkeypatch.setattr(fake_gmp.FakeGmp, "create_task", broken)
    result = _box(tmp_path).scan()
    assert result.status == "remote_error" and "create_task" in result.findings["error"]["message"]
    result.after_store()
    assert gvmd.targets == {} and gvmd.port_lists == {} and len(_active(gvmd)) == 1


# --- the report -------------------------------------------------------------------------------

def test_the_methodology_text(gvmd, tmp_path):
    result = _box(tmp_path).scan()
    findings, _ = openvas.normalize_openvas(result.findings, provenance=_prov())
    lines = openvas.methodology([result.findings["coverage"]], findings)
    text = "\n".join(lines)
    assert "Scan config OP-06D active (id config-" in text
    assert ("the active tier (enumeration and vulnerability detection only): Full and fast without the families "
            "that guess credentials or deny service (Brute force attacks, Default Accounts, Denial of Service) and "
            "without the intrusive tier's families, whose checks try to gain access (Buffer overflow, Gain a shell "
            "remotely, Privilege escalation, Remote file access, Web application abuses); 54 families from OP-06D's "
            "family list version 2") in text
    assert "new NVTs and families are not added; safe checks on; virtual-host expansion off." in text
    assert f"so not scanned: {fake_gmp.UNLISTED}." in text
    assert ("Feed versions: NVT 202612130605, SCAP 202612130233, CERT 202612130154, GVMD_DATA 202612110958 "
            "(gvmd 22.7).") in text
    assert "Load settings: max_hosts=1, max_checks=2 (from the engagement's max_rps); OpenVAS has no " \
           "packets-per-second cap." in text
    assert "Results kept: QoD 70 or more" in text and "High 7.0 and above, Medium 4.0 to 6.9, Low above 0, " \
                                                      "Log as Info." in text
    assert openvas.ODBL_NOTICE in text and openvas.CERT_BUND_NOTICE in text and openvas.DFN_CERT_NOTICE in text


def test_the_cert_notices_appear_only_with_their_data():
    lines = openvas.methodology([], [])
    assert lines[-1] == openvas.ODBL_NOTICE + "."
    assert not any("CERT-Bund" in ln or "DFN-CERT" in ln for ln in lines)


def test_the_limitations_text(gvmd, tmp_path):
    result = _box(tmp_path).scan()
    _, issues = openvas.normalize_openvas(result.findings, provenance=_prov())
    by_kind = {i.kind: i for i in issues}
    assert "the request rate itself was not capped" in by_kind[openvas.RATE_NOT_CAPPED].detail
    assert "max_hosts=1 and max_checks=2" in by_kind[openvas.RATE_NOT_CAPPED].detail
    assert "can exhaust or crash fragile services" in by_kind[openvas.MAY_DISRUPT].detail
    assert openvas.PLUGIN.once_per_run_issue_kinds == {openvas.RATE_NOT_CAPPED, openvas.MAY_DISRUPT}


def test_the_coverage_line(gvmd, tmp_path):
    result = _box(tmp_path).scan()
    text = openvas.coverage_text(result.findings["coverage"])
    assert text.startswith(f"OpenVAS scan of {IP} on TCP port(s) 22, 80 with the scan config OP-06D active (id ")
    assert text.endswith("alive test Consider Alive, max_hosts=1, max_checks=2: 4 result(s) with a QoD of 70 or more.")


# --- the credential ---------------------------------------------------------------------------

def test_the_credential_never_appears_in_any_output(gvmd, tmp_path):
    b = _box(tmp_path)
    result = b.scan()
    result.after_store()
    findings, issues = openvas.normalize_openvas(result.findings, provenance=_prov())
    blobs = [b.log.path.read_text(encoding="utf-8"), json.dumps(result.findings, default=str),
             json.dumps(result.raw_output, default=str), json.dumps([f.model_dump() for f in findings], default=str),
             json.dumps([i.model_dump() for i in issues], default=str),
             "\n".join(openvas.methodology([result.findings["coverage"]], findings))]
    assert all(fake_gmp.SECRET not in blob for blob in blobs)
    assert all("password" not in a for _, a in gvmd.calls)


def test_a_wrong_password_fails_without_echoing_it(gvmd, tmp_path):
    gvmd.password = "another-password-entirely"
    b = _box(tmp_path)
    result = b.scan()
    assert result.status == "remote_error"
    assert "authenticate: gvmd answered 400 Authentication failed" in result.findings["error"]["message"]
    assert fake_gmp.SECRET not in b.log.path.read_text(encoding="utf-8")


def test_an_error_text_holding_the_secret_is_scrubbed():
    _credential()  # registers the secret with the redaction
    assert fake_gmp.SECRET not in scrub_text(f"gvmd said: bad login {fake_gmp.SECRET}")


# --- the boundary -----------------------------------------------------------------------------

def test_gvm_is_imported_only_in_the_remote_handle_and_the_recovery_stop():
    from test_gate_chokepoint import remote_scopes

    tree = ast.parse(Path(openvas.__file__).read_text(encoding="utf-8"))
    assert remote_scopes(tree) == {"OpenvasHandle", "recovery_stop"}
    owners = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
            if any(n == "gvm" or n.startswith("gvm.") for n in names):
                owners.append(node)
    assert owners, "the plugin imports python-gvm somewhere"
    handle = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "OpenvasHandle")
    inside = {id(n) for n in ast.walk(handle)}
    assert all(id(n) in inside for n in owners)


# --- a whole run ------------------------------------------------------------------------------

def test_a_whole_run_reports_the_scan_cleans_up_after_the_store_and_never_leaks(gvmd, tmp_path, monkeypatch):
    from op06d.cli import run_engagement
    from op06d.engagement import load_engagement

    plugin = dataclasses.replace(openvas.PLUGIN, long_running=dataclasses.replace(
        openvas.LONG_RUNNING, poll_interval_s=0.01, stop_lead_seconds=STOP_LEAD))
    monkeypatch.setattr(op06d.registry, "REGISTRY",
                        Registry(tuple(plugin if p.name == openvas.NAME else p for p in SHIPPED_PLUGINS)))
    now = datetime.now(timezone.utc)
    path = tmp_path / "engagement.yaml"
    path.write_text(yaml.safe_dump(_data(now - timedelta(hours=1), now + timedelta(hours=2))), encoding="utf-8")
    [tool] = [t for t in build_tools(load_engagement(path)) if t.name == openvas.NAME]
    summary = run_engagement(
        path, tmp_path / "out", tools=[FakeNmap((22, 80)), tool], resolver=lambda h: [IP], non_interactive=True,
        run_now=True, approver=Approver(), notice=lambda line: None,
        planner=lambda e: [ToolAction("nmap", IP, {"profile": "service"}), ToolAction(openvas.NAME, IP, {})])
    assert summary.status == "completed" and summary.executed == 2
    events = read_log(summary.audit_log_path)
    kinds = [e.event for e in events]
    executed = [i for i, e in enumerate(events) if e.event == "action_executed" and e.tool == openvas.NAME]
    assert kinds.index("scan_cleanup") > executed[-1]
    assert gvmd.tasks == {} and gvmd.targets == {} and gvmd.port_lists == {} and len(_active(gvmd)) == 1
    [html] = list((tmp_path / "out").glob("*.html"))
    text = html.read_text(encoding="utf-8")
    assert "<h3>openvas</h3>" in text and "Scan config OP-06D active (id config-" in text
    assert "Open Database License (ODbL)" in text and "CERT-Bund advisories" in text
    assert "openvas_rate_not_capped" in text and "openvas_may_disrupt" in text
    assert "Apache HTTP Server &lt; 2.4.49 Multiple Vulnerabilities" in text
    for blob in (summary.audit_log_path.read_bytes(), (tmp_path / "out" / "evidence.db").read_bytes(), text.encode()):
        assert fake_gmp.SECRET.encode() not in blob


def test_the_example_engagement_enables_openvas(tmp_path):
    data = yaml.safe_load((Path(__file__).resolve().parent.parent / "examples" / "engagement-openvas.yaml")
                          .read_text(encoding="utf-8"))
    assert data["tool_options"]["openvas"] == {"gmp_socket": "/run/gvmd/gvmd.sock", "credential": "openvas"}
    data["tool_credentials"]["openvas"]["source"] = f"env:{ENV}"
    eng = parse_engagement(yaml.safe_dump(data))
    assert eng.tool_options_for(openvas.NAME)["gmp_username"] == "admin"
    assert openvas.rate_mapping(eng.intensity) == {"max_hosts": 1, "max_checks": 2}
