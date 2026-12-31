# SPDX-License-Identifier: AGPL-3.0-or-later
"""The tool registry: the shipped list, its immutability, and a test-only
plugin that reaches every part of OP-06D without an edit to a core module.

The dummy plugin (``dummy``) lives here, never in src/op06d. It is added
through a test-only registry tuple (``monkeypatch`` swaps
``op06d.registry.REGISTRY`` for the test); the shipped tuple is untouched.
"""

from __future__ import annotations

import dataclasses
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

import op06d.registry
from op06d.audit import AuditLog, verify_log
from op06d.cli import run_engagement
from op06d.engagement import load_engagement
from op06d.evidence import EvidenceStore
from op06d.gate import Gate
from op06d.normalize import Asset, Category, Finding, NormalizationIssue, Severity, normalize
from op06d.plugins import nmap as nmap_plugin
from op06d.plugins import nuclei as nuclei_plugin
from op06d.registry import REGISTRY, SHIPPED_PLUGINS, build_tools
from op06d.report import build_report, render_markdown
from op06d.targets import plan_targets
from op06d.toolchain import TOOLCHAIN_ENV, load_toolchain, required_keys, resolve_run_toolchain, version_text
from op06d.toolplugin import (
    PER_ENTRY,
    FrozenRegistryError,
    PlanStep,
    Registry,
    ToolPlugin,
    active_registry,
)
from op06d.tools import GatedToolbox, Risk, ToolOutput


@pytest.fixture(autouse=True)
def _host_mode(monkeypatch):
    monkeypatch.delenv(TOOLCHAIN_ENV, raising=False)


# --- the shipped registry ---------------------------------------------------------

def test_the_shipped_registry_lists_exactly_nmap_httpx_ffuf_nuclei_openvas():
    assert [p.name for p in SHIPPED_PLUGINS] == ["nmap", "httpx", "ffuf", "nuclei", "openvas"]
    assert REGISTRY.names == ("nmap", "httpx", "ffuf", "nuclei", "openvas")
    assert [p.plan_order for p in REGISTRY] == [10, 15, 18, 20, 30]
    assert active_registry() is REGISTRY


def test_the_shipped_registry_holds_descriptions_never_tools():
    for plugin in REGISTRY:
        assert isinstance(plugin, ToolPlugin)
        for value in vars(plugin).values():
            assert not hasattr(value, "run"), (plugin.name, value)


def test_the_registry_is_frozen():
    with pytest.raises(FrozenRegistryError):
        REGISTRY._plugins = ()  # type: ignore[misc]
    with pytest.raises(FrozenRegistryError):
        REGISTRY.extra = nmap_plugin.PLUGIN  # type: ignore[attr-defined]
    with pytest.raises(FrozenRegistryError):
        del REGISTRY._by_name
    with pytest.raises(TypeError):
        REGISTRY._by_name["dummy"] = DUMMY  # type: ignore[index]
    assert not any(hasattr(REGISTRY, m) for m in ("add", "register", "replace", "remove", "append"))
    assert isinstance(SHIPPED_PLUGINS, tuple) and isinstance(REGISTRY.plugins, tuple)
    with pytest.raises(dataclasses.FrozenInstanceError):
        nmap_plugin.PLUGIN.build = DUMMY.build  # type: ignore[misc]
    with pytest.raises(TypeError):
        nmap_plugin.PLUGIN.status_causes["nmap_failed"] = "x"  # type: ignore[index]
    assert REGISTRY.names == ("nmap", "httpx", "ffuf", "nuclei", "openvas")


def test_a_registry_refuses_duplicate_names_and_orders():
    with pytest.raises(ValueError, match="names"):
        Registry((nmap_plugin.PLUGIN, nmap_plugin.PLUGIN))
    with pytest.raises(ValueError, match="plan_order"):
        Registry((nmap_plugin.PLUGIN, dataclasses.replace(DUMMY, plan_order=10)))


# --- a test-only plugin -------------------------------------------------------------

DUMMY_FAILED = "dummy_failed"
DUMMY_NOTE = "dummy_note"


class DummyTool:
    """A tool that only returns canned output: no process, no network."""

    name = "dummy"
    description = "reads a TCP banner (test-only)"
    risk = Risk.ACTIVE_RECON
    destructive = False
    allowed_parameters = frozenset({"port"})

    def __init__(self, fail_on: frozenset[str] = frozenset()) -> None:
        self.fail_on = fail_on
        self.calls: list[str] = []

    def parameter_schema(self):
        return {"port": {"type": "integer", "minimum": 1, "maximum": 65535}}

    def run(self, target, parameters, *, hostname=None, deadline=None):
        self.calls.append(hostname or target)
        port = int(parameters.get("port", 22))
        findings = {"version": "0.1", "banner": "SSH-2.0-Probe", "port": port,
                    "host": hostname or target, "coverage": {"port": port}}
        if hostname:
            findings["target_hostname"] = hostname
        status = DUMMY_FAILED if (hostname or target) in self.fail_on else "ok"
        return ToolOutput(findings, raw="banner", status=status)


def _dummy_normalize(findings, *, provenance, in_scope=None, severity_mapping=None):
    if not isinstance(findings, dict) or "banner" not in findings:
        return [], []
    asset = Asset(hostname=findings.get("target_hostname"), ip=provenance.scanned_ip,
                  port=findings["port"], protocol="tcp")
    finding = Finding(finding_id=f"dummy{findings['port']:011d}"[:16], source_tool="dummy",
                      category=Category.OTHER, title=f"Banner: {findings['banner']}",
                      severity=Severity.INFO, asset=asset, provenance=provenance)
    note = NormalizationIssue(kind=DUMMY_NOTE, detail="dummy reads the first banner line only")
    return [finding], [note]


DUMMY = ToolPlugin(
    name="dummy",
    plan_order=17,
    build=lambda context: DummyTool(**context.options_for("dummy")),
    normalize=_dummy_normalize,
    label=lambda parameters: "banner grab (dummy)",
    coverage_text=lambda c: f"the banner on TCP port {c['port']}." if c else "not recorded.",
    plan_steps=(PlanStep(PER_ENTRY, {"port": 22}, reason="recon: banner grab"),),
    status_causes={DUMMY_FAILED: "dummy could not read a banner"},
    once_per_run_issue_kinds=frozenset({DUMMY_NOTE}),
    toolchain_keys=("dummy",),
    version_keys=("dummy",),
    version_display=lambda v: f"dummy {v['dummy']} (test-only)",
    version_lines=lambda t: [f"dummy {t['dummy']}"],
)


@pytest.fixture
def with_dummy(monkeypatch):
    """A test-only registry tuple: the shipped plugins plus DUMMY."""
    registry = Registry((*SHIPPED_PLUGINS, DUMMY))
    monkeypatch.setattr(op06d.registry, "REGISTRY", registry)
    return registry


def _engagement(path: Path, in_scope: list[str]) -> Path:
    now = datetime.now(timezone.utc)
    data = {
        "engagement": "registry-test-2026-11",
        "authorization": {
            "client": "Test Client", "signed_scope_ref": "SOW-TEST-1",
            "authorized_by": "tester@example.com",
            "window": [(now - timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
                       (now + timedelta(hours=1)).isoformat().replace("+00:00", "Z")],
        },
        "scope": {"in_scope": in_scope, "out_of_scope": []},
        "intensity": {"max_rps": 20, "destructive": False},
        "objective": "registry test",
    }
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


class FakeNmap:
    name, description, risk, destructive = "nmap", "fake nmap", Risk.ACTIVE_RECON, False
    allowed_parameters = frozenset({"profile", "ports", "scripts"})

    def run(self, target, parameters, *, hostname=None, deadline=None):
        return ToolOutput({"scanner": "nmap", "version": "7.93", "hosts": [], "summary": {}},
                          raw="<x/>", status="ok")


class FakeNuclei:
    name, description, risk, destructive = "nuclei", "fake nuclei", Risk.ACTIVE_RECON, False
    allowed_parameters = frozenset({"severity", "tags", "template_ids", "port", "scheme"})

    def run(self, target, parameters, *, hostname=None, deadline=None):
        return ToolOutput({"scanner": "nuclei", "findings": [], "summary": {"findings": 0}},
                          raw="{}", status="ok")


RESOLVED = {"app.example.test": ["203.0.113.5"], "db.example.test": ["203.0.113.6"]}


def test_a_dummy_plugin_is_built_into_the_toolbox_and_offered_to_the_planner(with_dummy, tmp_path):
    eng = load_engagement(_engagement(tmp_path / "e.yaml", ["app.example.test"]))
    tools = build_tools(eng, options={"dummy": {"fail_on": frozenset({"x"})}})
    assert [t.name for t in tools] == ["nmap", "httpx", "dummy", "ffuf"]  # nuclei: no template directory
    assert isinstance(tools[2], DummyTool) and tools[2].fail_on == frozenset({"x"})
    log = AuditLog.for_engagement(eng, tmp_path / "audit")
    box = GatedToolbox(eng, Gate(eng, resolver=lambda h: RESOLVED[h]), log, tools)
    described = {d["name"]: d for d in box.describe()}
    assert described["dummy"]["description"] == "reads a TCP banner (test-only)"
    assert "port" in str(described["dummy"]["parameters"])


def test_a_dummy_plugin_takes_its_place_in_the_fixed_plan(with_dummy, tmp_path):
    eng = load_engagement(_engagement(tmp_path / "e.yaml", ["app.example.test", "203.0.113.8/30"]))
    plan = plan_targets(eng)
    assert [(a.tool, a.target, a.reason) for a in plan.actions] == [
        ("nmap", "app.example.test", "recon: service scan"),
        ("httpx", "app.example.test", "recon: probe the open TCP ports nmap found for this address in this run"),
        ("dummy", "app.example.test", "recon: banner grab"),
        ("ffuf", "app.example.test",
         "recon: discover GET paths on the HTTP(S) services httpx confirmed for this address in this run"),
        ("nuclei", "app.example.test", "recon: default-tag detection"),
        ("nmap", "203.0.113.8/30", "recon: service scan of in-scope range"),
    ]
    assert plan.plan_line() == "plan: 2 nmap + 1 httpx + 1 dummy + 1 ffuf + 1 nuclei"


def test_a_dummy_plugin_normalizes_through_the_registry(with_dummy):
    from op06d.normalize import Provenance

    prov = Provenance(engagement="e", scanner="dummy", scanned_ip="203.0.113.5")
    result = normalize("dummy", {"banner": "SSH-2.0-x", "port": 22}, provenance=prov)
    assert [f.source_tool for f in result.findings] == ["dummy"]
    assert [i.kind for i in result.issues] == [DUMMY_NOTE]


def test_a_dummy_plugin_runs_end_to_end_into_the_report(with_dummy, tmp_path):
    eng_path = _engagement(tmp_path / "e.yaml", ["app.example.test", "db.example.test"])
    dummy = DummyTool(fail_on=frozenset({"db.example.test"}))
    summary = run_engagement(
        eng_path, tmp_path / "out", tools=[FakeNmap(), dummy, FakeNuclei()],
        resolver=lambda h: RESOLVED[h], non_interactive=True, run_now=True,
        tool_versions={"nmap": "7.93", "nuclei": "3.3.7", "dummy": "0.1"},
    )
    assert dummy.calls == ["app.example.test", "db.example.test"]
    assert verify_log(summary.audit_log_path) > 0
    with EvidenceStore.open(summary.evidence_db_path) as store:
        run = store.reconstruct_run(summary.run_id)
    # httpx and ffuf are not in this toolset: their planned actions are refused as an unknown tool
    assert [a.tool for a in sorted(run.actions, key=lambda a: a.iteration)] == [
        "nmap", "httpx", "dummy", "ffuf", "nuclei", "nmap", "httpx", "dummy", "ffuf", "nuclei"]
    report = build_report(run)
    md = render_markdown(report)
    # Tools used: its version line, in plugin order
    assert report.methodology.tools == ["nmap 7.93", "dummy 0.1 (test-only)", "nuclei 3.3.7"]
    # Findings: normalized by its normalizer
    assert "Banner: SSH-2.0-Probe" in md
    # Assessment coverage: its coverage text
    assert any(e.tool == "dummy" and e.text == "the banner on TCP port 22." for e in report.coverage.entries)
    # Executive summary: its label and its status cause for the failed action
    assert ("banner grab (dummy) did not complete for db.example.test (dummy could not read a banner)"
            in report.executive_summary.coverage_gaps)
    # Limitations: its once-per-run issue, listed once although both actions stored it
    assert [i.kind for i in report.limitations.issues].count(DUMMY_NOTE) == 1


def test_a_dummy_plugin_is_part_of_the_toolchain_record(with_dummy, tmp_path):
    assert required_keys() == ("nmap", "httpx", "dummy", "ffuf", "nuclei", "templates_pin", "template_dir")
    path = tmp_path / "toolchain.json"
    values = {"nmap": "7.93", "httpx": "1.13.1", "ffuf": "2.3.0", "nuclei": "3.3.7", "templates_pin": "v10.5.1",
              "template_dir": "/opt/nuclei-templates", "dummy": "0.1"}
    path.write_text(json.dumps(values), encoding="utf-8")
    baked = load_toolchain({TOOLCHAIN_ENV: str(path)})
    assert baked is not None and baked.values["dummy"] == "0.1"
    chain = resolve_run_toolchain(baked, template_dir=None, templates_pin=None)
    assert chain.tool_versions == {"nmap": "7.93", "httpx": "1.13.1", "ffuf": "2.3.0", "nuclei": "3.3.7",
                                   "dummy": "0.1"}
    with pytest.raises(Exception, match="--dummy-version"):
        resolve_run_toolchain(baked, template_dir=None, templates_pin=None, dummy_version="0.2")
    assert "dummy 0.1" in version_text(baked).splitlines()
    assert "nmap, httpx, dummy, ffuf and nuclei are whatever is on PATH" in version_text(None)
    path.write_text(json.dumps({k: v for k, v in values.items() if k != "dummy"}), encoding="utf-8")
    with pytest.raises(Exception, match="dummy"):
        load_toolchain({TOOLCHAIN_ENV: str(path)})


def test_no_core_module_was_edited_for_the_dummy_plugin():
    """The dummy plugin above is reached only through the registry: no module
    in src/op06d names it, as a string or in an identifier. The plain word is
    allowed: OpenVAS's login check uses a dummy account."""
    src = Path(op06d.registry.__file__).parent
    for path in src.rglob("*.py"):
        named = re.search(r"""["']dummy["']|dummy_|_dummy|dummytool""", path.read_text(encoding="utf-8").lower())
        assert named is None, (path, named)
