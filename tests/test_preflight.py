# SPDX-License-Identifier: AGPL-3.0-or-later
"""`op06d plan`, the preflight: GatedToolbox.preview, Gate.preview_decision,
op06d.preflight and the CLI. Fake resolvers; tools whose run() fails the test;
no subprocess, no network, no files."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

import op06d.cli as cli
from op06d.audit import AuditLog, read_log
from op06d.cli import main, preflight_engagement, run_engagement
from op06d.engagement import load_engagement
from op06d.gate import DENIED_SCOPE, DENIED_WINDOW, Gate
from op06d.limits import RateLimiter
from op06d.llm import LLMSettings
from op06d.nmap_tool import NmapTool
from op06d.plugins.ffuf import FfufTool
from op06d.preflight import (
    WINDOW_CLOSED,
    WINDOW_NOT_OPEN,
    WINDOW_OPEN,
    render_preflight,
)
from op06d.redaction import clear_registered_secrets
from op06d.toolchain import TOOLCHAIN_ENV
from op06d.tools import (
    PREVIEW_ALLOWED,
    PREVIEW_APPROVAL,
    PREVIEW_DENIED,
    PREVIEW_REFUSED,
    DenyAllApprover,
    GatedToolbox,
    Outcome,
    ProcessResult,
    Risk,
    ToolAction,
    ToolOutput,
)

LAB = Path(__file__).resolve().parents[1] / "lab" / "engagement-juice-shop.yaml"
FIXTURE = (Path(__file__).parent / "fixtures" / "nmap_service_scan.xml").read_bytes()
PINS = {"juice-shop.lab": ["172.31.77.10"], "dvwa.lab": ["172.31.77.11"]}
IP = "203.0.113.5"
OUT = "198.51.100.7"


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.delenv(TOOLCHAIN_ENV, raising=False)
    clear_registered_secrets()
    yield
    clear_registered_secrets()


class NeverRun:
    """A tool whose run() fails the test: chokepoint-style proof that nothing ran."""

    risk = Risk.ACTIVE_RECON
    destructive = False
    allowed_parameters = frozenset({"profile", "ports", "scripts", "token"})

    def __init__(self, name):
        self.name, self.description = name, f"never-run {name}"

    def run(self, target, parameters, *, hostname=None, deadline=None):
        pytest.fail(f"{self.name}.run was called during a preflight")


class NeverRunProbe(NeverRun):
    """httpx as the toolbox sees it: no parameters, ports from the run."""

    allowed_parameters = frozenset()
    open_ports_from_run = "probe the open TCP ports nmap found for this address in this run"

    def __init__(self):
        super().__init__("httpx")


class NeverRunPaths(NeverRun):
    """ffuf as the toolbox sees it: no parameters, HTTP(S) services from the run,
    and the real tool's plan text."""

    allowed_parameters = frozenset()
    http_services_from_run = FfufTool(50).http_services_from_run

    def __init__(self):
        super().__init__("ffuf")


def _tools():
    return [NeverRun("nmap"), NeverRunProbe(), NeverRunPaths(), NeverRun("nuclei")]


class Recording(NeverRun):
    """For the real run the preflight is compared against."""

    def __init__(self, name):
        super().__init__(name)
        self.calls = []

    def run(self, target, parameters, *, hostname=None, deadline=None):
        self.calls.append((target, dict(parameters)))
        return ToolOutput({"hosts": [], "target": target}, raw="raw", status="ok")


class RecordingScan(Recording):
    """nmap: reports port 80 open on the address it scanned."""

    def __init__(self):
        super().__init__("nmap")

    @staticmethod
    def open_tcp_ports(findings):
        return {findings["target"]: [80]}


class RecordingProbe(Recording):
    allowed_parameters = frozenset()
    open_ports_from_run = NeverRunProbe.open_ports_from_run

    def __init__(self):
        super().__init__("httpx")

    def run(self, target, parameters, *, hostname=None, deadline=None, open_ports=()):
        self.calls.append((target, tuple(open_ports)))
        return ToolOutput({"target": target, "results": [{"answered": True, "scheme": "http", "port": p}
                                                         for p in open_ports]}, raw="raw", status="ok")

    @staticmethod
    def http_services(findings):
        return {findings["target"]: [(r["scheme"], r["port"]) for r in findings["results"]]}


class RecordingPaths(Recording):
    allowed_parameters = frozenset()
    http_services_from_run = NeverRunPaths.http_services_from_run

    def __init__(self):
        super().__init__("ffuf")

    def run(self, target, parameters, *, hostname=None, deadline=None, http_services=()):
        self.calls.append((target, tuple(http_services)))
        return ToolOutput({"services": []}, raw="raw", status="ok")


def _resolver(host):
    return PINS[host]


def _no_dns(host):
    pytest.fail(f"{host} was resolved outside the window")


def _lab(tmp_path, *, start=-5, end=240, **changes):
    """The lab engagement with a window relative to now (minutes)."""
    data = yaml.safe_load(LAB.read_text(encoding="utf-8"))
    now = datetime.now(timezone.utc)
    data["authorization"]["window"] = [(now + timedelta(minutes=start)).isoformat(),
                                       (now + timedelta(minutes=end)).isoformat()]
    for key, value in changes.items():
        data[key] = value
    path = tmp_path / "engagement.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def _files(root: Path) -> set[str]:
    return {str(p.relative_to(root)) for p in root.rglob("*")}


# --- nothing runs, nothing is written, no rate slot, no approver -----------------------

def test_a_preflight_runs_no_tool_writes_nothing_takes_no_rate_slot_and_asks_no_one(tmp_path, monkeypatch):
    path = _lab(tmp_path)
    monkeypatch.chdir(tmp_path)
    before = _files(tmp_path)
    monkeypatch.setattr(RateLimiter, "try_acquire", lambda self: pytest.fail("a rate slot was taken"))
    monkeypatch.setattr(DenyAllApprover, "approve", lambda self, r: pytest.fail("the approver was asked"))
    monkeypatch.setattr(AuditLog, "for_engagement", classmethod(lambda *a, **k: pytest.fail("audit log opened")))
    monkeypatch.setattr(cli, "EvidenceStore", lambda *a, **k: pytest.fail("evidence store opened"))

    pre = preflight_engagement(path, tools=_tools(), resolver=_resolver)

    assert [a.decision for a in pre.actions] == [PREVIEW_ALLOWED] * 8
    assert _files(tmp_path) == before  # no out dir, audit log or evidence store


def test_toolbox_preview_never_audits_rate_limits_prompts_or_runs(tmp_path):
    eng = load_engagement(_lab(tmp_path))
    log = AuditLog.for_engagement(eng, tmp_path / "audit")

    class Spy:
        asked = 0

        def approve(self, request):
            Spy.asked += 1
            return True

    gate = Gate(eng, resolver=_resolver)
    tool = NeverRun("nmap")
    tool.risk = Risk.INTRUSIVE  # at the approval threshold
    box = GatedToolbox(eng, gate, log, [tool], approver=Spy())
    action = ToolAction("nmap", "172.31.77.10", {"profile": "service"})
    entries = len(read_log(log.path))
    for _ in range(eng.intensity.max_rps * 3):  # more previews than the rate cap allows per second
        assert box.preview(action).decision == PREVIEW_APPROVAL
    assert len(read_log(log.path)) == entries and Spy.asked == 0
    # no rate token was taken: a real check right after is still admitted
    assert gate.check("172.31.77.10", audit=lambda *a: None).allowed


# --- the lab engagement: the preflight lists what the run executes ---------------------

def test_lab_preflight_lists_exactly_the_actions_a_fixed_run_executes(tmp_path):
    path = _lab(tmp_path)
    pre = preflight_engagement(path, tools=_tools(), resolver=_resolver)

    nmap, httpx, ffuf, nuclei = RecordingScan(), RecordingProbe(), RecordingPaths(), Recording("nuclei")
    summary = run_engagement(path, tmp_path / "out", tools=[nmap, httpx, ffuf, nuclei], resolver=_resolver,
                             non_interactive=True, notice=lambda line: None, run_now=True)
    executed = [(e.tool, eval(e.target), e.parameters["params"])  # target is repr()'d in the log
                for e in read_log(summary.audit_log_path) if e.event == "action_executed"]

    assert summary.executed == 8 and pre.window == WINDOW_OPEN and pre.resolved
    assert [(a.tool, a.target, a.parameters) for a in pre.actions] == executed
    assert executed == [("nmap", "juice-shop.lab", {"profile": "service"}), ("httpx", "juice-shop.lab", {}),
                        ("ffuf", "juice-shop.lab", {}), ("nuclei", "juice-shop.lab", {}),
                        ("nmap", "dvwa.lab", {"profile": "service"}), ("httpx", "dvwa.lab", {}),
                        ("ffuf", "dvwa.lab", {}), ("nuclei", "dvwa.lab", {})]
    assert httpx.calls == [("172.31.77.10", (80,)), ("172.31.77.11", (80,))]
    assert ffuf.calls == [("172.31.77.10", (("http", 80),)), ("172.31.77.11", (("http", 80),))]
    assert [a.scan_addresses for a in pre.actions] == [("172.31.77.10",)] * 4 + [("172.31.77.11",)] * 4
    assert pre.plan.as_dict()["name_and_ip"] == "once" and len(pre.plan.groups) == 2
    assert pre.pins == (("juice-shop.lab", ("172.31.77.10",)), ("dvwa.lab", ("172.31.77.11",)))

    text = render_preflight(pre)
    assert text[1].startswith("window: open, closes in ")
    assert re.match(r"time left: 3h5\dm \(\d+s from now\); every action must finish before the window "
                    r"end: one that would not fit when it starts is refused \(window_too_short\), and one "
                    r"still running at the end is stopped \(deadline_reached\)$", text[2])
    assert text[3] == "intensity: max_rps=50 approve_ports_over=1000 name_and_ip=once destructive=false"
    assert text[4] == ("dns: resolved as the run resolves them, once per name: "
                       "juice-shop.lab -> 172.31.77.10; dvwa.lab -> 172.31.77.11")
    assert sum(line.startswith("scope: ") for line in text) == 2
    assert "plan: 2 nmap + 2 httpx + 2 ffuf + 2 nuclei" in text
    assert "[1/8] nmap juice-shop.lab (172.31.77.10) profile=service risk=ACTIVE_RECON: allowed" in text
    assert ("[2/8] httpx juice-shop.lab (172.31.77.10) probe the open TCP ports nmap found for this address "
            "in this run risk=ACTIVE_RECON: allowed") in text
    assert ("[3/8] ffuf juice-shop.lab (172.31.77.10) discover GET paths on the HTTP(S) services httpx "
            "confirmed for this target in this run, wordlist SecLists web paths (7411 entries) "
            "risk=ACTIVE_RECON: allowed") in text
    assert "[8/8] nuclei dvwa.lab (172.31.77.11) defaults risk=ACTIVE_RECON: allowed" in text
    assert "8 actions: 8 allowed, 0 need approval, 0 refused, 0 denied at the gate" in text


# --- window states ---------------------------------------------------------------------

def test_window_not_open_plans_ungrouped_and_resolves_nothing(tmp_path):
    pre = preflight_engagement(_lab(tmp_path, start=120, end=360), tools=_tools(), resolver=_no_dns)
    assert pre.window == WINDOW_NOT_OPEN and not pre.resolved and pre.pins == ()
    assert len(pre.actions) == 16 and pre.plan.groups == ()
    assert all(a.decision == PREVIEW_DENIED and a.stage == DENIED_WINDOW for a in pre.actions)
    assert all("before start" in a.reason for a in pre.actions)
    text = render_preflight(pre)
    assert re.match(r"window: not open yet, opens in (1h59m|2h00m) \(at .+, closes at .+\)$", text[1])
    assert any(line.startswith("dns: not resolved: the window is not open") for line in text)
    assert "[1/16] nmap juice-shop.lab (not resolved) profile=service risk=ACTIVE_RECON: denied at the gate: " \
           "outside authorized window" in "\n".join(text)
    assert "16 actions: 0 allowed, 0 need approval, 0 refused, 16 denied at the gate" in text


def test_window_closed_resolves_nothing_and_denies_every_action(tmp_path):
    pre = preflight_engagement(_lab(tmp_path, start=-300, end=-60), tools=_tools(), resolver=_no_dns)
    assert pre.window == WINDOW_CLOSED and not pre.resolved
    assert all(a.decision == PREVIEW_DENIED and "at or after end" in a.reason for a in pre.actions)
    assert render_preflight(pre)[1].startswith("window: closed, ended ")


# --- the preview decides as execute does -------------------------------------------------

class Runner:
    def __init__(self):
        self.calls = []

    def __call__(self, argv, timeout, env=None):
        self.calls.append(argv)
        return ProcessResult(0, FIXTURE, b"")


class Approver:
    def __init__(self):
        self.requests = []

    def approve(self, request):
        self.requests.append(request)
        return True


def _box(tmp_path):
    data = {
        "engagement": "parity", "authorization": {
            "client": "C", "signed_scope_ref": "SOW-1", "authorized_by": "ops@example.com",
            "window": [(datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(),
                       (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()]},
        "scope": {"in_scope": [IP], "out_of_scope": [OUT]},
        "intensity": {"max_rps": 50, "destructive": False}, "objective": "recon",
    }
    path = tmp_path / "parity.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    eng = load_engagement(path)
    runner, approver = Runner(), Approver()
    nmap = NmapTool.from_engagement(eng, runner=runner, which=lambda n: "/usr/bin/nmap",
                                    privilege=lambda: (None, True))
    log = AuditLog.for_engagement(eng, tmp_path / "audit")
    return GatedToolbox(eng, Gate(eng, resolver=lambda h: [IP]), log, [nmap], approver=approver), runner, approver


@pytest.mark.parametrize("target, params, decision, outcome", [
    (IP, {"profile": "service"}, PREVIEW_ALLOWED, Outcome.EXECUTED),
    (IP, {"profile": "service", "ports": "1-2000"}, PREVIEW_APPROVAL, Outcome.EXECUTED),
    (IP, {"profile": "full", "scripts": ["discovery"]}, PREVIEW_REFUSED, Outcome.DENIED),  # profile_too_slow
    (OUT, {"profile": "service"}, PREVIEW_DENIED, Outcome.DENIED),  # out of scope
    (IP, {"profile": "service", "scripts": ["exploit"]}, PREVIEW_REFUSED, Outcome.DENIED),  # destructive
], ids=["allowed", "needs-approval", "profile_too_slow", "out-of-scope", "destructive"])
def test_preview_decides_as_execute_does(tmp_path, target, params, decision, outcome):
    box, runner, approver = _box(tmp_path)
    action = ToolAction("nmap", target, params)
    preview = box.preview(action)
    assert preview.decision == decision and runner.calls == [] and approver.requests == []

    result = box.execute(action, iteration=1)
    assert result.outcome is outcome
    if decision in (PREVIEW_REFUSED, PREVIEW_DENIED):
        assert preview.reason == result.decision.reason and preview.stage == result.decision.stage
    if decision == PREVIEW_APPROVAL:
        assert preview.approval_reasons == approver.requests[0].approval_reasons == ("2000 ports > 1000",)
    if decision == PREVIEW_ALLOWED:
        assert approver.requests == [] and len(runner.calls) == 1
    if target == OUT:
        assert preview.stage == DENIED_SCOPE
    if params.get("scripts") == ["exploit"]:
        assert "destructive" in preview.reason
    if params.get("profile") == "full":
        assert preview.reason.startswith("deny: profile_too_slow: ")


def test_preview_redacts_parameters_as_the_audit_log_does(tmp_path):
    box, _, _ = _box(tmp_path)
    assert box.preview(ToolAction("nmap", IP, {"profile": "service", "token": "s3cret"})).parameters \
        == box.redact(ToolAction("nmap", IP, {"profile": "service", "token": "s3cret"}))


def test_gate_preview_decision_matches_check_without_a_token_or_an_entry(tmp_path):
    eng = load_engagement(_lab(tmp_path))
    gate = Gate(eng, resolver=_resolver)
    entries = []
    preview = gate.preview_decision("juice-shop.lab")
    assert preview.allowed and preview.resolved_ips == ("172.31.77.10",) and "rate" not in preview.reason
    checked = gate.check("juice-shop.lab", audit=lambda *a: entries.append(a))
    assert checked.allowed and checked.resolved_ips == preview.resolved_ips and len(entries) == 1
    assert gate.preview_decision("172.31.77.20").stage == DENIED_SCOPE  # the lab's out-of-scope address


# --- the LLM planner: no model, no key ---------------------------------------------------

def test_llm_preflight_calls_no_model_and_needs_no_key(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setattr(cli, "build_llm", lambda *a, **k: pytest.fail("a model adapter was built"))
    path = _lab(tmp_path, planner={"allowed_providers": ["anthropic"]})
    pre = preflight_engagement(path, planner_mode="llm", llm_settings=LLMSettings(provider="anthropic"),
                               tools=[NeverRun("nmap"), NeverRun("nuclei")], resolver=_no_dns)
    assert pre.actions == () and pre.llm["provider"] == "anthropic" and pre.llm["endpoint_class"] == "hosted"
    text = "\n".join(render_preflight(pre))
    assert "llm planner; the model is not called" in text
    assert "tools offered to the model: nmap (risk ACTIVE_RECON; parameters: " in text
    assert "limits: max_iterations=25 max_actions=20" in text
    assert "actions: chosen by the model at run time" in text


def test_llm_preflight_refuses_what_the_run_refuses(tmp_path):
    path = _lab(tmp_path)  # no planner block: only the local provider is allowed
    with pytest.raises(cli.PlannerPolicyError, match="does not allow the 'anthropic'"):
        preflight_engagement(path, planner_mode="llm", llm_settings=LLMSettings(provider="anthropic"),
                             tools=[NeverRun("nmap")])
    with pytest.raises(cli.PlannerPolicyError, match="context size is too small"):
        preflight_engagement(path, planner_mode="llm",
                             llm_settings=LLMSettings(provider="local", context_tokens=300, max_output_tokens=256),
                             tools=[NeverRun("nmap")])
    with pytest.raises(cli.PlannerPolicyError, match="not loopback"):
        preflight_engagement(path, planner_mode="llm",
                             llm_settings=LLMSettings(provider="local", endpoint="http://10.0.0.5:11434"),
                             tools=[NeverRun("nmap")])


# --- the CLI ------------------------------------------------------------------------------

def test_cli_plan_prints_the_preflight_and_exits_0_even_when_actions_are_denied(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "system_resolver", _no_dns)
    monkeypatch.chdir(tmp_path)
    path = _lab(tmp_path, start=-300, end=-60)  # closed: every action is denied
    before = _files(tmp_path)
    assert main(["plan", "--engagement", str(path)]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0] == "preflight: rc-lab-juice-shop-2026-12, fixed planner; nothing is sent to the targets and nothing is written"
    assert out[1].startswith("window: closed")
    # without a template directory nuclei is not registered, so its actions are refused as the run would
    assert any(line.startswith("[4/16] nuclei juice-shop.lab (not resolved) defaults: refused: unknown tool")
               for line in out)
    assert _files(tmp_path) == before


@pytest.mark.parametrize("argv, message", [
    (["--engagement", "missing.yaml"], "error: "),
    (["--model", "x"], "error: LLM options need --planner llm"),
    (["--planner", "llm"], "error: --planner llm needs --llm-provider"),
])
def test_cli_plan_refuses_an_invalid_engagement_or_options_with_status_2(tmp_path, monkeypatch, capsys, argv, message):
    monkeypatch.chdir(tmp_path)
    args = ["plan", *argv] if argv[0] == "--engagement" else ["plan", "--engagement", str(_lab(tmp_path)), *argv]
    assert main(args) == 2
    assert capsys.readouterr().err.startswith(message)


def test_cli_plan_has_no_out_option():
    with pytest.raises(SystemExit):
        main(["plan", "--engagement", "e.yaml", "--out", "x"])
