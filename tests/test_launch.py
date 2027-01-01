# SPDX-License-Identifier: AGPL-3.0-or-later
"""op06d preflight and op06d postflight, and the launch-check core under them."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

import fake_egress
import fake_gmp
import op06d.cli as cli
from op06d import launch, writer_lock
from op06d.audit import AuditLog, read_log
from op06d.cli import main, run_engagement
from op06d.egress import GatewayClient
from op06d.engagement import load_engagement
from op06d.evidence import EvidenceStore
from op06d.launch import FAIL, INCONCLUSIVE, PASS, Check, Verdict, run_sequence
from op06d.launch_checks import PostflightOptions, PreflightOptions, run_postflight, run_preflight
from op06d.llm import LLMSettings
from op06d.plugins import openvas
from op06d.redaction import clear_registered_secrets, register_secret
from op06d.remote import READY
from op06d.toolchain import TOOLCHAIN_ENV
from op06d.tools import Risk, ToolOutput

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "lab" / "engagement-juice-shop.yaml"
LAB_OPENVAS = ROOT / "lab" / "engagement-openvas.yaml"
PINS = {"juice-shop.lab": ["172.31.77.10"], "dvwa.lab": ["172.31.77.11"]}


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.delenv(TOOLCHAIN_ENV, raising=False)
    clear_registered_secrets()
    yield
    clear_registered_secrets()


# --- fakes ------------------------------------------------------------------------------

class NeverRun:
    """A tool whose run() fails the test: proof that preflight starts no tool."""

    risk = Risk.ACTIVE_RECON
    destructive = False
    allowed_parameters = frozenset({"profile", "ports", "scripts"})

    def __init__(self, name):
        self.name, self.description = name, f"never-run {name}"

    def run(self, *args, **kwargs):
        pytest.fail(f"{self.name}.run was called during a preflight")


class NeverRunProbe(NeverRun):
    allowed_parameters = frozenset()
    open_ports_from_run = "probe the open TCP ports nmap found for this address in this run"

    def __init__(self):
        super().__init__("httpx")


class NeverRunPaths(NeverRun):
    allowed_parameters = frozenset()
    http_services_from_run = "discover GET paths on the HTTP(S) services httpx confirmed for this target in this run"

    def __init__(self):
        super().__init__("ffuf")


def _never(*, nuclei=True):
    return [NeverRun("nmap"), NeverRunProbe(), NeverRunPaths(), *([NeverRun("nuclei")] if nuclei else [])]


class Recording(NeverRun):
    def __init__(self, name):
        super().__init__(name)

    def run(self, target, parameters, *, hostname=None, deadline=None, **kwargs):
        return ToolOutput({"hosts": [], "target": target, "results": [], "services": []}, raw="raw", status="ok")


class RecordingScan(Recording):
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

    @staticmethod
    def http_services(findings):
        return {findings["target"]: []}


class RecordingPaths(Recording):
    allowed_parameters = frozenset()
    http_services_from_run = NeverRunPaths.http_services_from_run

    def __init__(self):
        super().__init__("ffuf")


def _recording():
    return [RecordingScan(), RecordingProbe(), RecordingPaths(), Recording("nuclei")]


def _resolver(host):
    return PINS[host]


def _write(tmp_path, template, *, start=-5, end=240, name="engagement.yaml", **changes):
    data = yaml.safe_load(template.read_text(encoding="utf-8"))
    now = datetime.now(timezone.utc)
    data["authorization"]["window"] = [(now + timedelta(minutes=start)).isoformat(),
                                       (now + timedelta(minutes=end)).isoformat()]
    data.update(changes)
    path = tmp_path / name
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def _lab(tmp_path, **kw):
    return _write(tmp_path, LAB, **kw)


def _openvas_lab(tmp_path, **kw):
    password = tmp_path / "gmp-password"
    password.write_text(fake_gmp.SECRET + "\n", encoding="utf-8")
    password.chmod(0o600)
    data = yaml.safe_load(LAB_OPENVAS.read_text(encoding="utf-8"))
    data["tool_credentials"]["openvas"]["source"] = f"file:{password}"
    template = tmp_path / "openvas-template.yaml"
    template.write_text(yaml.safe_dump(data), encoding="utf-8")
    return _write(tmp_path, template, **kw)


class Events(list):
    def __call__(self, event):
        self.append(event)

    def kinds(self):
        return [(e["event"], e.get("id")) for e in self]

    def verdict(self, check_id):
        return next(e for e in self if e["event"] == "verdict" and e["id"] == check_id)

    def text(self, check_id):
        v = self.verdict(check_id)
        return "\n".join([*v["detail"], *v["next"]])


def _preflight(tmp_path, path, *, out=None, **kw):
    events = Events()
    kw.setdefault("tools", _never())
    kw.setdefault("resolver", _resolver)
    outcome = run_preflight(PreflightOptions(engagement=path, out=out or tmp_path / "out", **kw), events)
    return outcome, events


def _postflight(tmp_path, path, *, out=None, **kw):
    events = Events()
    outcome = run_postflight(PostflightOptions(engagement=path, out=out or tmp_path / "out", **kw), events)
    return outcome, events


def _run(path, out, **kw):
    kw.setdefault("tools", _recording())
    return run_engagement(path, out, resolver=_resolver, run_now=True, stdin_isatty=False, stdout_isatty=False,
                          notice=lambda line: None, **kw)


def _gateway():
    fake = fake_egress.FakeGateway()
    return fake, (lambda path: GatewayClient(path, fake.transport))


def _hold(fake, run_id):
    expires = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    fake.transport(fake_egress.GATEWAY_SOCKET, {"op": "load", "run_id": run_id,
                                                "map": {fake_egress.STAND_IN: "203.0.113.5"}, "expires": expires}, 1)
    fake.requests.clear()


def _tree(root: Path) -> dict[str, str]:
    """Every file under ``root`` but the lock and the launch records, with its SHA-256."""
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in root.rglob("*") if p.is_file() and p.name != writer_lock.LOCK_NAME
            and "launch" not in p.relative_to(root).parts}


# --- the core ---------------------------------------------------------------------------

def _check(cid, verdict=PASS, *, calls=None, applies=None, boom=False):
    def run():
        if calls is not None:
            calls.append(cid)
        if boom:
            raise RuntimeError("it broke")
        return Verdict(verdict, (f"{cid} looked",), () if verdict == PASS else ("do this",))
    return Check(cid, f"check {cid}", run, applies)


def test_checks_run_in_order_and_the_first_non_pass_stops_the_rest():
    calls, events = [], Events()
    result = run_sequence("demo", [_check("a", calls=calls), _check("b", FAIL, calls=calls),
                                   _check("c", calls=calls)], events)
    assert calls == ["a", "b"]
    assert events.kinds() == [("sequence_started", None), ("started", "a"), ("verdict", "a"), ("started", "b"),
                              ("verdict", "b"), ("not_run", "c"), ("sequence_ended", None)]
    assert result.verdict == FAIL and result.exit_code == 1 and result.stopped_at == "b"
    assert events[-1]["verdict"] == FAIL and events[-1]["stopped_at"] == "b"
    assert events.verdict("b")["next"] == ["do this"]


def test_inconclusive_stops_too_and_exits_2():
    calls, events = [], Events()
    result = run_sequence("demo", [_check("a", INCONCLUSIVE, calls=calls), _check("b", calls=calls)], events)
    assert calls == ["a"] and result.exit_code == 2 and ("not_run", "b") in events.kinds()


def test_a_check_that_does_not_apply_is_skipped_and_the_sequence_goes_on():
    calls, events = [], Events()
    result = run_sequence("demo", [_check("a", calls=calls, applies=lambda: "nothing to check"),
                                   _check("b", calls=calls)], events)
    assert calls == ["b"] and result.exit_code == 0 and result.verdict == PASS
    skipped = next(e for e in events if e["event"] == "not_applicable")
    assert skipped["id"] == "a" and skipped["why"] == "nothing to check"


def test_an_exception_in_a_check_or_in_applies_is_inconclusive_never_pass():
    events = Events()
    result = run_sequence("demo", [_check("a", boom=True), _check("b")], events)
    assert result.verdict == INCONCLUSIVE and result.exit_code == 2 and result.stopped_at == "a"
    assert "RuntimeError: it broke" in events.text("a")
    events = Events()

    def broken():
        raise KeyError("x")
    result = run_sequence("demo", [_check("a", applies=broken)], events)
    assert result.verdict == INCONCLUSIVE and events.verdict("a")["verdict"] == INCONCLUSIVE
    events = Events()
    result = run_sequence("demo", [Check("a", "returns nothing", lambda: None)], events)
    assert result.verdict == INCONCLUSIVE


def test_all_pass_exits_0_and_events_are_scrubbed():
    register_secret("hunter2-is-secret")
    events = Events()
    check = Check("a", "t", lambda: Verdict.passed("key hunter2-is-secret\x1b[31m red\nnext", value="hunter2-is-secret"))
    result = run_sequence("demo", [check], events)
    assert result.exit_code == 0
    text = json.dumps(list(events))
    assert "hunter2-is-secret" not in text and "\\u001b" not in text and "\\n" not in text
    assert events.verdict("a")["detail"] == ["key [REDACTED] red next"]


def test_records_are_new_files_never_overwritten(tmp_path):
    first = launch.save_record(tmp_path, "preflight", "eng", {"a": 1}, at="2026-12-01T00:00:00.000000Z")
    second = launch.save_record(tmp_path, "preflight", "eng", {"a": 2}, at="2026-12-01T00:00:00.000000Z")
    assert first != second and json.loads(first.read_text())["a"] == 1 and json.loads(second.read_text())["a"] == 2
    assert launch.record_paths(tmp_path, "eng", "preflight") == [first, second]


# --- preflight --------------------------------------------------------------------------

def test_preflight_passes_with_every_action_runnable_and_records_it(tmp_path):
    path = _lab(tmp_path)
    outcome, events = _preflight(tmp_path, path)
    assert outcome.exit_code == 0, events
    assert [k for k in events.kinds() if k[0] in ("verdict", "not_applicable")] == [
        ("verdict", "engagement"), ("verdict", "output"), ("not_applicable", "openvas"),
        ("not_applicable", "egress"), ("verdict", "plan")]
    text = events.text("engagement")
    for expected in ("client: OP-06D lab", "signed_scope_ref: LAB-INTERNAL-NOT-A-CLIENT", "authorized_by: ",
                     f"sha256: {hashlib.sha256(path.read_bytes()).hexdigest()}", "window now: open"):
        assert expected in text
    assert "approvals the run will ask for: none" in events.text("plan")
    assert events.text("plan").splitlines()[0] == (
        "preflight: rc-lab-juice-shop-2026-12, fixed planner; nothing is sent to the targets, and the only file written is "
        "preflight's own record in the output folder's launch/")
    record = json.loads(outcome.record_path.read_text(encoding="utf-8"))
    assert outcome.record_path.parent == tmp_path / "out" / "launch"
    assert record["verdict"] == PASS and record["engagement_file"]["sha256"] == hashlib.sha256(
        path.read_bytes()).hexdigest()
    assert [e["event"] for e in record["events"]] == [e["event"] for e in events]
    # the writer lock is released afterwards
    writer_lock.acquire(tmp_path / "out", command="test").release()


@pytest.mark.parametrize("start, end, state", [(60, 120, "not open yet"), (-300, -60, "closed")])
def test_preflight_fails_outside_the_window_with_the_times(tmp_path, start, end, state):
    path = _lab(tmp_path, start=start, end=end)
    outcome, events = _preflight(tmp_path, path, resolver=lambda h: pytest.fail("resolved outside the window"))
    assert outcome.exit_code == 1 and outcome.result.stopped_at == "engagement"
    text = events.text("engagement")
    assert f"window now: {state}" in text and load_engagement(path).authorization.window[1].isoformat() in text
    assert [k[0] for k in events.kinds()].count("not_run") == 4
    assert outcome.record_path is not None  # saved also when it stops early


def test_an_invalid_engagement_file_is_a_fail_of_check_1(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("engagement: [unclosed\n", encoding="utf-8")
    outcome, events = _preflight(tmp_path, bad)
    assert outcome.exit_code == 1 and outcome.result.stopped_at == "engagement"
    assert "does not validate" in events.text("engagement")


def test_preflight_fails_when_the_output_folder_is_locked(tmp_path):
    path = _lab(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    with writer_lock.acquire(out, command="op06d run", engagement="rc-lab-juice-shop-2026-12", run_id="run-x"):
        outcome, events = _preflight(tmp_path, path)
    assert outcome.exit_code == 1 and outcome.result.stopped_at == "output"
    assert "another op06d process is writing" in events.text("output") and "run run-x" in events.text("output")


def test_preflight_fails_when_the_output_folder_is_not_a_volume_in_the_image(tmp_path):
    path = _lab(tmp_path)
    outcome, events = _preflight(tmp_path, path, require_volume=True, mountinfo="1 0 0:1 / / rw - overlay x rw\n")
    assert outcome.exit_code == 1 and "not on a mounted volume" in events.text("output")
    assert outcome.record_path is None and "not on a mounted volume" in outcome.record_error


def test_preflight_fails_on_a_damaged_audit_log_with_the_recover_command(tmp_path):
    path = _lab(tmp_path)
    out = tmp_path / "out"
    log = AuditLog.for_engagement(load_engagement(path), out / "audit")
    with open(log.path, "ab") as f:
        f.write(b'{"torn":')
    outcome, events = _preflight(tmp_path, path)
    assert outcome.exit_code == 1 and outcome.result.stopped_at == "output"
    assert f"op06d audit recover --out {out} --engagement rc-lab-juice-shop-2026-12" in events.text("output")
    writer_lock.acquire(out, command="test").release()


def test_preflight_partly_refused_is_inconclusive_unless_accepted(tmp_path):
    path = _lab(tmp_path)
    outcome, events = _preflight(tmp_path, path, tools=_never(nuclei=False))
    assert outcome.exit_code == 2 and outcome.result.stopped_at == "plan"
    text = events.text("plan")
    assert "refused or denied: 2 of 8 action(s)" in text and "nuclei juice-shop.lab" in text
    assert "--accept-refused" in text
    outcome, events = _preflight(tmp_path, path, tools=_never(nuclei=False), accept_refused=True)
    assert outcome.exit_code == 0
    assert "accepted with --accept-refused: 2" in events.text("plan")
    assert len(events.verdict("plan")["data"]["accepted_refused"]) == 2
    record = json.loads(outcome.record_path.read_text(encoding="utf-8"))
    assert record["options"]["accept_refused"] is True


def test_preflight_fails_when_no_action_could_run(tmp_path):
    outcome, events = _preflight(tmp_path, _lab(tmp_path), tools=[])
    assert outcome.exit_code == 1 and "no action could run" in events.text("plan")


def test_preflight_llm_planner_passes_when_the_settings_validate(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setattr(cli, "build_llm", lambda *a, **k: pytest.fail("a model adapter was built"))
    path = _lab(tmp_path, planner={"allowed_providers": ["anthropic"]})
    outcome, events = _preflight(tmp_path, path, planner_mode="llm", llm_settings=LLMSettings(provider="anthropic"),
                                 resolver=lambda h: pytest.fail("resolved for the llm planner"))
    assert outcome.exit_code == 0
    assert "chosen by the model at run time" in events.text("plan")
    outcome, events = _preflight(tmp_path, _lab(tmp_path), planner_mode="llm",
                                 llm_settings=LLMSettings(provider="anthropic"))
    assert outcome.exit_code == 1 and "does not allow the 'anthropic'" in events.text("plan")


def test_plan_sha256_equals_the_run_brief_for_the_same_plan(tmp_path):
    path = _lab(tmp_path)
    outcome, events = _preflight(tmp_path, path, out=tmp_path / "pre")
    assert outcome.exit_code == 0
    digest = events.verdict("plan")["data"]["plan_sha256"]
    summary = _run(path, tmp_path / "out")
    [brief] = [e for e in read_log(summary.audit_log_path) if e.event == "run_brief"]
    assert brief.parameters["plan_sha256"] == digest
    assert f"plan sha256: {digest}" in events.text("plan")


# preflight: openvas and the egress gateway

def _with_gvmd(monkeypatch, gvmd):
    monkeypatch.setattr(openvas.OpenvasHandle, "_gvm_connect", staticmethod(gvmd.connect))


def test_preflight_asks_openvas_readiness_and_the_gateway_status_only(tmp_path, monkeypatch):
    gvmd = fake_gmp.FakeGvmd()
    _with_gvmd(monkeypatch, gvmd)
    fake, gateway = _gateway()
    path = _openvas_lab(tmp_path)
    outcome, events = _preflight(tmp_path, path, tools=[NeverRun("nmap")], gateway=gateway, accept_refused=True)
    assert events.verdict("openvas")["verdict"] == PASS and "READY - OpenVAS can scan" in events.text("openvas")
    assert events.verdict("egress")["verdict"] == PASS
    assert "no list held (count 0, no run_id)" in events.text("egress")
    assert fake.ops() == ["status"]  # never load, clear or probe
    assert not [n for n in gvmd.names() if n.startswith(("create_", "start_", "modify_", "delete_"))]
    assert fake_gmp.SECRET not in json.dumps(list(events))
    assert outcome.exit_code == 0


def test_preflight_fails_when_openvas_is_not_ready(tmp_path, monkeypatch):
    _with_gvmd(monkeypatch, fake_gmp.FakeGvmd(syncing="NVT"))
    outcome, events = _preflight(tmp_path, _openvas_lab(tmp_path), tools=[NeverRun("nmap")])
    assert outcome.exit_code == 1 and outcome.result.stopped_at == "openvas"
    assert "NOT READY - OpenVAS not ready: the NVT feed is still loading" in events.text("openvas")


def test_preflight_is_inconclusive_when_openvas_cannot_be_asked(tmp_path, monkeypatch):
    def refuse(path):
        raise ConnectionRefusedError("no gvmd")
    monkeypatch.setattr(openvas.OpenvasHandle, "_gvm_connect", staticmethod(refuse))
    outcome, events = _preflight(tmp_path, _openvas_lab(tmp_path), tools=[NeverRun("nmap")])
    assert outcome.exit_code == 2 and outcome.result.stopped_at == "openvas"
    assert "CANNOT ASK - no GMP session" in events.text("openvas")


def _ready(eng):
    return READY, ["READY - OpenVAS can scan"]


def test_preflight_is_inconclusive_when_the_gateway_does_not_answer(tmp_path):
    fake, gateway = _gateway()
    fake.down = True
    outcome, events = _preflight(tmp_path, _openvas_lab(tmp_path), tools=[NeverRun("nmap")], gateway=gateway,
                                 openvas_readiness=_ready)
    assert outcome.exit_code == 2 and outcome.result.stopped_at == "egress"
    assert "does not answer" in events.text("egress") and fake.ops() == ["status"]


def test_preflight_fails_when_the_gateway_holds_a_list(tmp_path):
    fake, gateway = _gateway()
    _hold(fake, "run-old")
    outcome, events = _preflight(tmp_path, _openvas_lab(tmp_path), tools=[NeverRun("nmap")], gateway=gateway,
                                 openvas_readiness=_ready)
    assert outcome.exit_code == 1 and outcome.result.stopped_at == "egress"
    text = events.text("egress")
    assert "run run-old, 1 address(es)" in text and "op06d runs --db" in text and "--close run-old" in text
    assert fake.ops() == ["status"]


def test_preflight_fails_when_the_egress_sockets_are_not_configured(tmp_path):
    data = yaml.safe_load(_openvas_lab(tmp_path).read_text(encoding="utf-8"))
    del data["tool_options"]["openvas"]["egress_probe_socket"]
    path = tmp_path / "no-probe.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    fake, gateway = _gateway()
    outcome, events = _preflight(tmp_path, path, tools=[NeverRun("nmap")], gateway=gateway,
                                 openvas_readiness=_ready)
    assert outcome.exit_code == 1 and "sets no egress_probe_socket" in events.text("egress")
    assert fake.ops() == []


# --- postflight -------------------------------------------------------------------------

def _closed_run(tmp_path, **kw):
    path = _lab(tmp_path)
    out = tmp_path / "out"
    summary = _run(path, out, **kw)
    assert summary.status == "completed"
    return path, out, summary


def test_postflight_passes_on_a_closed_run_and_writes_the_manifest(tmp_path):
    path, out, summary = _closed_run(tmp_path)
    before = _tree(out)
    outcome, events = _postflight(tmp_path, path)
    assert outcome.exit_code == 0, events
    assert [k for k in events.kinds() if k[0] in ("verdict", "not_applicable")] == [
        ("verdict", "run"), ("verdict", "audit_chain"), ("verdict", "audit_hash"), ("not_applicable", "egress"),
        ("verdict", "report"), ("verdict", "record")]
    assert "shows the same value" in events.text("audit_hash")
    assert "preflight record: none" in events.text("record")
    manifest_path = Path(events.verdict("record")["data"]["manifest"])
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    listed = {f["path"]: f for f in manifest["files"]}
    assert "evidence.db" in listed and f"audit/{summary.audit_log_path.name}" in listed
    assert summary.report_html_path.name in listed
    assert writer_lock.LOCK_NAME not in listed and manifest_path.relative_to(out).as_posix() not in listed
    assert manifest["engagement_file"]["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert listed["evidence.db"]["sha256"] == hashlib.sha256((out / "evidence.db").read_bytes()).hexdigest()
    assert _tree(out) == before  # audit log, evidence store and report never changed
    assert outcome.record_path.name.startswith("rc-lab-juice-shop-2026-12.postflight.")
    writer_lock.acquire(out, command="test").release()


def test_postflight_compares_the_engagement_file_with_the_preflight_record(tmp_path):
    path = _lab(tmp_path)
    out = tmp_path / "out"
    assert _preflight(tmp_path, path, tools=_recording())[0].exit_code == 0
    _run(path, out)
    outcome, events = _postflight(tmp_path, path)
    assert outcome.exit_code == 0 and "checked the same engagement file" in events.text("record")
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["objective"] = data["objective"] + " (edited)"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    outcome, events = _postflight(tmp_path, path)
    assert outcome.exit_code == 1 and outcome.result.stopped_at == "record"
    assert "differs from the one preflight checked" in events.text("record")


def test_postflight_fails_on_a_run_still_running(tmp_path):
    path, out, summary = _closed_run(tmp_path)
    running = EvidenceStore(out / "evidence.db").start_run(load_engagement(path),
                                                           audit_log_path=str(summary.audit_log_path))
    outcome, events = _postflight(tmp_path, path)  # the latest run is the running one
    assert outcome.exit_code == 1 and outcome.result.stopped_at == "run"
    assert f"op06d runs --db {out / 'evidence.db'} --close {running}" in events.text("run")
    outcome, _ = _postflight(tmp_path, path, run_id=summary.run_id)
    assert outcome.exit_code == 0


def test_postflight_fails_on_a_broken_chain(tmp_path):
    path, out, summary = _closed_run(tmp_path)
    log = summary.audit_log_path
    lines = log.read_bytes().splitlines(keepends=True)
    lines[2] = lines[2].replace(b'"reason":"', b'"reason":"edited ', 1)
    log.write_bytes(b"".join(lines))
    outcome, events = _postflight(tmp_path, path)
    assert outcome.exit_code == 1 and outcome.result.stopped_at == "audit_chain"
    assert "does not verify" in events.text("audit_chain")


def test_postflight_fails_when_the_hash_does_not_match(tmp_path):
    path, out, summary = _closed_run(tmp_path)
    log = summary.audit_log_path
    lines = log.read_bytes().splitlines(keepends=True)
    log.write_bytes(b"".join(lines[:-1]))  # the last entry removed: the chain still verifies
    outcome, events = _postflight(tmp_path, path)
    assert outcome.exit_code == 1 and outcome.result.stopped_at == "audit_hash"
    assert "was changed after the run closed" in events.text("audit_hash")


def test_postflight_explains_a_hash_changed_by_a_later_run_as_inconclusive(tmp_path):
    path, out, first = _closed_run(tmp_path)
    second = _run(path, out)
    outcome, events = _postflight(tmp_path, path, run_id=first.run_id)
    assert outcome.exit_code == 2 and outcome.result.stopped_at == "audit_hash"
    text = events.text("audit_hash")
    assert "explain the difference" in text and f"run {second.run_id}: " in text and "run_started" in text
    assert _postflight(tmp_path, path)[0].exit_code == 0  # the latest run matches


def test_postflight_fails_when_the_report_shows_another_hash(tmp_path):
    path, out, summary = _closed_run(tmp_path)
    html = summary.report_html_path
    with sqlite3.connect(out / "evidence.db") as conn:
        stored = conn.execute("SELECT audit_log_sha256 FROM runs").fetchone()[0]
    html.write_text(html.read_text(encoding="utf-8").replace(stored, "0" * 64), encoding="utf-8")
    outcome, events = _postflight(tmp_path, path)
    assert outcome.exit_code == 1 and "does not show the stored hash" in events.text("audit_hash")


def test_postflight_fails_when_the_report_is_missing(tmp_path):
    path, out, summary = _closed_run(tmp_path)
    summary.report_html_path.unlink()
    outcome, events = _postflight(tmp_path, path)
    assert outcome.exit_code == 1 and outcome.result.stopped_at == "report"
    assert f"op06d report --db {out / 'evidence.db'} --run {summary.run_id}" in events.text("report")


def _loaded_egress(out, run_id, **fields):
    record = {"gateway_socket": fake_egress.GATEWAY_SOCKET, "configured": True, "run_id": run_id,
              "addresses": ["203.0.113.5"], "sha256": "ab" * 32, "expires": "2026-12-31T00:00:00+00:00",
              "loaded": True, "cleared": True, "clear_note": "cleared", **fields}
    EvidenceStore(out / "evidence.db").record_egress(run_id, record)


def test_postflight_egress_cleared_and_not_held_passes(tmp_path):
    path, out, summary = _closed_run(tmp_path)
    _loaded_egress(out, summary.run_id)
    fake, gateway = _gateway()
    outcome, events = _postflight(tmp_path, path, gateway=gateway)
    assert outcome.exit_code == 0 and events.verdict("egress")["verdict"] == PASS
    assert fake.ops() == ["status"]


def test_postflight_fails_when_the_list_was_not_cleared(tmp_path):
    path, out, summary = _closed_run(tmp_path)
    _loaded_egress(out, summary.run_id, cleared=False, clear_note="not cleared: gateway down")
    fake, gateway = _gateway()
    outcome, events = _postflight(tmp_path, path, gateway=gateway)
    assert outcome.exit_code == 1 and outcome.result.stopped_at == "egress"
    assert "does not say cleared" in events.text("egress")
    # recorded cleared, but the gateway still holds this run's list
    _loaded_egress(out, summary.run_id)
    _hold(fake, summary.run_id)
    outcome, events = _postflight(tmp_path, path, gateway=gateway)
    assert outcome.exit_code == 1 and "still holds this run's list" in events.text("egress")
    assert fake.ops() == ["status"]


def test_postflight_is_inconclusive_when_the_gateway_does_not_answer(tmp_path):
    path, out, summary = _closed_run(tmp_path)
    _loaded_egress(out, summary.run_id)
    fake, gateway = _gateway()
    fake.down = True
    outcome, events = _postflight(tmp_path, path, gateway=gateway)
    assert outcome.exit_code == 2 and outcome.result.stopped_at == "egress"


def _every_file(root: Path) -> dict[str, str]:
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in root.rglob("*") if p.is_file()}


def _drop_last_entry(log: Path) -> None:
    log.write_bytes(b"".join(log.read_bytes().splitlines(keepends=True)[:-1]))


COPY_CASES = {
    "garbage": (lambda log: log.write_bytes(b"this is not an audit log\n"), FAIL, "audit_chain"),
    "last entry removed": (_drop_last_entry, FAIL, "audit_hash"),
    "missing": (lambda log: log.unlink(), FAIL, "audit_chain"),
    "intact": (lambda log: None, PASS, None),
}


@pytest.mark.parametrize("case", list(COPY_CASES))
def test_postflight_checks_the_copied_folder_it_is_given_not_the_original(tmp_path, case):
    import shutil

    path, out, summary = _closed_run(tmp_path)
    copy = tmp_path / "client-copy"
    shutil.copytree(out, copy)
    original = _every_file(out)
    change, verdict, stopped_at = COPY_CASES[case]
    copied_log = copy / "audit" / summary.audit_log_path.name
    change(copied_log)
    outcome, events = _postflight(tmp_path, path, out=copy)
    assert outcome.result.verdict == verdict and outcome.result.stopped_at == stopped_at, events
    if case == "missing":
        assert f"{copied_log} does not exist in this folder" in events.text("audit_chain")
    if case == "intact":
        assert str(copy / "audit") in events.text("audit_chain")
        manifest = json.loads(Path(events.verdict("record")["data"]["manifest"]).read_text(encoding="utf-8"))
        listed = {f["path"]: f["sha256"] for f in manifest["files"]}
        assert listed[f"audit/{copied_log.name}"] == hashlib.sha256(copied_log.read_bytes()).hexdigest()
    assert str(out) not in "\n".join(events.text(c) for c in ("audit_chain", "audit_hash")
                                     if any(e.get("id") == c and e["event"] == "verdict" for e in events))
    assert _every_file(out) == original  # the original folder is unchanged


def test_the_manifest_lists_the_host_launchers_records(tmp_path):
    path, out, _ = _closed_run(tmp_path)
    eng = load_engagement(path).engagement
    names = []
    for kind in launch.LAUNCHER_KINDS:
        names.append(launch.save_record(out, kind, eng, {"kind": kind}, at="2026-01-01T00:00:00.000000Z").name)
    outcome, events = _postflight(tmp_path, path, out=out)
    assert outcome.result.verdict == PASS, events
    manifest = json.loads(Path(events.verdict("record")["data"]["manifest"]).read_text(encoding="utf-8"))
    listed = {f["path"]: f["sha256"] for f in manifest["files"]}
    for name in names:
        assert listed[f"launch/{name}"] == hashlib.sha256((out / "launch" / name).read_bytes()).hexdigest()


def _spanning_run(tmp_path, monkeypatch):
    """A run whose entries span a recovery of the audit log: segments 1 and 2."""
    from test_audit_integrity import _damage, _recover, _seg
    from test_close_runs import _crashed_run, _db, _engagement

    run_id = _crashed_run(tmp_path, monkeypatch)
    _damage(_seg(tmp_path), "torn_last_line")
    assert _recover(tmp_path) == 0
    assert main(["runs", "--db", str(_db(tmp_path)), "--close", run_id, "--yes"]) == 0
    with EvidenceStore.read_snapshot(_db(tmp_path)) as store:
        assert len(store.get_run(run_id).audit_segments) == 2
    return _engagement(tmp_path), tmp_path / "out", run_id, [_seg(tmp_path).name, _seg(tmp_path, 2).name]


SPAN_CASES = {
    "garbage in segment 1": (0, COPY_CASES["garbage"][0], FAIL, "audit_chain"),
    "garbage in segment 2": (1, COPY_CASES["garbage"][0], FAIL, "audit_chain"),
    "last entry removed from segment 2": (1, _drop_last_entry, FAIL, "audit_hash"),
    "segment 1 missing": (0, COPY_CASES["missing"][0], FAIL, "audit_chain"),
    "segment 2 missing": (1, COPY_CASES["missing"][0], FAIL, "audit_chain"),
    "intact": (1, COPY_CASES["intact"][0], PASS, None),
}


@pytest.mark.parametrize("case", list(SPAN_CASES))
def test_postflight_checks_every_segment_of_a_spanning_run_in_the_copy(tmp_path, monkeypatch, case, capsys):
    import shutil

    path, out, run_id, names = _spanning_run(tmp_path, monkeypatch)
    capsys.readouterr()
    assert _postflight(tmp_path, path, run_id=run_id)[0].exit_code == 0  # the original passes
    copy = tmp_path / "client-copy"
    shutil.copytree(out, copy)
    original = _every_file(out)
    which, change, verdict, stopped_at = SPAN_CASES[case]
    target = copy / "audit" / names[which]
    change(target)
    outcome, events = _postflight(tmp_path, path, out=copy, run_id=run_id)
    assert outcome.result.verdict == verdict and outcome.result.stopped_at == stopped_at, events
    if "missing" in case:
        assert f"{target} does not exist in this folder" in events.text("audit_chain")
    if case == "intact":
        assert all(f"{n}: sha256" in events.text("audit_hash") for n in names)
    assert _every_file(out) == original  # the original folder is unchanged


def test_postflight_without_an_output_folder_saves_no_record(tmp_path):
    outcome, events = _postflight(tmp_path, _lab(tmp_path), out=tmp_path / "nowhere")
    assert outcome.exit_code == 1 and outcome.record_path is None and "no output folder" in outcome.record_error
    assert not (tmp_path / "nowhere").exists()


# --- the CLI ----------------------------------------------------------------------------

def test_cli_preflight_exit_codes_and_text(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "system_resolver", _resolver)
    path = _lab(tmp_path)
    out = tmp_path / "out"
    # without a template directory nuclei is not registered: its actions are refused
    assert main(["preflight", "--engagement", str(path), "--out", str(out)]) == 2
    text = capsys.readouterr().out
    assert "[5/5] plan: " in text and "result: INCONCLUSIVE at plan (exit 2)" in text and "record: " in text
    assert main(["preflight", "--engagement", str(path), "--out", str(out), "--accept-refused"]) == 0
    assert "result: PASS (exit 0)" in capsys.readouterr().out
    assert main(["preflight", "--engagement", str(tmp_path / "missing.yaml"), "--out", str(out)]) == 1
    assert "result: FAIL at engagement (exit 1)" in capsys.readouterr().out


def test_cli_preflight_json_lines_only(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "system_resolver", _resolver)
    path = _lab(tmp_path)
    assert main(["preflight", "--engagement", str(path), "--out", str(tmp_path / "out"), "--json",
                 "--accept-refused"]) == 0
    lines = capsys.readouterr().out.splitlines()
    events = [json.loads(line) for line in lines]
    assert events[0]["event"] == "sequence_started" and events[-2]["event"] == "sequence_ended"
    assert events[-1]["event"] == "record_saved" and Path(events[-1]["path"]).is_file()


@pytest.mark.parametrize("argv", [
    ["preflight", "--engagement", "e.yaml"],
    ["preflight", "--engagement", "e.yaml", "--out", "o", "--model", "x"],
    ["preflight", "--engagement", "e.yaml", "--out", "o", "--planner", "llm"],
    ["preflight", "--engagement", "e.yaml", "--out", "o", "--skip", "openvas"],
    ["postflight", "--out", "o"],
    ["postflight", "--engagement", "e.yaml", "--out", "o", "--run", " "],
])
def test_cli_bad_arguments_could_not_start(tmp_path, monkeypatch, capsys, argv):
    monkeypatch.chdir(tmp_path)
    assert main(argv) == 3
    assert not (tmp_path / "o").exists()


def test_cli_postflight(tmp_path, capsys):
    path, out, summary = _closed_run(tmp_path)
    assert main(["postflight", "--engagement", str(path), "--out", str(out)]) == 0
    text = capsys.readouterr().out
    assert "postflight: 6 checks" in text and "[4/6] egress: not applicable" in text
    assert "result: PASS (exit 0)" in text
    assert main(["postflight", "--engagement", str(path), "--out", str(out), "--run", "nope", "--json"]) == 1
    events = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert events[-2]["stopped_at"] == "run"


def test_the_lab_ready_step_is_a_thin_caller_of_the_plugin(tmp_path, monkeypatch, capsys):
    import sys
    sys.path.insert(0, str(ROOT / "lab" / "steps"))
    import openvas_ready

    import dataclasses

    _with_gvmd(monkeypatch, fake_gmp.FakeGvmd())
    seen = []
    real = openvas.LONG_RUNNING.readiness
    monkeypatch.setattr(openvas, "LONG_RUNNING", dataclasses.replace(
        openvas.LONG_RUNNING, readiness=lambda eng: seen.append(eng) or real(eng)))
    assert openvas_ready.main(["--engagement", str(_openvas_lab(tmp_path))]) == 0
    assert len(seen) == 1 and "READY - OpenVAS can scan" in capsys.readouterr().out
