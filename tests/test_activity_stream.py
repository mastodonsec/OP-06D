# SPDX-License-Identifier: AGPL-3.0-or-later
"""The live activity stream (op06d.activity): fed from the audit write path,
both planners, console-only lines, heartbeat, approval prompts, escaping,
secrets, colour, --quiet, JSONL and an interrupted run. Fake tools and a
scripted model; no subprocess, no network."""

from __future__ import annotations

import io
import json
import re
import signal
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

import op06d.cli as cli
from op06d.activity import ActivityEvent, ActivityStream, clean
from op06d.audit import AuditEntry, read_log
from op06d.cli import main, run_engagement
from op06d.llm import LLMSettings
from op06d.nmap_tool import NmapTool
from op06d.redaction import clear_registered_secrets
from op06d.toolchain import TOOLCHAIN_ENV
from op06d.tools import Risk, ToolAction, ToolOutput

IP = "203.0.113.5"
OUT = "198.51.100.7"
PARAM_SECRET = "hunter2-SUPERSECRET-9f3a"  # redacted by parameter name (as in the tool tests)
KEY = "sk-ant-" + "api03-" + "S" * 48  # scrubbed from free text by pattern
LINE = re.compile(r"^\d\d:\d\d:\d\dZ  \S+ +\S")
HOSTILE = "\x1b[31mred\x1b[0m \x1b]0;pwned\x07 \x9b2J \u202egnp.exe \x00\x07 tab\there"


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.delenv(TOOLCHAIN_ENV, raising=False)
    clear_registered_secrets()
    yield
    clear_registered_secrets()


def _engagement(tmp_path: Path) -> Path:
    now = datetime.now(timezone.utc)
    data = {
        "engagement": "stream-test",
        "authorization": {
            "client": "Test Client", "signed_scope_ref": "SOW-1", "authorized_by": "ops@example.com",
            "window": [(now - timedelta(hours=1)).isoformat(), (now + timedelta(hours=2)).isoformat()],
        },
        "scope": {"in_scope": [IP], "out_of_scope": [OUT]},
        "intensity": {"max_rps": 50, "destructive": False},
        "objective": "recon",
    }
    path = tmp_path / "engagement.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


class FakeTool:
    risk = Risk.ACTIVE_RECON
    destructive = False
    allowed_parameters = frozenset({"ports", "profile", "token", "severity", "tags", "template_ids",
                                    "port", "scheme"})

    def __init__(self, name="nmap", *, sleep=0.0, banner="FakeHTTP", fail_ports=None, signal_on_call=None):
        self.name, self.description = name, f"fake {name}"
        self.sleep, self.banner, self.fail_ports = sleep, banner, fail_ports
        self.signal_on_call = signal_on_call
        self.calls = []

    open_tcp_ports = staticmethod(NmapTool.open_tcp_ports)

    def risk_for(self, parameters):
        return Risk.INTRUSIVE if parameters.get("profile") == "aggressive" else Risk.ACTIVE_RECON

    def run(self, target, parameters, *, hostname=None, deadline=None):
        self.calls.append((target, dict(parameters)))
        if len(self.calls) == self.signal_on_call:
            signal.raise_signal(signal.SIGINT)
        if self.sleep:
            time.sleep(self.sleep)
        if self.fail_ports is not None and parameters.get("ports") == self.fail_ports:
            return ToolOutput({"status": "error", "error": {"code": "timeout", "message": HOSTILE}},
                              raw=HOSTILE, status="timeout")
        findings = {
            "scanner": "nmap", "version": "7.93",
            "hosts": [{
                "status": "up", "addresses": [{"address": target, "type": "ipv4"}], "hostnames": [],
                "ports": [{"port": 80, "protocol": "tcp", "state": "open", "reason": "syn-ack",
                           "service": {"name": "http", "product": self.banner, "version": "1.0",
                                       "extrainfo": "", "tunnel": "", "cpe": []}}],
            }],
            "summary": {"hosts_up": 1, "hosts_down": 0, "hosts_total": 1, "elapsed_seconds": 0.1},
        }
        return ToolOutput(findings, raw=f"<raw {self.banner}/>", status="ok")


class FakeProbe:
    """httpx as the toolbox sees it: no parameters, ports from the run."""

    name, description, risk, destructive = "httpx", "fake httpx", Risk.ACTIVE_RECON, False
    allowed_parameters = frozenset()
    open_ports_from_run = "probe the open TCP ports nmap found for this address in this run"

    def run(self, target, parameters, *, hostname=None, deadline=None, open_ports=()):
        results = [{"answered": True, "scheme": "http", "port": p} for p in open_ports]
        return ToolOutput({"scanner": "httpx", "target": target, "results": results, "summary": {}},
                          raw="", status="ok")

    @staticmethod
    def http_services(findings):
        return {findings["target"]: [(r["scheme"], r["port"]) for r in findings["results"]]}


class FakePaths:
    """ffuf as the toolbox sees it: no parameters, HTTP(S) services from the run."""

    name, description, risk, destructive = "ffuf", "fake ffuf", Risk.ACTIVE_RECON, False
    allowed_parameters = frozenset()
    http_services_from_run = "discover GET paths on the HTTP(S) services httpx confirmed for this address in this run"

    def run(self, target, parameters, *, hostname=None, deadline=None, http_services=()):
        return ToolOutput({"scanner": "ffuf", "target": target, "services": [], "summary": {}},
                          raw="", status="ok")


class ScriptLLM:
    def __init__(self, replies):
        self.replies = list(replies)
        self.last_usage = None

    def complete(self, system, messages):
        return self.replies.pop(0)


def _act(target=IP, reason="recon", **params):
    return json.dumps({"type": "action", "tool": "nmap", "target": target, "parameters": params,
                       "reason": reason})


DONE = json.dumps({"type": "done", "summary": "finished"})


def _fixed(tmp_path, actions, *, tool=None, stream=None, **kw):
    stream = stream or ActivityStream(io.StringIO())
    summary = run_engagement(_engagement(tmp_path), tmp_path / "out", tools=[tool or FakeTool()],
                             non_interactive=True, resolver=lambda h: [IP],
                             planner=lambda eng: actions, activity=stream, **kw, run_now=True)
    stream.close()
    return summary, stream


def _llm(tmp_path, replies, *, tool=None, stream=None, **kw):
    stream = stream or ActivityStream(io.StringIO())
    summary = run_engagement(_engagement(tmp_path), tmp_path / "out", tools=[tool or FakeTool()],
                             non_interactive=True, resolver=lambda h: [IP], planner_mode="llm",
                             llm_settings=LLMSettings("local"), llm=ScriptLLM(replies), activity=stream, **kw, run_now=True)
    stream.close()
    return summary, stream


def _check_against_audit(summary, stream):
    """Every audit entry from run_started on appears exactly once, in order, with the
    entry's time and outcome; no audit-sourced line lacks an entry."""
    entries = read_log(summary.audit_log_path)
    start = next(e.seq for e in entries if e.event == "run_started")
    expected = [e for e in entries if e.seq >= start]
    audit_events = [ev for ev in stream.events if ev.source == "audit"]
    assert [ev.audit_seq for ev in audit_events] == [e.seq for e in expected]
    by_seq = {e.seq: e for e in entries}
    for ev in audit_events:
        e = by_seq[ev.audit_seq]
        assert ev.audit_event == e.event
        assert ev.ts.strftime("%H:%M:%S") == e.ts[11:19]
        if e.event in ("gate_decision", "approval"):
            assert (ev.outcome in ("allowed", "approved")) == bool(e.allowed)
        if e.event == "action_executed":
            assert ev.fields["status"] == e.reason.split(":", 1)[0]
    return entries


def _text(stream):
    return stream.out.getvalue()


def _brief(stream):
    return [ev.text for ev in stream.events if ev.kind == "brief" and ev.source == "console"]


def _kinds(stream):
    """(kind, outcome) of every event but the run brief's own lines."""
    return [(ev.kind, ev.outcome) for ev in stream.events
            if not (ev.kind == "brief" and ev.source == "console")]


def _lines(stream):
    """The stream's text lines without the run brief, which is one plain block."""
    brief = _brief(stream)
    lines = _text(stream).splitlines()
    i = lines.index(brief[0])
    assert lines[i:i + len(brief)] == brief
    return lines[:i] + lines[i + len(brief):]


# --- both planners, in order, matching the audit log ------------------------------------------

def test_fixed_planner_stream_has_every_event_in_order(tmp_path):
    actions = [ToolAction("nmap", IP, {"ports": "22"}), ToolAction("nmap", OUT, {"ports": "80"}),
               ToolAction("nmap", IP, {"ports": "fail"})]
    summary, stream = _fixed(tmp_path, actions, tool=FakeTool(fail_ports="fail"))
    _check_against_audit(summary, stream)
    kinds = _kinds(stream)
    assert kinds == [
        ("run", None), ("plan", None), ("brief", "run_now"),
        ("gate", "allowed"), ("start", "started"), ("done", "executed"),
        ("gate", "denied"),
        # the hostile error text trips the sanitizer: its injection_flag entry is a line too
        ("gate", "allowed"), ("start", "started"), ("flag", "flagged"), ("error", "tool_error"),
        # closing: the HTTP-without-TLS rule changes the port 80 finding, after its audit entry
        ("audit", None), ("merge", "merged"), ("report", None),
    ]
    assert "\x1b" not in _text(stream)
    brief = _brief(stream)
    assert brief[0] == "brief: stream-test, fixed planner; nothing has been sent to the targets yet"
    assert brief[-2] == "3 actions: 2 allowed, 0 need approval, 0 refused, 1 denied at the gate"
    lines = _lines(stream)
    assert all(LINE.match(ln) for ln in lines), lines
    assert f"run      {summary.run_id} engagement=stream-test planner=fixed" in lines[0]
    assert "max_rps=50" in lines[0] and "window-end=" in lines[0]
    assert lines[1].endswith("plan     3 nmap + 0 httpx + 0 ffuf + 0 nuclei")
    assert re.search(r"brief    RUN NOW from --run-now: 3 action\(s\), plan sha256 [0-9a-f]{12}$", lines[2])
    assert "[1/3] nmap 203.0.113.5 ports=22 risk=ACTIVE_RECON" in lines[4]
    assert re.search(r"done     \[1/3\] nmap ok \d+s findings: info=1$", lines[5])
    assert f"[2/3] DENIED nmap {OUT}:" in lines[6]
    assert re.search(r"error    \[3/3\] nmap timeout \d+s$", lines[10])
    assert re.search(r"audit    finding_adjusted Open 80/tcp - FakeHTTP 1\.0 \([0-9a-f]{16}\): info -> info, "
                     r"category service -> misconfiguration by cleartext-http-unchecked-port-80$", lines[11])
    assert lines[12].endswith("merge    1 findings from the tools, reported as 1 (0 merged finding(s), "
                              "finding_merge.json version 3)")
    assert lines[13].endswith(str(summary.report_html_path))


def test_llm_planner_stream_has_every_event_in_order(tmp_path):
    replies = ["not json", _act(ports="22", reason="map ssh"), _act(OUT), _act(OUT), DONE]
    summary, stream = _llm(tmp_path, replies)
    _check_against_audit(summary, stream)
    kinds = _kinds(stream)
    assert kinds == [
        ("run", None), ("planner", None), ("brief", "run_now"),
        ("invalid", "invalid_reply"),
        ("propose", "proposed"), ("gate", "allowed"), ("start", "started"), ("done", "executed"),
        ("propose", "proposed"), ("gate", "denied"),
        ("propose", "proposed"), ("repeat", "repeat_refused"),
        ("planner", "objective_met"),
        ("end", "objective_met"),
        ("audit", None), ("merge", "merged"), ("report", None),
    ]
    text = _text(stream)
    assert "model=local/" in text.splitlines()[0] and "max_iterations=" in text.splitlines()[0]
    assert "propose  step 2 nmap 203.0.113.5 ports=22 - map ssh" in text
    assert "start    step 2 nmap 203.0.113.5 ports=22 risk=ACTIVE_RECON" in text
    assert "planner stopped: objective_met (iterations=5 actions=1" in text


# --- heartbeat and approval prompts ----------------------------------------------------------

def test_heartbeat_fires_while_a_tool_runs(tmp_path):
    stream = ActivityStream(io.StringIO(), heartbeat_s=0.1)
    _fixed(tmp_path, [ToolAction("nmap", IP, {})], tool=FakeTool(sleep=0.55), stream=stream)
    kinds = [ev.kind for ev in stream.events]
    beats = [ev for ev in stream.events if ev.kind == "running"]
    assert len(beats) >= 3
    assert kinds.index("start") < kinds.index("running") < kinds.index("done")
    assert all(ev.text.startswith("[1/1] nmap still running (") for ev in beats)
    assert kinds.count("running") == len(beats) and kinds[-4:] == ["done", "audit", "merge", "report"]


def test_no_line_and_no_heartbeat_while_an_approval_prompt_waits(tmp_path):
    out = io.StringIO()
    stream = ActivityStream(out, heartbeat_s=0.05)
    seen = {}

    class Approver:
        def approve(self, request):
            seen["before"] = out.getvalue()
            time.sleep(0.4)  # the operator thinks
            seen["after"] = out.getvalue()
            return True

    _fixed(tmp_path, [ToolAction("nmap", IP, {"profile": "aggressive", "token": PARAM_SECRET})],
           stream=stream, approver=Approver())
    assert seen["before"] == seen["after"]  # nothing written while the prompt waited
    assert seen["before"].splitlines()[-1].split()[1] == "approve"
    kinds = [(ev.kind, ev.outcome) for ev in stream.events]
    i = kinds.index(("approve", "requested"))
    assert kinds[i + 1] == ("approve", "approved") and ("running", "running") not in kinds[:i + 2]
    assert "waiting for the operator" in seen["before"]


def test_lines_wait_for_the_prompt_and_heartbeats_are_skipped_meanwhile():
    out = io.StringIO()
    stream = ActivityStream(out, heartbeat_s=0.05)
    stream.action_started(iteration=1, tool="nmap", target=IP, parameters={}, scan_ip=None, risk="ACTIVE_RECON")
    with stream.prompting():
        before = out.getvalue()
        stream.plan("plan: held")
        time.sleep(0.3)
        assert out.getvalue() == before  # neither the line nor a heartbeat was written
    assert out.getvalue().splitlines()[-1].endswith("plan     held")  # flushed when the prompt ends
    stream.close()


# --- escaping, truncation, secrets -----------------------------------------------------------

def test_clean_strips_escapes_and_controls_and_truncates():
    assert clean(HOSTILE) == "red gnp.exe tab here"
    assert clean("x" * 500, 20) == "x" * 17 + "..."
    assert clean(None) == ""


def test_model_text_and_secrets_never_reach_the_stream(tmp_path):
    long_reason = HOSTILE + " " + KEY + " " + "y" * 400
    replies = [_act(reason=long_reason, ports="22", token=PARAM_SECRET), DONE]
    summary, stream = _llm(tmp_path, replies)
    text = _text(stream)
    for bad in ("\x1b", "\x9b", "\u202e", "\x00", "\x07", KEY, PARAM_SECRET):
        assert bad not in text, repr(bad)
    [propose] = [ln for ln in text.splitlines() if " propose " in ln]
    assert len(propose) < 300 and propose.endswith("...")
    assert "token=[REDACTED]" in propose


def test_approval_prompt_text_is_cleaned(tmp_path):
    from op06d.approval import ConsoleApprover
    from op06d.tools import ApprovalRequest

    printed = []
    approver = ConsoleApprover(timeout=0.1, input_fn=lambda: "n", print_fn=printed.append)
    approver.approve(ApprovalRequest(1, "nmap", IP, {"ports": HOSTILE}, Risk.INTRUSIVE, HOSTILE + KEY))
    assert not any(c in printed[0] for c in ("\x1b", "\x9b", "\u202e", "\x00"))
    assert KEY not in printed[0]


# --- colour -------------------------------------------------------------------------------------

class TTY(io.StringIO):
    def isatty(self):
        return True


def test_colour_only_on_a_terminal_without_no_color():
    assert ActivityStream(io.StringIO(), environ={}).colour is False
    assert ActivityStream(TTY(), environ={}).colour is True
    assert ActivityStream(TTY(), environ={"NO_COLOR": "1"}).colour is False
    assert ActivityStream(TTY(), environ={}, mode="jsonl").colour is False


def test_colour_codes_only_wrap_the_kind(tmp_path):
    stream = ActivityStream(TTY(), environ={})
    _fixed(tmp_path, [ToolAction("nmap", IP, {})], stream=stream)
    gate = next(ln for ln in _lines(stream) if "gate" in ln)
    assert "\x1b[1;94mgate    \x1b[0m" in gate and gate.count("\x1b[") == 2
    piped = ActivityStream(io.StringIO(), environ={})
    (tmp_path / "p").mkdir()
    _fixed(tmp_path / "p", [ToolAction("nmap", IP, {})], stream=piped)
    assert "\x1b" not in _text(piped)


BLUE, YELLOW, GREEN, CYAN, MAGENTA, RED, DIM = "1;94", "1;93", "1;92", "1;96", "1;95", "1;91", "2"
T0 = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)


def _entry(seq, event, *, allowed=None, reason=None, parameters=None, tool="nmap", target=repr(IP)):
    return AuditEntry(v=1, seq=seq, ts="2026-01-02T03:04:05.000Z", engagement="e", event=event,
                      target=target, tool=tool, parameters=parameters or {"iteration": 1},
                      allowed=allowed, reason=reason, prev_hash="0" * 64, hash="0" * 64)


def _every_line_type(stream: ActivityStream) -> None:
    """One line of each kind/outcome the stream writes, in a fixed order."""
    audit = [
        _entry(1, "run_started", parameters={"run_id": "r", "planner": "llm"}),
        _entry(2, "address_group", reason="scope: one address"),
        _entry(3, "dns_pinned", parameters={"iteration": 1, "resolved_ips": [IP]}),
        _entry(4, "planner_config", parameters={"provider": "p", "model": "m"}),
        _entry(5, "iteration", reason="planned: recon", parameters={"iteration": 1, "params": {}}),
        _entry(6, "iteration", reason="invalid planner reply: not json"),
        _entry(7, "iteration", reason="repeat of a refused action"),
        _entry(8, "iteration", reason="planner reports objective met"),
        _entry(9, "iteration", reason="model call failed"),
        _entry(10, "gate_decision", allowed=True, reason="allow"),
        _entry(11, "gate_decision", allowed=False, reason="deny: rate cap reached"),
        _entry(12, "gate_decision", allowed=False, reason="deny: out of scope"),
        _entry(13, "approval", allowed=True),
        _entry(14, "approval", allowed=False),
        _entry(15, "injection_flag", reason="instruction-like output"),
        _entry(16, "action_interrupted", reason="SIGINT"),
        _entry(17, "loop_terminated", reason="interrupted"),
        _entry(18, "loop_terminated", reason="done"),
        _entry(19, "run_interrupted", parameters={"signal": "SIGINT"}),
    ]
    for e in audit:
        stream.on_audit(e)
    stream.plan("plan: 1 nmap")
    stream.approval_requested(iteration=1, tool="nmap", target=IP, parameters={}, risk="intrusive", reason="r")
    stream.action_started(iteration=1, tool="nmap", target=IP, parameters={}, scan_ip=IP, risk="active")
    stream.action_recorded(iteration=1, outcome="executed", status="ok", severity_counts={})
    stream.action_started(iteration=2, tool="nmap", target=IP, parameters={}, scan_ip=IP, risk="active")
    stream.action_recorded(iteration=2, outcome="failed", status="timeout", severity_counts={})
    stream._emit(ActivityEvent(T0, "running", "nmap still running", "console", outcome="running", colour="dim"))
    stream.report_written("r.html", "r.pdf")


EXPECTED = [  # (kind, outcome, SGR code or None)
    ("run", None, None), ("scope", None, None), ("dns", None, None), ("planner", None, None),
    ("propose", "proposed", CYAN), ("invalid", "invalid_reply", MAGENTA),
    ("repeat", "repeat_refused", MAGENTA), ("planner", "objective_met", None),
    ("planner", "planner_error", RED), ("gate", "allowed", BLUE), ("gate", "rate_limited", MAGENTA),
    ("gate", "denied", RED), ("approve", "approved", MAGENTA), ("approve", "declined", MAGENTA),
    ("flag", "flagged", MAGENTA), ("stop", "interrupted", RED), ("end", "interrupted", None),
    ("end", "done", None), ("stop", "interrupted", RED), ("plan", None, None),
    ("approve", "requested", MAGENTA), ("start", "started", YELLOW), ("done", "executed", GREEN),
    ("start", "started", YELLOW), ("error", "failed", RED), ("running", "running", DIM),
    ("report", None, None), ("report", None, None),
]


def test_each_line_type_has_its_colour_and_info_lines_have_none():
    stream = ActivityStream(TTY(), environ={}, heartbeat_s=3600, clock=lambda: T0)
    _every_line_type(stream)
    stream.close()
    lines = stream.out.getvalue().splitlines()
    assert [(e.kind, e.outcome) for e in stream.events] == [(k, o) for k, o, _ in EXPECTED]
    for line, (kind, _, code) in zip(lines, EXPECTED):
        if code is None:
            assert "\x1b" not in line, line
        else:
            assert f"  \x1b[{code}m{kind:<8}\x1b[0m " in line and line.count("\x1b[") == 2, line


@pytest.mark.parametrize("stream", [
    ActivityStream(io.StringIO(), environ={}, heartbeat_s=3600, clock=lambda: T0),
    ActivityStream(TTY(), environ={"NO_COLOR": "1"}, heartbeat_s=3600, clock=lambda: T0),
    ActivityStream(TTY(), environ={}, mode="jsonl", heartbeat_s=3600, clock=lambda: T0),
], ids=["pipe", "no_color", "jsonl"])
def test_no_sgr_without_a_terminal_with_no_color_or_in_jsonl(stream):
    _every_line_type(stream)
    stream.close()
    out = stream.out.getvalue()
    assert len(out.splitlines()) == len(EXPECTED) and "\x1b" not in out


@pytest.mark.parametrize("tty,environ,coloured", [
    (True, {}, True), (True, {"NO_COLOR": "1"}, False), (False, {}, False),
])
def test_stop_line_on_stderr_uses_the_stream_colour(monkeypatch, tty, environ, coloured):
    import op06d.interrupt as interrupt

    written = []
    monkeypatch.setattr(interrupt.os, "isatty", lambda fd: tty)
    monkeypatch.setattr(interrupt.os, "write", lambda fd, data: written.append((fd, data.decode())))
    monkeypatch.setattr(interrupt.os, "environ", environ)
    interrupt._say(T0, "SIGINT received")
    [(fd, line)] = written
    assert fd == 2 and line.endswith("03:04:05Z  " + (f"\x1b[{RED}mstop    \x1b[0m" if coloured else "stop    ")
                                     + " SIGINT received\n")
    assert ("\x1b" in line) is coloured


# --- the CLI: default stream, --quiet, --activity jsonl ---------------------------------------

def _cli(tmp_path, monkeypatch, capsys, *extra):
    tools = [FakeTool("nmap"), FakeProbe(), FakePaths(), FakeTool("nuclei")]
    monkeypatch.setattr(cli, "default_tools", lambda eng, **kw: tools)
    rc = main(["run", "--run-now", "--engagement", str(_engagement(tmp_path)), "--out", str(tmp_path / "o"),
               "--non-interactive", *extra])
    return rc, capsys.readouterr().out.splitlines()


SUMMARY_START = re.compile(r"^run_id: [0-9a-f-]{36}$")


BRIEF_FIRST = "brief: stream-test, fixed planner; nothing has been sent to the targets yet"
BRIEF_LAST = ("RUN NOW runs these actions in this order; each is decided again when it runs, with the "
              "rate cap, and the approvals listed are asked for.")


def _without_brief(lines):
    """The lines without the run brief, asserted to be one plain block."""
    start, end = lines.index(BRIEF_FIRST), lines.index(BRIEF_LAST)
    assert start < end and "4 actions: 4 allowed, 0 need approval, 0 refused, 0 denied at the gate" in lines[start:end]
    return lines[:start] + lines[end + 1:]


def test_quiet_prints_only_the_startup_lines_the_brief_and_the_summary(tmp_path, monkeypatch, capsys):
    rc, lines = _cli(tmp_path, monkeypatch, capsys, "--quiet")
    assert rc == 0
    assert lines[2] == BRIEF_FIRST
    lines = _without_brief(lines)
    assert SUMMARY_START.match(lines[0]) and lines[1] == "plan: 1 nmap + 1 httpx + 1 ffuf + 1 nuclei"
    assert lines[2] == "brief: RUN NOW from --run-now"
    assert lines[3] == lines[0] and lines[4] == "status: completed"
    assert lines[5] == "actions: executed=4 denied=0 declined=0 tool_errors=0"
    assert lines[-1].startswith("audit log:") and not any(LINE.match(ln) for ln in lines)


def test_default_run_streams_then_prints_the_same_summary(tmp_path, monkeypatch, capsys):
    rc, lines = _cli(tmp_path, monkeypatch, capsys)
    assert rc == 0
    lines = _without_brief(lines)
    first_summary = next(i for i, ln in enumerate(lines) if SUMMARY_START.match(ln))
    stream, summary = lines[:first_summary], lines[first_summary:]
    assert stream and all(LINE.match(ln) for ln in stream)
    assert stream[0].split()[1] == "run" and stream[-1].split()[1] == "report"
    assert [ln.split()[1] for ln in stream[:3]] == ["run", "plan", "brief"]
    assert summary[1] == "status: completed" and summary[-1].startswith("audit log:")


def test_jsonl_prints_one_json_object_per_event(tmp_path, monkeypatch, capsys):
    rc, lines = _cli(tmp_path, monkeypatch, capsys, "--activity", "jsonl")
    assert rc == 0
    first_summary = next(i for i, ln in enumerate(lines) if SUMMARY_START.match(ln))
    every = [json.loads(ln) for ln in lines[:first_summary]]
    brief = [e for e in every if e["kind"] == "brief" and e["source"] == "console"]
    assert brief[0]["text"] == BRIEF_FIRST and brief[-1]["text"] == BRIEF_LAST
    assert [e["line_no"] for e in brief] == list(range(1, len(brief) + 1))
    events = [e for e in every if e not in brief]
    assert [e["kind"] for e in events] == ["run", "plan", "brief", "gate", "start", "done", "gate", "start",
                                           "done", "gate", "start", "done", "gate", "start", "done", "audit",
                                           "merge", "report"]
    # httpx's start line names the ports it was given (nmap found 80 open), not "defaults"
    assert events[7]["tool"] == "httpx" and events[7]["text"].endswith(" open_tcp_ports=80 risk=ACTIVE_RECON")
    # ffuf's names the HTTP(S) services it was given (httpx confirmed http on 80)
    assert events[10]["tool"] == "ffuf" and events[10]["text"].endswith(
        " http_services=http://203.0.113.5:80 risk=ACTIVE_RECON")
    assert events[2]["outcome"] == "run_now" and events[2]["answered_by"] == "--run-now"
    for e in events:
        assert {"ts", "kind", "source", "audit_seq", "audit_event", "outcome", "text"} <= set(e)
        assert (e["source"] == "audit") == (e["audit_seq"] is not None)
    seqs = [e["audit_seq"] for e in events if e["audit_seq"] is not None]
    assert seqs == sorted(seqs)
    assert events[5]["severity_counts"] == {"info": 1}
    adjusted = events[-3]
    assert adjusted["audit_event"] == "finding_adjusted" and len(adjusted["finding_id"]) == 16


# --- an interrupted run ------------------------------------------------------------------------

def test_interrupted_run_stream_shows_the_stop_and_the_close(tmp_path, capfd):
    tool = FakeTool(signal_on_call=2)
    actions = [ToolAction("nmap", IP, {"ports": p}) for p in ("22", "80", "443")]
    summary, stream = _fixed(tmp_path, actions, tool=tool)
    assert summary.status == "interrupted"
    _check_against_audit(summary, stream)
    kinds = [(ev.kind, ev.outcome) for ev in stream.events]
    assert kinds[-7:] == [("gate", "allowed"), ("start", "started"), ("stop", "interrupted"),
                          ("stop", "interrupted"), ("audit", None), ("merge", "merged"), ("report", None)]
    text = _text(stream)
    assert "stop     [2/3] nmap 203.0.113.5: stopped by SIGINT while running; partial output discarded" in text
    assert "run stopped by SIGINT; closing it as interrupted; stopped: nmap 203.0.113.5; not run: 1" in text
    err = capfd.readouterr().err
    assert re.search(r"\d\d:\d\d:\d\dZ  stop     SIGINT received: stopping the run", err)


def test_a_failing_output_never_fails_the_run(tmp_path):
    class Broken(io.StringIO):
        def write(self, s):
            raise OSError("console gone")

    summary, _ = _fixed(tmp_path, [ToolAction("nmap", IP, {})], stream=ActivityStream(Broken()))
    assert summary.status == "completed" and summary.executed == 1
