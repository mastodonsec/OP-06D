# SPDX-License-Identifier: AGPL-3.0-or-later
"""The run brief: ``op06d run`` prints the preview, then asks EXIT / RUN NOW
before the first action. Fake resolvers, tools whose run() fails the test where
nothing may run, a scripted model; the prompt's input is injected."""

from __future__ import annotations

import hashlib
import io
import json
import re
import signal
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

import op06d.cli as cli
from op06d.activity import ActivityStream
from op06d.audit import read_log, verify_log
from op06d.cli import EXIT_CODE_EXITED, ask_run_now, main, preflight_engagement, run_engagement
from op06d.evidence import EvidenceStore
from op06d.llm import LLMSettings
from op06d.preflight import render_preflight
from op06d.redaction import clear_registered_secrets
from op06d.report import build_report
from op06d.toolchain import TOOLCHAIN_ENV
from op06d.tools import Risk, ToolOutput

LAB = Path(__file__).resolve().parents[1] / "lab" / "engagement-juice-shop.yaml"
PINS = {"juice-shop.lab": ["172.31.77.10"], "dvwa.lab": ["172.31.77.11"]}
DONE = json.dumps({"type": "done", "summary": "finished"})


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.delenv(TOOLCHAIN_ENV, raising=False)
    clear_registered_secrets()
    yield
    clear_registered_secrets()


class NeverRun:
    risk = Risk.ACTIVE_RECON
    destructive = False
    allowed_parameters = frozenset({"profile", "ports", "scripts"})

    def __init__(self, name):
        self.name, self.description = name, f"never-run {name}"

    def run(self, target, parameters, *, hostname=None, deadline=None):
        pytest.fail(f"{self.name}.run was called before RUN NOW")


class Recording(NeverRun):
    def __init__(self, name, calls):
        super().__init__(name)
        self.calls = calls

    def run(self, target, parameters, *, hostname=None, deadline=None):
        self.calls.append((self.name, target, dict(parameters)))
        return ToolOutput({"hosts": [], "target": target}, raw="raw", status="ok")


class RecordingScan(Recording):
    """nmap: reports port 80 open on the address it scanned."""

    def __init__(self, calls):
        super().__init__("nmap", calls)

    @staticmethod
    def open_tcp_ports(findings):
        return {findings["target"]: [80]}


class NeverRunProbe(NeverRun):
    """httpx as the toolbox sees it: no parameters, ports from the run."""

    allowed_parameters = frozenset()
    open_ports_from_run = "probe the open TCP ports nmap found for this address in this run"

    def __init__(self):
        super().__init__("httpx")


class RecordingProbe(NeverRunProbe):
    def __init__(self, calls):
        super().__init__()
        self.calls = calls

    def run(self, target, parameters, *, hostname=None, deadline=None, open_ports=()):
        self.calls.append((self.name, target, dict(parameters)))
        return ToolOutput({"target": target, "results": [{"answered": True, "scheme": "http", "port": p}
                                                         for p in open_ports]}, raw="raw", status="ok")

    @staticmethod
    def http_services(findings):
        return {findings["target"]: [(r["scheme"], r["port"]) for r in findings["results"]]}


class NeverRunPaths(NeverRun):
    """ffuf as the toolbox sees it: no parameters, HTTP(S) services from the run."""

    allowed_parameters = frozenset()
    http_services_from_run = "discover GET paths on the HTTP(S) services httpx confirmed for this target in this run"

    def __init__(self):
        super().__init__("ffuf")


class RecordingPaths(NeverRunPaths):
    def __init__(self, calls):
        super().__init__()
        self.calls = calls

    def run(self, target, parameters, *, hostname=None, deadline=None, http_services=()):
        self.calls.append((self.name, target, dict(parameters)))
        return ToolOutput({"services": []}, raw="raw", status="ok")


def _recording(calls):
    return [RecordingScan(calls), RecordingProbe(calls), RecordingPaths(calls), Recording("nuclei", calls)]


class NoModel:
    last_usage = None

    def complete(self, system, messages):
        pytest.fail("the model was called before RUN NOW")


class ScriptLLM:
    last_usage = None

    def __init__(self, replies):
        self.replies, self.calls = list(replies), 0

    def complete(self, system, messages):
        self.calls += 1
        return self.replies.pop(0)


def _resolver(host):
    return PINS[host]


def _lab(tmp_path):
    data = yaml.safe_load(LAB.read_text(encoding="utf-8"))
    now = datetime.now(timezone.utc)
    data["authorization"]["window"] = [(now - timedelta(minutes=5)).isoformat(),
                                       (now + timedelta(hours=4)).isoformat()]
    path = tmp_path / "engagement.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def _never():
    return [NeverRun("nmap"), NeverRunProbe(), NeverRunPaths(), NeverRun("nuclei")]


def _run(tmp_path, *, tools=None, tty=True, answer=None, prompts=None, lines=None, **kw):
    """A fixed-planner run of the lab engagement; ``answer`` is the prompt's input: an
    exception to raise, a function to call, or the line(s) typed, then Enter."""
    typed = iter([answer] if isinstance(answer, str) else answer if isinstance(answer, list) else [])

    def read():
        if isinstance(answer, BaseException):
            raise answer
        if callable(answer):
            return answer()
        return next(typed, "")

    return run_engagement(
        _lab(tmp_path), tmp_path / "out", tools=tools or _never(), resolver=_resolver,
        stdin_isatty=tty, stdout_isatty=tty, brief_input=read,
        brief_prompt=(prompts.append if prompts is not None else lambda text: None),
        notice=(lines.append if lines is not None else lambda line: None), **kw,
    )


def _brief_entry(summary):
    [entry] = [e for e in read_log(summary.audit_log_path) if e.event == "run_brief"]
    return entry


def _assert_exited(summary, answer, source="prompt"):
    assert summary.status == "exited"
    assert (summary.executed, summary.denied, summary.declined, summary.tool_errors) == (0, 0, 0, 0)
    entries = read_log(summary.audit_log_path)
    assert not [e for e in entries if e.event in ("gate_decision", "approval", "action_executed")]
    entry = _brief_entry(summary)
    assert entry.allowed is False and entry.tool == "operator"
    assert entry.parameters["decision"] == "exit"
    assert entry.parameters["source"] == source and entry.parameters["answer"] == answer
    assert entry.reason.startswith("EXIT: ") and "; nothing was run" in entry.reason
    read = entry.parameters.get("answer_read")
    if read is None:
        assert entry.reason.endswith("; nothing was run")
    else:
        assert entry.reason.endswith(f"; nothing was run (answer: {json.dumps(read)})")
    assert summary.brief == entry.parameters
    verify_log(summary.audit_log_path)
    with EvidenceStore.open(summary.evidence_db_path) as store:
        run = store.reconstruct_run(summary.run_id)
    assert run.run.status == "exited" and run.actions == []
    assert run.interruption["brief"] == "exit" and len(run.interruption["not_run"]) == 8
    report = build_report(run)
    kinds = [i.kind for i in report.limitations.issues]
    assert kinds.count("run_exited") == 1 and kinds.count("planned_action_not_run") == 8
    html = summary.report_html_path.read_text(encoding="utf-8")
    assert "This run was not started" in html
    return entry


# --- EXIT is the default ------------------------------------------------------------------

@pytest.mark.parametrize("typed, answer", [
    ("exit", "exit"), (" EXIT ", "exit"), ("", "empty"), ("  ", "empty"),
])
def test_exit_or_enter_exits_and_nothing_runs(tmp_path, typed, answer):
    prompts: list[str] = []
    summary = _run(tmp_path, answer=typed, prompts=prompts)
    entry = _assert_exited(summary, answer)
    assert entry.parameters["answer_read"] == typed.strip()
    assert entry.parameters["reasks"] == 0 and entry.parameters["typed_ahead_discarded"] is None
    assert len(prompts) == 1 and prompts[0].startswith("EXIT / RUN NOW? Type run and press Enter to RUN NOW. "
                                                       "exit, Enter, or no answer within 120s EXITs")
    assert prompts[0].endswith("[EXIT]: ")


@pytest.mark.parametrize("typed", ["yes", "y", "run now", "RUN NOW", "runn", "go"])
def test_any_other_answer_is_asked_again_and_enter_then_exits(tmp_path, typed):
    prompts: list[str] = []
    summary = _run(tmp_path, answer=[typed, ""], prompts=prompts)
    entry = _assert_exited(summary, "empty")
    assert entry.parameters["reasks"] == 1 and entry.parameters["answer_read"] == ""
    assert prompts[1].startswith("not accepted (answer: ") and prompts[1].endswith(
        "; type run to RUN NOW or exit (Enter EXITs). [EXIT]: ")


def test_garbage_then_run_runs_only_after_the_re_ask(tmp_path):
    calls: list = []
    prompts: list[str] = []
    summary = _run(tmp_path, tools=_recording(calls), answer=["runing now", "run"], prompts=prompts)
    assert summary.status == "completed" and len(calls) == 8 and len(prompts) == 2
    entry = _brief_entry(summary)
    assert entry.parameters["answer"] == "run" and entry.parameters["reasks"] == 1


def test_garbage_until_the_timeout_exits(tmp_path):
    summary = _run(tmp_path, answer=lambda: time.sleep(0.05) or "maybe", approval_timeout=0.5)
    entry = _assert_exited(summary, "timeout")
    assert entry.parameters["reasks"] >= 1


def test_eof_exits(tmp_path):
    _assert_exited(_run(tmp_path, answer=EOFError()), "eof")


def test_no_answer_within_the_timeout_exits(tmp_path):
    release = threading.Event()
    try:
        summary = _run(tmp_path, answer=lambda: release.wait(10) and "run", approval_timeout=0.3)
    finally:
        release.set()
    entry = _assert_exited(summary, "timeout")
    assert "no answer within" in entry.reason


def test_no_terminal_exits_without_asking_and_says_how_to_run_unattended(tmp_path):
    prompts: list[str] = []
    lines: list[str] = []
    summary = _run(tmp_path, tty=False, answer=lambda: pytest.fail("asked without a terminal"),
                   prompts=prompts, lines=lines)
    _assert_exited(summary, "-", source="no terminal")
    assert prompts == []
    assert ("nothing was run: EXIT / RUN NOW needs a terminal on stdin and stdout; add --run-now to run "
            "unattended") in lines
    assert lines[-1] == ("brief: EXIT: there was no terminal to answer and --run-now was not given; "
                         "nothing was run")


@pytest.mark.parametrize("stdin_tty, stdout_tty", [(True, False), (False, True)])
def test_one_side_without_a_terminal_is_no_terminal(tmp_path, stdin_tty, stdout_tty):
    summary = run_engagement(_lab(tmp_path), tmp_path / "out", tools=_never(), resolver=_resolver,
                             stdin_isatty=stdin_tty, stdout_isatty=stdout_tty, notice=lambda line: None,
                             brief_input=lambda: pytest.fail("asked without a terminal"))
    _assert_exited(summary, "-", source="no terminal")


def test_non_interactive_still_asks_at_the_brief(tmp_path):
    prompts: list[str] = []
    summary = _run(tmp_path, answer="", prompts=prompts, non_interactive=True)
    _assert_exited(summary, "empty")
    assert len(prompts) == 1


def test_ctrl_c_at_the_prompt_closes_the_run_as_interrupted_and_nothing_runs(tmp_path):
    def press_ctrl_c():
        signal.raise_signal(signal.SIGINT)
        threading.Event().wait(3)
        return "run"

    summary = _run(tmp_path, answer=press_ctrl_c, approval_timeout=30)
    assert summary.status == "interrupted" and summary.interrupted.exit_code == 130
    assert summary.executed == 0
    entries = read_log(summary.audit_log_path)
    assert not [e for e in entries if e.event in ("run_brief", "gate_decision", "action_executed")]
    [stop] = [e for e in entries if e.event == "run_interrupted"]
    assert stop.parameters["signal"] == "SIGINT" and len(stop.parameters["not_run"]) == 8


@pytest.mark.parametrize("typed, run_now", [
    ("rnu\b\b\brun", True), ("EXIT\b\b\b\brun", True), ("ru\x7f\x7frun", True), ("runx\b", True),
    ("run\b", False), ("run\x7f", False), ("run\b\b\b", False), ("run\bx", False),
])
def test_backspace_and_delete_are_applied_before_the_answer_is_read(typed, run_now):
    lines = iter([typed])
    answer = ask_run_now(timeout=5, input_fn=lambda: next(lines, ""), prompt=lambda t: None)
    assert answer.run_now is run_now
    assert answer.answer == ("run" if run_now else "empty")
    assert answer.asked.reasks == (0 if run_now or typed == "run\b\b\b" else 1)


def test_the_answer_as_read_is_said_back_and_recorded(tmp_path):
    lines: list[str] = []
    summary = _run(tmp_path, answer="exiy\bt", lines=lines)
    entry = _assert_exited(summary, "exit")
    assert entry.parameters["answer_read"] == "exit"
    assert lines[-1] == 'brief: EXIT: the operator answered exit; nothing was run (answer: "exit")'
    with EvidenceStore.open(summary.evidence_db_path) as store:
        interruption = store.reconstruct_run(summary.run_id).interruption
    assert interruption["answer_read"] == "exit" and interruption["reasks"] == 0


def test_a_long_or_unprintable_answer_is_clipped_and_cleaned(tmp_path):
    long = "\x1b[31m" + "x" * 100 + "\x07"
    summary = _run(tmp_path, answer=lambda: time.sleep(0.05) or long, approval_timeout=0.3)
    read = _brief_entry(summary).parameters["answer_read"]  # the last answer before the timeout
    assert len(read) == 40 and read.endswith("...") and "" not in read and "" not in read


def test_no_answer_records_none_and_says_nothing_back(tmp_path):
    entry = _assert_exited(_run(tmp_path, answer=EOFError()), "eof")
    assert entry.parameters["answer_read"] is None and "(answer:" not in entry.reason


def test_run_now_says_back_the_answer_in_the_stream_and_the_quiet_line(tmp_path):
    calls: list = []
    lines: list[str] = []
    summary = _run(tmp_path, tools=_recording(calls),
                   answer="rnuRun", lines=lines)
    assert summary.executed == 8
    entry = _brief_entry(summary)
    assert entry.parameters["answer_read"] == "Run" and entry.reason == 'RUN NOW from prompt (answer: "Run")'
    assert lines[-1] == 'brief: RUN NOW from prompt (answer: "Run")'
    stream = ActivityStream(io.StringIO())
    stream.on_audit(entry)
    assert re.search(r'brief +RUN NOW from prompt \(answer: "Run"\): 8 action\(s\), plan sha256 [0-9a-f]{12}$',
                     stream.out.getvalue().strip())


def test_run_now_option_records_no_answer_read(tmp_path):
    summary = _run(tmp_path, tools=_recording([]), run_now=True)
    entry = _brief_entry(summary)
    assert "answer_read" not in entry.parameters and entry.reason == "RUN NOW from --run-now"


def test_a_corrected_answer_at_the_brief_runs_the_plan(tmp_path):
    calls: list = []
    summary = _run(tmp_path, tools=_recording(calls),
                   answer="rnu\b\b\brun")
    assert summary.status == "completed" and len(calls) == 8
    assert _brief_entry(summary).parameters["answer"] == "run"


def test_ask_run_now_accepts_only_run():
    assert ask_run_now(timeout=5, input_fn=lambda: " Run ", prompt=lambda t: None).run_now
    for typed in ("", "exit", "y", "yes", "go", "run it"):
        lines = iter([typed])
        assert not ask_run_now(timeout=5, input_fn=lambda: next(lines, ""), prompt=lambda t: None).run_now


# --- RUN NOW ----------------------------------------------------------------------------------

def test_run_at_the_prompt_runs_the_plan_and_the_audit_says_so(tmp_path):
    calls: list = []
    summary = _run(tmp_path, tools=_recording(calls), answer="run")
    assert summary.status == "completed" and summary.executed == 8 and len(calls) == 8
    entry = _brief_entry(summary)
    assert entry.allowed is True and entry.parameters["decision"] == "run_now"
    assert entry.parameters["source"] == "prompt" and entry.parameters["answer"] == "run"
    kinds = [e.event for e in read_log(summary.audit_log_path)]
    assert kinds.index("address_group") < kinds.index("run_brief") < kinds.index("gate_decision")


def test_run_now_option_prints_the_brief_and_runs_without_asking(tmp_path):
    calls: list = []
    lines: list[str] = []
    summary = _run(tmp_path, tools=_recording(calls), tty=False,
                   answer=lambda: pytest.fail("asked despite --run-now"), lines=lines, run_now=True)
    assert summary.status == "completed" and summary.executed == 8
    assert "brief: rc-lab-juice-shop-2026-12, fixed planner; nothing has been sent to the targets yet" in lines
    assert lines[-1] == "brief: RUN NOW from --run-now"
    entry = _brief_entry(summary)
    assert entry.parameters["source"] == "--run-now" and entry.parameters["answer"] == "-"


def test_the_previewed_plan_is_the_executed_plan_for_the_lab_engagement(tmp_path):
    calls: list = []
    summary = _run(tmp_path, tools=_recording(calls), answer="run")
    params = _brief_entry(summary).parameters
    plan = params["plan"]
    assert params["actions"] == len(plan) == 8
    digest = hashlib.sha256(json.dumps(plan, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    assert params["plan_sha256"] == digest
    # Same actions, order, pinned addresses and parameters as the tools were called with.
    assert [(p["tool"], p["scan_addresses"][0], p["parameters"]) for p in plan] == calls
    assert [(p["tool"], p["target"]) for p in plan] == [
        ("nmap", "juice-shop.lab"), ("httpx", "juice-shop.lab"), ("ffuf", "juice-shop.lab"),
        ("nuclei", "juice-shop.lab"),
        ("nmap", "dvwa.lab"), ("httpx", "dvwa.lab"), ("ffuf", "dvwa.lab"), ("nuclei", "dvwa.lab")]
    assert all(p["decision"] == "allowed" for p in plan)
    with EvidenceStore.open(summary.evidence_db_path) as store:
        actions = store.reconstruct_run(summary.run_id).actions
    assert [(a.tool, a.target, a.scanned_ip) for a in actions] == [
        (p["tool"], p["target"], p["scan_addresses"][0]) for p in plan]
    # And op06d plan shows the same actions.
    (tmp_path / "p").mkdir()
    pre = preflight_engagement(_lab(tmp_path / "p"), tools=_never(), resolver=_resolver)
    assert [(a.tool, a.target, list(a.scan_addresses), a.parameters) for a in pre.actions] == [
        (p["tool"], p["target"], p["scan_addresses"], p["parameters"]) for p in plan]


def test_the_brief_is_the_plan_preview_with_its_own_first_and_last_lines(tmp_path):
    lines: list[str] = []
    _run(tmp_path, answer="", lines=lines)
    start = next(i for i, ln in enumerate(lines) if ln.startswith("brief: rc-lab"))
    end = next(i for i, ln in enumerate(lines) if ln.startswith("RUN NOW runs these actions"))
    brief = lines[start:end + 1]
    plan = render_preflight(preflight_engagement(tmp_path / "engagement.yaml", tools=_never(),
                                                 resolver=_resolver))
    assert plan[0].startswith("preflight: rc-lab-juice-shop-2026-12, fixed planner")
    assert brief[1].startswith("window: open, closes in ") and plan[1].startswith("window: open, closes in ")
    assert brief[2:-1] == plan[2:-1]  # intensity, dns, scope, plan, the 8 actions, the totals
    assert brief[-1] == ("RUN NOW runs these actions in this order; each is decided again when it runs, "
                         "with the rate cap, and the approvals listed are asked for.")
    assert lines[:start][0].startswith("run_id: ") and lines[start - 1] == "plan: 2 nmap + 2 httpx + 2 ffuf + 2 nuclei"


# --- the LLM planner --------------------------------------------------------------------------

def _llm_run(tmp_path, llm, answer):
    return run_engagement(
        _lab(tmp_path), tmp_path / "out", tools=_never(), resolver=_resolver, planner_mode="llm",
        llm_settings=LLMSettings("local"), llm=llm, stdin_isatty=True, stdout_isatty=True,
        brief_input=lambda: answer, brief_prompt=lambda text: None, notice=lambda line: None,
    )


def test_llm_exit_never_calls_the_model(tmp_path):
    summary = _llm_run(tmp_path, NoModel(), "")
    assert summary.status == "exited" and summary.termination is None
    entry = _brief_entry(summary)
    assert entry.parameters["decision"] == "exit" and entry.parameters["actions"] is None
    assert entry.parameters["llm"]["provider"] == "local"
    kinds = [e.event for e in read_log(summary.audit_log_path)]
    assert "iteration" not in kinds and kinds.index("planner_config") < kinds.index("run_brief")


def test_llm_run_now_starts_the_loop(tmp_path):
    llm = ScriptLLM([DONE])
    summary = _llm_run(tmp_path, llm, "run")
    assert summary.status == "completed" and llm.calls == 1 and summary.termination == "objective_met"
    assert _brief_entry(summary).parameters["source"] == "prompt"


# --- output modes and the CLI -----------------------------------------------------------------

def test_jsonl_keeps_stdout_json_and_sends_the_prompt_to_stderr(tmp_path, capsys):
    out = io.StringIO()
    stream = ActivityStream(out, mode="jsonl")
    calls: list = []
    summary = run_engagement(
        _lab(tmp_path), tmp_path / "out", tools=_recording(calls),
        resolver=_resolver, stdin_isatty=True, stdout_isatty=True, brief_input=lambda: "run", activity=stream,
    )
    stream.close()
    assert summary.executed == 8
    events = [json.loads(ln) for ln in out.getvalue().splitlines()]  # every line is one JSON object
    brief = [e for e in events if e["kind"] == "brief" and e["source"] == "console"]
    assert brief[0]["text"].startswith("brief: rc-lab-juice-shop-2026-12") and len(brief) >= 9
    [answer] = [e for e in events if e["kind"] == "brief" and e["source"] == "audit"]
    assert answer["audit_event"] == "run_brief" and answer["outcome"] == "run_now"
    assert answer["answered_by"] == "prompt" and answer["actions"] == 8
    err = capsys.readouterr()
    assert "EXIT / RUN NOW?" in err.err and "EXIT / RUN NOW?" not in err.out


def _cli_lab(tmp_path, monkeypatch, *extra):
    monkeypatch.setattr(cli, "default_tools", lambda eng, **kw: _never())
    monkeypatch.setattr(cli, "system_resolver", _resolver)
    return main(["run", "--engagement", str(_lab(tmp_path)), "--out", str(tmp_path / "o"), *extra])


def test_cli_without_a_terminal_prints_the_brief_and_exits_3(tmp_path, monkeypatch, capsys):
    rc = _cli_lab(tmp_path, monkeypatch, "--quiet")
    out = capsys.readouterr().out.splitlines()
    assert rc == EXIT_CODE_EXITED == 3
    assert "brief: rc-lab-juice-shop-2026-12, fixed planner; nothing has been sent to the targets yet" in out
    assert "8 actions: 8 allowed, 0 need approval, 0 refused, 0 denied at the gate" in out
    assert "status: exited (EXIT at the run brief; nothing was run)" in out
    assert "actions: executed=0 denied=0 declined=0 tool_errors=0" in out
    assert main(["runs", "--db", str(tmp_path / "o" / "evidence.db")]) == 0
    assert "status=exited  executed=0" in capsys.readouterr().out


def test_cli_jsonl_without_a_terminal_is_all_json_until_the_summary(tmp_path, monkeypatch, capsys):
    rc = _cli_lab(tmp_path, monkeypatch, "--activity", "jsonl")
    lines = capsys.readouterr().out.splitlines()
    assert rc == 3
    first_summary = next(i for i, ln in enumerate(lines) if ln.startswith("run_id: "))
    events = [json.loads(ln) for ln in lines[:first_summary]]
    texts = [e["text"] for e in events if e["kind"] == "brief" and e["source"] == "console"]
    assert texts[-1].startswith("nothing was run: EXIT / RUN NOW needs a terminal")
    [answer] = [e for e in events if e.get("audit_event") == "run_brief"]
    assert answer["outcome"] == "exit" and answer["answered_by"] == "no terminal"


def test_cli_run_now_option_is_separate_from_non_interactive(tmp_path, monkeypatch, capsys):
    calls: list = []
    monkeypatch.setattr(cli, "default_tools", lambda eng, **kw: _recording(calls))
    monkeypatch.setattr(cli, "system_resolver", _resolver)
    rc = main(["run", "--run-now", "--quiet", "--engagement", str(_lab(tmp_path)), "--out", str(tmp_path / "o")])
    out = capsys.readouterr().out.splitlines()
    assert rc == 0 and len(calls) == 8
    assert "brief: RUN NOW from --run-now" in out and "status: completed" in out
    args = cli.build_parser().parse_args(["run", "--engagement", "e", "--out", "o"])
    assert args.run_now is False and args.non_interactive is False


@pytest.mark.parametrize("tty, brief_input, enabled", [
    (True, None, True), (False, None, False), (True, lambda: "run", False),
])
def test_line_editing_is_enabled_only_for_a_real_terminal_prompt(tmp_path, monkeypatch, tty, brief_input, enabled):
    calls: list = []
    monkeypatch.setattr(cli, "enable_line_editing", lambda: calls.append(True) or True)
    run_engagement(_lab(tmp_path), tmp_path / "out", tools=_recording([]),
                   resolver=_resolver, stdin_isatty=tty, stdout_isatty=tty, brief_input=brief_input,
                   brief_prompt=lambda text: None, notice=lambda line: None, run_now=True)
    assert bool(calls) is enabled
