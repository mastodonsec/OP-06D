# SPDX-License-Identifier: AGPL-3.0-or-later
"""A nuclei run that exits non-zero: the report and the planner get a plain
sentence (never nuclei's stats JSON). nuclei's stderr travels only in the
wrapper's raw output, which the planner never sees, and is kept with the issue
in the evidence store."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

from op06d.audit import AuditLog
from op06d.engagement import load_engagement
from op06d.evidence import EvidenceStore
from op06d.gate import ALLOWED, Gate, GateDecision
from op06d.normalize import normalize_execution_result
from op06d.orchestrator import Orchestrator
from op06d.nuclei_tool import MAX_FAILED_STDERR_CHARS, NucleiTool
from op06d.report import build_report, render_markdown
from op06d.report_render import render_html
from op06d.sanitize import sanitize_tool_output
from op06d.severity_mapping import load_severity_mapping
from op06d.tools import ExecutionResult, GatedToolbox, Outcome, ProcessResult, Risk, ToolAction

ENG = load_engagement(Path(__file__).parent.parent / "examples" / "engagement.yaml")
HOST, IP = "app.acme.com", "203.0.113.5"
TAIL = "No results from this action should be relied on."

# nuclei 3.11.1 with a selection that matches no template: exit 1, stats say "n/a".
ZERO_MATCH = "\n".join([
    '{"duration":"0:00:00","errors":"0","hosts":"1","matched":"0","percent":"0","requests":"0",'
    '"rps":"0","startedAt":"2026-12-05T05:00:00Z","templates":"n/a","total":"0"}',
    '{"duration":"0:00:01","errors":"0","hosts":"1","matched":"0","percent":"0","requests":"0",'
    '"rps":"0","startedAt":"2026-12-05T05:00:00Z","templates":"n/a","total":"0"}',
])
FATAL = ("\x1b[34m[INF]\x1b[0m Current nuclei version: v3.11.1\n"
         "\x1b[31m[FTL]\x1b[0m Could not create runner: could not load templates. "
         'See the log for more {"templates":"n/a"}\n')
UNKNOWN = "panic: something nuclei did not say in words\ngoroutine 1 [running]:\n"


class Runner:
    def __init__(self, stderr: str, returncode: int = 1):
        self.stderr, self.returncode = stderr, returncode

    def __call__(self, argv, timeout, *, env=None):
        return ProcessResult(self.returncode, b"", self.stderr.encode())


def _run(stderr: str, hostname: str | None = HOST):
    tool = NucleiTool(20, runner=Runner(stderr), which=lambda n: "/usr/bin/nuclei",
                      isdir=lambda p: True, template_dir="/opt/nuclei-templates")
    return tool.run(IP, {"tags": ["tech"], "severity": ["critical"]}, hostname=hostname)


def _result(out) -> ExecutionResult:
    return ExecutionResult(ToolAction("nuclei", HOST, {"tags": ["tech"], "severity": ["critical"]}),
                           Outcome.TOOL_ERROR, GateDecision(HOST, True, "ok", ALLOWED, (IP,)), True,
                           out.raw, sanitize_tool_output(out.findings, tool="nuclei", target=HOST, audit=None),
                           out.status, True, out.findings, Risk.ACTIVE_RECON)


def _stored(tmp_path, out):
    result = _result(out)
    with EvidenceStore.open(tmp_path / "evidence.db") as store:
        run_id = store.start_run(ENG, tool_versions={"nuclei": "v3.11.1"})
        action_id = store.record_action(run_id, result, iteration=1)
        store.record_findings(run_id, action_id, normalize_execution_result(
            result, engagement=ENG.engagement, severity_mapping=load_severity_mapping()))
        store.finish_run(run_id, status="completed")
        return store.reconstruct_run(run_id)


def _message(out) -> str:
    assert out.status == "nuclei_failed" and out.findings["error"]["code"] == "nuclei_failed"
    return out.findings["error"]["message"]


# --- the sentence -------------------------------------------------------------------------

def test_a_selection_matching_no_template_says_so_without_json():
    message = _message(_run(ZERO_MATCH))
    assert message == (f"nuclei on {HOST} ({IP}) exited with code 1: no templates matched the "
                       f"selected tags/severity/template ids. {TAIL}")
    assert "{" not in message and "templates\":" not in message


def test_nuclei_3_11_1_on_a_selection_matching_no_template_gives_its_own_fatal_line():
    # stderr as nuclei 3.11.1 printed it in the lab for tags [tech], severity [critical]
    stderr = ('{"duration":"0:00:00","errors":"0","hosts":"1","matched":"0","percent":"9223372036854775808",'
              '"requests":"0","rps":"9223372036854775808","startedAt":"0001-01-01T00:00:00Z",'
              '"templates":"n/a","total":"0"}\n[FTL] Could not run nuclei: no templates provided for scan\n')
    message = _message(_run(stderr))
    assert message == (f"nuclei on {HOST} ({IP}) exited with code 1: Could not run nuclei: no templates "
                       f"provided for scan. {TAIL}")


def test_a_fatal_line_is_the_cause_without_colour_codes_or_json():
    message = _message(_run(FATAL))
    assert message == f"nuclei on {HOST} ({IP}) exited with code 1: Could not create runner: could not load templates. {TAIL}"
    assert "\x1b" not in message and "{" not in message and "[FTL]" not in message


def test_an_err_line_is_used_when_there_is_no_fatal_line():
    message = _message(_run("[INF] starting\n[ERR] Could not resolve host: lookup failed\n" + ZERO_MATCH))
    assert ": Could not resolve host: lookup failed. " in message


def test_an_unknown_failure_says_the_details_are_in_the_evidence():
    message = _message(_run(UNKNOWN))
    assert message == (f"nuclei on {HOST} ({IP}) exited with code 1: nuclei reported an error "
                       f"(details are kept in the evidence). {TAIL}")


def test_without_a_hostname_the_target_is_named_alone():
    assert _message(_run(UNKNOWN, hostname=None)).startswith(f"nuclei on {IP} exited with code 1: ")


# --- stderr is kept -----------------------------------------------------------------------

def test_the_full_stderr_is_kept_in_the_raw_output_and_the_evidence_store(tmp_path):
    out = _run(ZERO_MATCH)
    assert out.raw == {"stdout": "", "stderr": ZERO_MATCH}
    assert "stderr" not in out.findings["error"]
    run = _stored(tmp_path, out)
    [issue] = [i for i in run.issues if i.kind == "nuclei_failed"]
    assert issue.detail == _message(out)
    assert issue.raw["stderr"] == ZERO_MATCH


def test_a_long_stderr_is_clipped():
    stderr = _run("x" * (MAX_FAILED_STDERR_CHARS * 2)).raw["stderr"]
    assert stderr.startswith("x" * MAX_FAILED_STDERR_CHARS) and len(stderr) < MAX_FAILED_STDERR_CHARS * 2


# --- the report -----------------------------------------------------------------------------

def test_limitations_shows_the_sentence_and_no_stats_json(tmp_path):
    report = build_report(_stored(tmp_path, _run(ZERO_MATCH)))
    markdown, html = render_markdown(report), render_html(report)
    line = (f"- **nuclei_failed:** nuclei on {HOST} ({IP}) exited with code 1: no templates matched the "
            f"selected tags/severity/template ids. {TAIL}")
    assert line in markdown
    assert "no templates matched the selected tags/severity/template ids" in html
    for text in (markdown, html):
        assert '"templates"' not in text and "&quot;templates&quot;" not in text and "startedAt" not in text


def test_the_executive_summary_gap_wording_is_unchanged(tmp_path):
    report = build_report(_stored(tmp_path, _run(ZERO_MATCH)))
    assert (f"template checks (nuclei) did not complete for {HOST} (nuclei exited with an error)"
            in report.executive_summary.headline)


def test_an_old_store_renders_its_message_as_stored(tmp_path):
    old = {"status": "error", "error": {"code": "nuclei_failed",
                                        "message": "nuclei exited with 1: [FTL] could not run"}}

    class Out:
        findings, raw, status = old, "", "nuclei_failed"

    report = build_report(_stored(tmp_path, Out()))
    assert "- **nuclei_failed:** nuclei exited with 1: [FTL] could not run" in render_markdown(report)


# --- the planner -------------------------------------------------------------------------------

def test_the_planner_sees_the_sentence_and_no_stderr(tmp_path):
    start, _ = ENG.authorization.window
    wall = start + timedelta(hours=1)
    gate = Gate(ENG, resolver=lambda h: [IP], now=lambda: wall)
    tool = NucleiTool.from_engagement(ENG, template_dir="/opt/nuclei-templates", runner=Runner(ZERO_MATCH),
                                      which=lambda n: "/usr/bin/nuclei", isdir=lambda p: True)
    log = AuditLog.for_engagement(ENG, tmp_path)
    box = GatedToolbox(ENG, gate, log, [tool])
    seen: list[str] = []

    class LLM:
        replies = [json.dumps({"type": "action", "tool": "nuclei", "target": HOST, "reason": "x",
                               "parameters": {"tags": ["tech"], "severity": ["critical"]}}),
                   json.dumps({"type": "done", "summary": "s"})]

        def complete(self, system, messages):
            seen.extend(m["content"] for m in messages if m["role"] == "user")
            return self.replies.pop(0)

    Orchestrator(ENG, LLM(), box, log, now=lambda: wall, sleep=lambda s: None).run()
    [observation] = [m for m in seen if "nuclei_failed" in m]
    assert "no templates matched the selected tags/severity/template ids" in observation
    assert "startedAt" not in observation and "n/a" not in observation and "stderr" not in observation
