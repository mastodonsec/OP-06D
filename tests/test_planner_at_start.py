# SPDX-License-Identifier: AGPL-3.0-or-later
"""The evidence store names a run's planner and model from the start of the
run: while it goes on, when it is killed, and when it ends without an outcome
from the planner."""

from __future__ import annotations

import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from op06d import reader
from op06d.cli import PlannerPolicyError, main, run_engagement
from op06d.evidence import EvidenceStore
from op06d.llm import LLMSettings, Usage
from op06d.model_profiles import load_model_profiles
from op06d.redaction import clear_registered_secrets
from op06d.report import _planner_section, build_report, planner_rows, render_markdown
from op06d.toolchain import TOOLCHAIN_ENV
from test_llm_planner_run import DONE, IN_SCOPE, FakeNmap, ScriptLLM, _engagement, act

TESTS = Path(__file__).resolve().parent
SRC = str(TESTS.parent / "src")
OUTCOME = {"iterations", "actions", "termination", "input_tokens", "output_tokens", "failure_cause", "output_mode"}


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.delenv(TOOLCHAIN_ENV, raising=False)
    clear_registered_secrets()
    yield
    clear_registered_secrets()


def _run(tmp_path, llm, *, settings=None, planner=None, **kw):
    options = {"run_now": True, "notice": lambda line: None, **kw}
    return run_engagement(
        _engagement(tmp_path, planner), tmp_path / "out", tools=[FakeNmap()], non_interactive=True,
        resolver=lambda h: [IN_SCOPE], planner_mode="llm", llm_settings=settings or LLMSettings("local", model="m-1"),
        llm=llm, **options)


def _only(out: Path):
    [run] = reader.list_runs([out]).runs
    return run


def _row(out: Path) -> dict:
    return EvidenceStore(out / "evidence.db").reconstruct_run(_only(out).run_id).planner


def _report(out: Path):
    return build_report(EvidenceStore(out / "evidence.db").reconstruct_run(_only(out).run_id))


def _assert_no_outcome(out: Path, status: str, reason: str) -> None:
    run = _only(out)
    assert (run.status, run.planner, run.provider, run.model, run.termination) == (status, "llm", "local", "m-1", None)
    assert not OUTCOME & set(_row(out))
    report = _report(out)
    rows = dict(planner_rows(report.planner))
    assert rows["Model"] == "m-1" and rows["Termination reason"] == reason
    assert not {"Iterations", "Tool actions", "Input tokens", "Output tokens"} & set(rows)
    text = render_markdown(report)
    assert "objective_met" not in text and "chose its own targets" not in text


NOT_ENDED = "none recorded (the planner had not ended)"
NO_OUTCOME = "none recorded (the run ended without a planner outcome)"

BLOCKED = textwrap.dedent("""
    import sys, time
    from pathlib import Path
    sys.path[:0] = sys.argv[1:3]
    from test_planner_at_start import _run

    class Blocked:
        last_usage = None
        def complete(self, system, messages):
            print("asked", flush=True)
            time.sleep(120)

    _run(Path(sys.argv[3]), Blocked(), notice=lambda line: None)
""")


def test_another_process_sees_the_planner_during_the_run_and_after_a_kill(tmp_path, capsys):
    out = tmp_path / "out"
    proc = subprocess.Popen([sys.executable, "-c", BLOCKED, SRC, str(TESTS), str(tmp_path)],
                            stdout=subprocess.PIPE, text=True)
    try:
        assert any(line.strip() == "asked" for line in proc.stdout)  # the first model request is waiting
        run = _only(out)
        assert (run.status, run.planner, run.provider, run.model) == ("running", "llm", "local", "m-1")
        assert run.termination is None and proc.poll() is None
    finally:
        proc.kill()
        proc.communicate()

    _assert_no_outcome(out, "running", NOT_ENDED)
    db = str(out / "evidence.db")
    assert main(["report", "--db", db, "--run", run.run_id, "--out", str(tmp_path / "r")]) == 0
    [html] = (tmp_path / "r").glob("*.html")
    assert NOT_ENDED in html.read_text(encoding="utf-8")
    assert main(["runs", "--db", db]) == 0
    assert "status=running" in capsys.readouterr().out
    assert main(["runs", "--db", db, "--close", run.run_id, "--yes"]) == 0
    _assert_no_outcome(out, "crashed", NO_OUTCOME)


def test_exit_at_the_brief_keeps_the_settings(tmp_path):
    _run(tmp_path, ScriptLLM([]), run_now=False, stdin_isatty=True, stdout_isatty=True,
         brief_input=lambda: "", brief_prompt=lambda text: None)
    _assert_no_outcome(tmp_path / "out", "exited", NO_OUTCOME)


def test_a_refused_run_keeps_the_settings(tmp_path):
    with pytest.raises(PlannerPolicyError, match="too small"):
        _run(tmp_path, ScriptLLM([]), settings=LLMSettings("local", model="m-1", context_tokens=300,
                                                           max_output_tokens=256))
    _assert_no_outcome(tmp_path / "out", "refused", NO_OUTCOME)


def test_a_failed_run_keeps_the_settings(tmp_path, monkeypatch):
    def broken(self, *a, **kw):
        raise RuntimeError("something broke")
    monkeypatch.setattr(EvidenceStore, "record_action", broken)
    with pytest.raises(RuntimeError, match="something broke"):
        _run(tmp_path, ScriptLLM([act()]))
    _assert_no_outcome(tmp_path / "out", "failed", NO_OUTCOME)


def test_a_finished_run_has_the_full_row_and_report(tmp_path):
    out, during = tmp_path / "out", []

    class Looking(ScriptLLM):
        def complete(self, system, messages):
            during.append(_row(out))
            return super().complete(system, messages)

    summary = _run(tmp_path, Looking([act(), DONE], Usage(1000, 50)))
    assert summary.status == "completed" and len(during) == 2 and during[0] == during[1]
    row = _row(out)
    assert row == {**during[0], "iterations": 2, "actions": 1, "termination": "objective_met",
                   "input_tokens": 2000, "output_tokens": 100}
    assert set(during[0]) == {"planner", "role", "provider", "model", "endpoint_class", "endpoint", "format",
                              "context_tokens", "limits", "runtime"}
    report = _report(out)
    assert dict(planner_rows(report.planner))["Termination reason"] == "objective_met"
    text = render_markdown(report)
    assert "The LLM planner chose its own targets" in text and NO_OUTCOME not in text


def test_a_fixed_run_is_fixed_from_the_run_brief_on(tmp_path):
    out, seen = tmp_path / "out", []

    def answer():
        seen.append(_only(out))
        return ""

    run_engagement(_engagement(tmp_path), out, tools=[FakeNmap()], resolver=lambda h: [IN_SCOPE],
                   stdin_isatty=True, stdout_isatty=True, brief_input=answer, brief_prompt=lambda text: None,
                   notice=lambda line: None)
    [run] = seen
    assert (run.status, run.planner, run.provider, run.model) == ("running", "fixed", None, None)
    assert _report(out).planner is None


def test_the_first_row_holds_no_key_and_not_where_it_is_read_from(tmp_path, monkeypatch):
    key, var = "distinctive-fake-key-41c0de", "OP06D_TEST_START_KEY"
    monkeypatch.setenv(var, key)
    path = tmp_path / "model-profiles.yaml"
    path.write_text("profiles:\n  p:\n    format: openai\n    base_url: https://api.example.com/v1\n"
                    f"    model: m-1\n    key: env:{var}\n", encoding="utf-8")
    seen = []

    class Looking(ScriptLLM):
        def complete(self, system, messages):
            seen.append(_row(tmp_path / "out"))
            return super().complete(system, messages)

    _run(tmp_path, Looking([DONE]), settings=LLMSettings.from_profile(load_model_profiles(path).get("p")),
         planner={"allowed_providers": ["api.example.com"]})
    [first] = seen
    assert first["profile"] == "p" and first["provider"] == first["endpoint"] == "api.example.com"
    for row in (first, _row(tmp_path / "out")):
        assert not [w for w in (key, var, "env:", "/v1") if w in repr(row)]


def test_a_row_with_a_termination_renders_whatever_the_run_status():
    row = {"planner": "llm", "model": "m-1", "termination": "max_actions"}
    for status in ("running", "completed", "crashed"):
        assert dict(planner_rows(_planner_section(row, status)))["Termination reason"] == "max_actions"
