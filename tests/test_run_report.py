# SPDX-License-Identifier: AGPL-3.0-or-later
"""op06d.run_report: the reports of stored runs, for op06d report and frontends."""

from __future__ import annotations

import socket
import sys
from pathlib import Path

import pytest

from op06d import report_render, run_report, tools
from op06d.cli import main
from op06d.engagement import load_engagement
from op06d.evidence import EvidenceStore
from op06d.reader import NotFound
from op06d.report import build_report

ENG = load_engagement(Path(__file__).resolve().parents[1] / "examples" / "engagement.yaml")


@pytest.fixture
def stored(tmp_path) -> tuple[Path, str]:
    out = tmp_path / "out"
    out.mkdir()
    store = EvidenceStore(out / "evidence.db")
    run_id = store.start_run(ENG, audit_log_path="audit/x.audit.jsonl")
    store.finish_run(run_id, status="completed", audit_log_sha256="ab" * 32)
    return out, run_id


@pytest.fixture
def pdf(monkeypatch):
    """A PDF backend that writes the HTML it was given."""
    monkeypatch.setitem(sys.modules, "weasyprint", type("Fake", (), {}))
    monkeypatch.setattr(report_render, "_pdf_via_weasyprint",
                        lambda html, path: Path(path).write_bytes(b"%PDF " + html.encode()))


def test_the_files_are_those_op06d_report_writes(stored, pdf, tmp_path, capsys):
    out, run_id = stored
    before = {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in out.iterdir()}
    html, as_pdf = run_report.report_files(out, run_id, "both")
    assert {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in out.iterdir()} == before
    assert (html.media_type, as_pdf.media_type) == ("text/html; charset=utf-8", "application/pdf")
    target = tmp_path / "rendered"
    assert main(["report", "--db", str(out / "evidence.db"), "--run", run_id, "--out", str(target),
                 "--format", "both"]) == 0
    assert capsys.readouterr().out == f"wrote {target / html.name}\nwrote {target / as_pdf.name}\n"
    assert html.name == f"{ENG.engagement}-{run_id}.html"
    assert (target / html.name).read_text(encoding="utf-8").encode("utf-8") == html.content
    assert (target / as_pdf.name).read_bytes() == as_pdf.content
    assert [f.name for f in run_report.report_files(out, run_id)] == [html.name]
    assert [f.name for f in run_report.report_files(out, run_id, "pdf")] == [as_pdf.name]


def test_the_report_is_the_one_built_from_the_store(stored):
    out, run_id = stored
    expected = report_render.render_html(build_report(EvidenceStore(out / "evidence.db").reconstruct_run(run_id)))
    assert run_report.report_files(out, run_id)[0].content == expected.encode("utf-8")


def test_building_a_report_makes_no_toolbox_and_opens_no_connection(stored, monkeypatch):
    def refused(*args, **kwargs):
        raise AssertionError("a report needs neither a toolbox nor the network")

    monkeypatch.setattr(tools.GatedToolbox, "__init__", refused)
    monkeypatch.setattr(tools, "run_subprocess", refused)
    for name in ("socket", "create_connection", "getaddrinfo"):
        monkeypatch.setattr(socket, name, refused)
    assert run_report.report_files(*stored)[0].content.startswith(b"<!doctype html>")


def test_what_cannot_be_reported_is_a_typed_error(stored):
    out, run_id = stored
    with pytest.raises(NotFound, match="no such run"):
        run_report.report_files(out, "nope")
    with pytest.raises(NotFound, match="no evidence store"):
        run_report.report_files(out / "missing", run_id)
    with pytest.raises(ValueError, match="format"):
        run_report.report_files(out, run_id, "docx")
