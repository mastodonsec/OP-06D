# SPDX-License-Identifier: AGPL-3.0-or-later
"""Reports of stored runs, for ``op06d report`` and frontends: the report
model of a run, and its HTML and PDF. Reads the evidence store as
``op06d.reader`` does and writes nothing to the output folder.

Apart from ``op06d.reader`` because a report's wording comes from the tool
plugins, so building one loads them. It describes tools; it never runs one.

``python -m op06d.run_report OUT RUN_ID`` writes the HTML to stdout, and with
``default-answer`` after it that statement alone, as JSON, for
``op06d.report_process``."""

from __future__ import annotations

import json
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from op06d.evidence_read import ReadError, open_snapshot
from op06d.reader import store_path
from op06d.report import DEFAULT_ANSWER_KIND, Report, build_report
from op06d.report_render import render_html, render_pdf

FORMATS = ("html", "pdf", "both")
MEDIA_TYPES = {"html": "text/html; charset=utf-8", "pdf": "application/pdf"}


@dataclass(frozen=True)
class ReportFile:
    name: str  # the file name op06d report gives it
    media_type: str
    content: bytes


def load_report(db: str | Path, run_id: str) -> Report:
    """The report model of one run of the evidence store file ``db``."""
    with open_snapshot(db) as store:
        reconstructed = store.reconstruct_run(run_id)
    return build_report(reconstructed)


def report_stem(report: Report, run_id: str) -> str:
    return f"{report.header.engagement}-{run_id}"


def report_files(out: str | Path, run_id: str, format: str = "html") -> list[ReportFile]:
    """The report of a run of the output folder ``out``, as ``html``, ``pdf`` or
    ``both``, all from one copy of the store. Raises the ``ReadError``s of
    ``op06d.reader.get_run``, and ``NoPdfBackendAvailable``
    (``op06d.report_render``) for a PDF without a backend."""
    if format not in FORMATS:
        raise ValueError(f"format must be one of {', '.join(FORMATS)}, got {format!r}")
    report = load_report(store_path(out), run_id)
    stem = report_stem(report, run_id)
    files: list[ReportFile] = []
    if format in ("html", "both"):
        files.append(ReportFile(f"{stem}.html", MEDIA_TYPES["html"], render_html(report).encode("utf-8")))
    if format in ("pdf", "both"):
        with tempfile.TemporaryDirectory(prefix="op06d-report-") as tmp:
            content = render_pdf(report, Path(tmp) / "report.pdf").read_bytes()
        files.append(ReportFile(f"{stem}.pdf", MEDIA_TYPES["pdf"], content))
    return files


def default_answer(out: str | Path, run_id: str) -> dict[str, str]:
    """What the report says of the services that gave only a default answer:
    its Executive Summary statement and its Limitations entry, both empty when none did."""
    report = load_report(store_path(out), run_id)
    return {"summary": report.executive_summary.default_answer,
            "limitation": next((i.detail for i in report.limitations.issues if i.kind == DEFAULT_ANSWER_KIND), "")}


def main(argv: list[str]) -> int:
    out, run_id, *part = argv
    try:
        if part == ["default-answer"]:
            sys.stdout.buffer.write(json.dumps(default_answer(out, run_id)).encode("utf-8"))
            return 0
        [file] = report_files(out, run_id, "html")
    except ReadError as exc:
        sys.stderr.buffer.write(json.dumps({"kind": type(exc).__name__, "message": str(exc)}).encode("utf-8"))
        return 3
    sys.stdout.buffer.write(file.content)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
