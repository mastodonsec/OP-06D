# SPDX-License-Identifier: AGPL-3.0-or-later
"""A run's HTML report, built in a process of its own (``python -m
op06d.run_report``). A report's wording comes from the tool plugins, so
building one loads them; this keeps them out of the web UI's process. The
process gets a fixed argument list and only the environment a tool gets, so no
model key."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from op06d.evidence_read import NotFound, ReadError, StoreBusy, Unreadable
from op06d.tool_env import TOOL_ENV_ALLOWLIST

MEDIA_TYPE = "text/html; charset=utf-8"
TIMEOUT_S = 120.0
EXIT_READ_ERROR = 3  # run_report's: stderr is {"kind", "message"}
_KINDS: dict[str, type[ReadError]] = {"NotFound": NotFound, "StoreBusy": StoreBusy}


def report_html(out: str | Path, run_id: str) -> bytes:
    """The report ``op06d report --format html`` writes for the run. Raises the
    ``ReadError``s of ``op06d.reader.get_run``."""
    env = {name: os.environ[name] for name in TOOL_ENV_ALLOWLIST if name in os.environ}
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
    try:
        done = subprocess.run(
            [sys.executable, "-P", "-m", "op06d.run_report", str(out), run_id], env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=TIMEOUT_S)
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        raise Unreadable(f"the report could not be built: {type(exc).__name__}") from None
    if done.returncode == EXIT_READ_ERROR:
        try:
            said = json.loads(done.stderr.decode("utf-8"))
            error = _KINDS.get(said["kind"], Unreadable)(said["message"])
        except (ValueError, KeyError, TypeError):
            error = Unreadable("the report could not be built")
        raise error
    if done.returncode != 0:
        raise Unreadable(f"the report could not be built (exit status {done.returncode}); try op06d report")
    return done.stdout
