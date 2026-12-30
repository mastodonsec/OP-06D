# SPDX-License-Identifier: AGPL-3.0-or-later
"""The environment variables a tool process may inherit. A module of its own,
so what only needs the names (``op06d.model_profiles``, ``op06d.report_process``)
loads no tool code."""

from __future__ import annotations

# The only variables a tool process gets from OP-06D's own environment (each
# copied only when set). Everything else - API keys, tokens, proxy settings - is
# left out, so a secret OP-06D holds never reaches nmap or nuclei.
TOOL_ENV_ALLOWLIST: tuple[str, ...] = (
    "PATH",                            # where the tool finds the programs it runs
    "LANG", "LC_ALL", "LC_CTYPE",      # locale, so output is decoded as it was written
    "TZ",                              # timestamps in the tool's output
    "TMPDIR", "TEMP", "TMP",           # where the tool writes its temporary files
    "SYSTEMROOT", "WINDIR", "PATHEXT",  # Windows: needed to start a process at all
)
