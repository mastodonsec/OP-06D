# SPDX-License-Identifier: AGPL-3.0-or-later
"""Cross-check the wrappers' flags against ``nmap --help``, ``httpx -h``,
``ffuf -h`` and ``nuclei -h``. Informational: ``--`` and a few flags do not
appear in the tools' help.

Runs inside the scanner:

    python3 /lab/steps/flag_help.py [--json]

Prints ``<tool> listed <flag>`` or ``<tool> NOT LISTED <flag>`` per flag;
``--json`` prints ``{"nmap": {flag: listed}, "httpx": {...}, "ffuf": {...},
"nuclei": {...}}``. An nmap flag counts as listed if it appears anywhere in the
help text; an httpx, ffuf or nuclei flag only if it appears after a space (so
``-c`` does not match inside ``-no-color``). httpx and ffuf are the binaries at
``OP06D_HTTPX`` and ``OP06D_FFUF`` (the image sets them), else ``httpx`` and
``ffuf`` on PATH.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

NMAP_FLAGS = ("-oX", "--no-stylesheet", "--max-rate", "--host-timeout", "-sn", "-F", "-sV", "-p-", "-A", "-p",
              "--script")
HTTPX_FLAGS = ("-config", "-u", "-p", "-allow", "-json", "-silent", "-no-color", "-no-stdin",
               "-disable-update-check", "-probe", "-sc", "-title", "-server", "-td", "-tls-grab", "-location",
               "-ct", "-cl", "-rl", "-t", "-timeout", "-retries", "-H", "-sni")
FFUF_FLAGS = ("-config", "-u", "-w", "-X", "-mc", "-ac", "-rate", "-t", "-timeout", "-maxtime", "-noninteractive",
              "-o", "-of", "-H", "-sni")
NUCLEI_FLAGS = ("-config", "-u", "-t", "-jsonl", "-silent", "-no-color", "-disable-update-check", "-rate-limit",
                "-c", "-bs", "-timeout", "-retries", "-disable-redirects", "-no-interactsh", "-interactsh-server",
                "-severity", "-tags", "-exclude-tags", "-id", "-eid", "-H", "-sni", "-pt", "-ept")


def listed(help_text: str, tool: str, flag: str) -> bool:
    return flag in help_text if tool == "nmap" else (" " + flag) in help_text


def check(nmap_help: str, nuclei_help: str, httpx_help: str, ffuf_help: str = "") -> dict[str, dict[str, bool]]:
    return {"nmap": {f: listed(nmap_help, "nmap", f) for f in NMAP_FLAGS},
            "httpx": {f: listed(httpx_help, "httpx", f) for f in HTTPX_FLAGS},
            "ffuf": {f: listed(ffuf_help, "ffuf", f) for f in FFUF_FLAGS},
            "nuclei": {f: listed(nuclei_help, "nuclei", f) for f in NUCLEI_FLAGS}}


def format_check(result: dict[str, dict[str, bool]]) -> str:
    lines = []
    for tool, width in (("nmap", 11), ("httpx", 11), ("ffuf", 12), ("nuclei", 10)):
        for flag, ok in result.get(tool, {}).items():
            word = "listed" if ok else "NOT LISTED"
            lines.append(f"{tool} {word:<{width}} {flag}")
    return "\n".join(lines)


def _help(argv: list[str]) -> str:
    p = subprocess.run(argv, capture_output=True, text=True, errors="replace", timeout=60, stdin=subprocess.DEVNULL)
    return p.stdout + p.stderr


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Cross-check the wrappers' flags against the tools' help.")
    parser.add_argument("--json", action="store_true", help="print JSON")
    args = parser.parse_args(argv)
    httpx = os.environ.get("OP06D_HTTPX") or "httpx"
    ffuf = os.environ.get("OP06D_FFUF") or "ffuf"
    result = check(_help(["nmap", "--help"]), _help(["nuclei", "-h"]),
                   _help([httpx, "-h", "-disable-update-check"]), _help([ffuf, "-h"]))
    print(json.dumps(result) if args.json else format_check(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
