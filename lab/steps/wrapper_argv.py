# SPDX-License-Identifier: AGPL-3.0-or-later
"""Every command line the nmap, httpx, ffuf and nuclei wrappers build. Nothing
is executed: the wrappers' runner is replaced by one that records the argv
(and answers httpx's ``-version`` and ffuf's ``-V`` identity checks, and
writes an empty ffuf result file where ffuf's ``-o`` points).

Runs inside the scanner:

    python3 /lab/steps/wrapper_argv.py [--json]

Prints one argv per line (eight nmap, two httpx, three ffuf, five nuclei);
``--json`` prints the list of argvs for lab/validation_harness.py.

Lab-only: it calls ``NmapTool.run``, ``HttpxTool.run``, ``FfufTool.run`` and ``NucleiTool.run`` directly, outside
``GatedToolbox.execute``, on purpose: it records the argvs the wrappers build.
lab/ is never part of the product image (the build context excludes it).
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

TARGET_IP = "172.31.77.11"
TARGET_HOST = "dvwa.lab"
TEMPLATE_DIR = "/opt/nuclei-templates"


def build_argvs(nmap_kwargs: dict[str, Any] | None = None,
                nuclei_kwargs: dict[str, Any] | None = None,
                httpx_kwargs: dict[str, Any] | None = None,
                ffuf_kwargs: dict[str, Any] | None = None) -> list[list[str]]:
    """The argvs the wrappers build for the lab's fixed set of calls. The
    kwargs (``which``, ``isdir``, ``privilege``) are passed to each tool."""
    from op06d.nmap_tool import PROFILES, NmapTool
    from op06d.nuclei_tool import NucleiTool
    from op06d.plugins.ffuf import FfufTool
    from op06d.plugins.httpx import HttpxTool
    from op06d.tools import ProcessResult

    seen: list[list[str]] = []

    def cap(argv, timeout, **kw):  # httpx's, ffuf's and nuclei's runner is also passed env=
        if "-version" in argv:  # httpx's identity check: not one of the argvs printed
            return ProcessResult(0, b"", b"projectdiscovery.io\n[INF] Current Version: v0.0.0\n")
        if argv[1:] == ["-V"]:  # ffuf's identity check: not one of the argvs printed
            return ProcessResult(0, b"ffuf version: 0.0.0\n", b"")
        seen.append(list(argv))
        if "-of" in argv and "-o" in argv:  # ffuf reads its results from the -o file
            with open(argv[argv.index("-o") + 1], "w", encoding="utf-8") as f:
                f.write('{"results": [], "config": {}}')
        return ProcessResult(0, b"", b"")

    nm = NmapTool(50, runner=cap, **(nmap_kwargs or {}))
    for prof in PROFILES:
        nm.run(TARGET_IP, {"profile": prof})
    nm.run(TARGET_IP, {"profile": "service", "ports": "80,443"})
    nm.run(TARGET_IP, {"scripts": ["safe", "default", "discovery", "version", "vuln"]})
    hx = HttpxTool(50, runner=cap, **(httpx_kwargs or {}))
    hx.run(TARGET_IP, {}, hostname=TARGET_HOST, open_ports=(80,))
    hx.run(TARGET_IP, {}, open_ports=(80, 443, 3000))
    ff = FfufTool(50, runner=cap, **(ffuf_kwargs or {}))
    ff.run(TARGET_IP, {}, hostname=TARGET_HOST, http_services=(("http", 80),))
    ff.run(TARGET_IP, {}, hostname=TARGET_HOST, http_services=(("http", 80), ("https", 443)))
    nu = NucleiTool(50, template_dir=TEMPLATE_DIR, runner=cap, **(nuclei_kwargs or {}))
    nu.run(TARGET_HOST, {})
    nu.run(TARGET_HOST, {"tags": ["tech", "cve"], "severity": ["info", "high"]})
    # On confirmed services: web, network and SSL templates, one process each.
    nu.run(TARGET_IP, {}, hostname=TARGET_HOST, http_services=(("http", 80), ("https", 8443)))
    return seen


def format_argvs(argvs: list[list[str]]) -> str:
    return "\n".join(" ".join(argv) for argv in argvs)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Print the argvs the wrappers build.")
    parser.add_argument("--json", action="store_true", help="print JSON for the validation harness")
    args = parser.parse_args(argv)
    argvs = build_argvs()
    print(json.dumps(argvs) if args.json else format_argvs(argvs))
    return 0


if __name__ == "__main__":
    sys.exit(main())
