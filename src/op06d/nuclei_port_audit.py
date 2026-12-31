# SPDX-License-Identifier: AGPL-3.0-or-later
"""Detect nuclei HTTP templates that send a request to a port of their own
(``{{BaseURL}}:9091/healthz``, ``@Host: {{Host}}:9780``) whatever port the
target URL names.

Shared by the bundled list's generator
(``scripts/generate_nuclei_fixed_port_templates.py``) and the tests.
``NucleiTool`` reads the list: on confirmed HTTP(S) services it leaves out
every template whose own ports are not all among them, so no HTTP request goes
to a port the run did not confirm.

Only what decides where a request goes is read: a ``path`` entry, and in a
``raw`` request its ``@Host`` annotation and an absolute request line. A port
in a body or a ``Host`` header does not change the connection.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterator

import yaml

_VARIABLE = r"\{\{\s*(?:BaseURL|RootURL|Hostname|Host|FQDN|ip)\s*\}\}"
_PORT_RE = re.compile(rf"(?:https?://|\{{\{{\s*Scheme\s*\}}\}}://)?{_VARIABLE}:(\d{{1,5}})(?!\d)", re.IGNORECASE)
# {{Host}} is the target without its port, so a URL built on it alone goes to the scheme's port.
_BARE_HOST_RE = re.compile(r"(https?)://\{\{\s*(?:Host|FQDN|ip)\s*\}\}(?!:)", re.IGNORECASE)
_AT_HOST_RE = re.compile(r"@Host:\s*(\S+)", re.IGNORECASE)
_REQUEST_LINE_RE = re.compile(r"[A-Z]+\s+(\S.*?)(?:\s+HTTP/\S+)?")
_DEFAULT_PORTS = {"http": 80, "https": 443}


def _request_targets(block: dict[str, Any]) -> Iterator[str]:
    paths = block.get("path")
    for path in paths if isinstance(paths, list) else [paths]:
        if path is not None:
            yield str(path).strip()
    raws = block.get("raw")
    for raw in raws if isinstance(raws, list) else []:
        for line in str(raw).strip().splitlines():
            line = line.strip()
            annotation = _AT_HOST_RE.match(line)
            if annotation:
                yield annotation.group(1)
            elif not line.startswith("@"):  # the request line ends the annotations
                request = _REQUEST_LINE_RE.fullmatch(line)
                if request:
                    yield request.group(1)
                break


def template_fixed_ports(doc: Any) -> list[int]:
    """The ports a parsed template's HTTP requests name themselves, sorted.
    Never raises: a malformed document names none."""
    ports: set[int] = set()
    if not isinstance(doc, dict):
        return []
    for key in ("http", "requests"):
        blocks = doc.get(key)
        for block in blocks if isinstance(blocks, list) else []:
            if not isinstance(block, dict):
                continue
            for target in _request_targets(block):
                named = _PORT_RE.match(target)
                bare = _BARE_HOST_RE.match(target)
                if named and 1 <= int(named.group(1)) <= 65535:
                    ports.add(int(named.group(1)))
                elif bare:
                    ports.add(_DEFAULT_PORTS[bare.group(1).lower()])
    return sorted(ports)


def scan_template_dir_for_fixed_ports(template_dir: str | Path) -> dict[str, list[int]]:
    """``{template id: its own ports}`` for every ``*.yaml`` under
    ``template_dir`` that names one, sorted by id. Unreadable or malformed
    files are skipped."""
    out: dict[str, list[int]] = {}
    for path in Path(template_dir).rglob("*.yaml"):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            if "{{" not in text or ("http:" not in text and "requests:" not in text):
                continue
            doc = yaml.safe_load(text)
        except Exception:
            continue
        ports = template_fixed_ports(doc)
        tid = doc.get("id") if isinstance(doc, dict) else None
        if ports and isinstance(tid, str) and tid:
            out[tid] = sorted({*out.get(tid, []), *ports})
    return dict(sorted(out.items()))
