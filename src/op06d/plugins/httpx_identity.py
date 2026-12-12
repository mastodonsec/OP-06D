# SPDX-License-Identifier: AGPL-3.0-or-later
"""Is this ProjectDiscovery's httpx? The one rule, read from ``httpx -version``.

The Python HTTP library installs a command named ``httpx`` too. ProjectDiscovery's
prints its banner with a line that is exactly ``projectdiscovery.io`` and a
``[INF] Current Version: v<x.y.z>`` line; the output must have both, each as a
whole line, and exactly one version line. Text that merely contains
``projectdiscovery.io`` (inside a URL or another line) does not count. The
image's checksum pin is what guarantees the binary; this tells the two
programs apart.

Imports only the standard library, so the httpx plugin, the image build and
the lab scripts all use this module and cannot drift apart.
"""

from __future__ import annotations

import re

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_BANNER_LINE_RE = re.compile(r"^[ \t]*projectdiscovery\.io[ \t]*$", re.MULTILINE)
_VERSION_LINE_RE = re.compile(r"^\[INF\] Current Version: v(\d+\.\d+\.\d+)[ \t]*$", re.MULTILINE)


def projectdiscovery_httpx_version(output: str, pinned: str | None = None) -> str | None:
    """The version (``"1.13.1"``) when ``output`` (``httpx -version``, stdout and
    stderr) is ProjectDiscovery's httpx, else None. With ``pinned`` (``"1.13.1"``
    or ``"v1.13.1"``), also None unless the version is exactly that."""
    text = _ANSI_RE.sub("", output).replace("\r\n", "\n").replace("\r", "\n")
    if not _BANNER_LINE_RE.search(text):
        return None
    versions = _VERSION_LINE_RE.findall(text)
    if len(versions) != 1:
        return None
    if pinned is not None and versions[0] != pinned.removeprefix("v"):
        return None
    return versions[0]
