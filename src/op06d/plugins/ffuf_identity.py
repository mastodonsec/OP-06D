# SPDX-License-Identifier: AGPL-3.0-or-later
"""Is this ffuf, and which version? The one rule, read from ``ffuf -V``.

ffuf prints exactly one line, ``ffuf version: <x.y.z>``, and nothing else.
The output must be that line alone (surrounding blank lines and a trailing
newline aside): a development build (``2.3.0-dev``), a banner, a second
version line or the text inside another line does not count. The image's
checksum pin is what guarantees the binary; this refuses anything that is
not a release ffuf.

Imports only the standard library, so the ffuf plugin, the image build and
the lab scripts all use this module and cannot drift apart.
"""

from __future__ import annotations

import re

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_VERSION_RE = re.compile(r"ffuf version: (\d+\.\d+\.\d+)")


def ffuf_version(output: str, pinned: str | None = None) -> str | None:
    """The version (``"2.3.0"``) when ``output`` (``ffuf -V``, stdout and
    stderr) is exactly a release ffuf's version line, else None. With
    ``pinned`` (``"2.3.0"`` or ``"v2.3.0"``), also None unless the version is
    exactly that."""
    text = _ANSI_RE.sub("", output).replace("\r\n", "\n").replace("\r", "\n")
    lines = [line.strip() for line in text.split("\n") if line.strip()]
    if len(lines) != 1:
        return None
    m = _VERSION_RE.fullmatch(lines[0])
    if m is None:
        return None
    if pinned is not None and m.group(1) != pinned.removeprefix("v"):
        return None
    return m.group(1)
