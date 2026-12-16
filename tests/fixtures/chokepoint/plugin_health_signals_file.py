# SPDX-License-Identifier: AGPL-3.0-or-later
"""Gate chokepoint test fixture: a health_signals hook is data only.

Negative fixture for tests/test_gate_chokepoint.py, checked as a module in
src/op06d/plugins/: the plugin's health_signals hook reads a status file, and
the helper it calls opens a file and imports socket to check the target
itself. The hook may only read the result it is given. Parsed, never
imported.
"""

from pathlib import Path


def _last_status(findings):
    import socket
    with open("/tmp/last-status") as handle:
        return handle.read(), socket.AF_INET


def health_signals(findings):
    previous = Path("/tmp/status").read_text()
    return [{"kind": "host_unresponsive", "detail": previous, "last": _last_status(findings)}]


PLUGIN_FIELDS = {"health_signals": health_signals}
