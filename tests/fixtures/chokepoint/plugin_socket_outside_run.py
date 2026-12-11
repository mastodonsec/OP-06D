# SPDX-License-Identifier: AGPL-3.0-or-later
"""Gate chokepoint test fixture: a tool uses the network only from run.

Negative fixture for tests/test_gate_chokepoint.py, checked as a module in
src/op06d/plugins/: the plugin opens a socket in check_available, outside run.
Parsed, never imported.
"""

from op06d.tools import Risk


class GmpProbeTool:
    name = "gmp_probe"
    description = "Checks that a vulnerability manager answers on its management port."
    risk = Risk.ACTIVE_RECON
    destructive = False
    allowed_parameters = frozenset()

    def __init__(self, manager: str) -> None:
        self._manager = manager

    def check_available(self) -> str:
        import socket

        with socket.create_connection((self._manager, 9390), timeout=5):
            return self._manager

    def run(self, target, parameters, *, hostname=None, deadline=None):
        return {"target": target}
