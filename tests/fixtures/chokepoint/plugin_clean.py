# SPDX-License-Identifier: AGPL-3.0-or-later
"""Gate chokepoint test fixture: a plugin that keeps every rule.

Positive fixture for tests/test_gate_chokepoint.py, checked as a module in
src/op06d/plugins/: run opens a socket and a private helper reachable only
from run reads from it; the hooks have no side effects. It must pass every
check. Parsed, never imported.
"""

from op06d.tools import Risk


class BannerTool:
    name = "banner"
    description = "Reads the first bytes a TCP service sends."
    risk = Risk.ACTIVE_RECON
    destructive = False
    allowed_parameters = frozenset({"port"})

    def parameter_schema(self):
        return {"port": {"type": "integer", "minimum": 1, "maximum": 65535}}

    def validate_parameters(self, parameters):
        port = parameters.get("port", 80)
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            return "port must be an integer from 1 to 65535"
        return None

    def risk_for(self, parameters):
        return self.risk

    def refusal_for(self, parameters):
        return None

    def run(self, target, parameters, *, hostname=None, deadline=None):
        import socket

        port = int(parameters.get("port", 80))
        try:
            with socket.create_connection((target, port), timeout=5) as conn:
                return {"port": port, "banner": self._read_banner(conn)}
        except OSError as exc:
            return {"port": port, "error": type(exc).__name__}

    def _read_banner(self, conn):
        import socket

        try:
            return conn.recv(256).decode("latin-1")
        except socket.timeout:
            return ""
