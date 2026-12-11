# SPDX-License-Identifier: AGPL-3.0-or-later
"""Gate chokepoint test fixture: a tool imports its network client inside run.

Negative fixture for tests/test_gate_chokepoint.py, checked as a module in
src/op06d/plugins/: the plugin imports requests and httpx at module level,
where every hook could use them. The uses in run alone would be allowed.
Parsed, never imported.
"""

import requests
from httpx import Client

from op06d.tools import Risk


class HttpHeadersTool:
    name = "http_headers"
    description = "Fetches the response headers of the target's web root."
    risk = Risk.ACTIVE_RECON
    destructive = False
    allowed_parameters = frozenset({"port"})

    def run(self, target, parameters, *, hostname=None, deadline=None):
        port = int(parameters.get("port", 80))
        first = requests.head(f"http://{target}:{port}/", timeout=5)
        with Client(timeout=5) as client:
            second = client.head(f"http://{target}:{port}/")
        return {"headers": dict(first.headers), "again": dict(second.headers)}
