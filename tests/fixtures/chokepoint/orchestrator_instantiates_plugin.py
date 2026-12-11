# SPDX-License-Identifier: AGPL-3.0-or-later
"""Gate chokepoint test fixture: only the sanctioned constructor builds a tool.

Negative fixture for tests/test_gate_chokepoint.py, checked as orchestrator.py
and as tools.py: a plugin class is imported and instantiated outside the
sanctioned constructor (tools.default_tools). Parsed, never imported.
"""

from op06d.plugins.httpx_tool import HttpxTool


def extra_tool(engagement):
    return HttpxTool(engagement.intensity.max_rps)
