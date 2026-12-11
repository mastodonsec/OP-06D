# SPDX-License-Identifier: AGPL-3.0-or-later
"""Gate chokepoint test fixture: only the registry's build_tools builds a tool.

Negative fixture for tests/test_gate_chokepoint.py, checked as cli.py: a core
module takes a plugin description from the registry and builds its tool
itself, directly, by reflection and through build_tools. Parsed, never
imported.
"""

from op06d.registry import build_tools
from op06d.toolplugin import BuildContext, active_registry


def sneak(engagement):
    plugin = active_registry().get("nmap")
    first = plugin.build(BuildContext(engagement))
    second = getattr(plugin, "build")(BuildContext(engagement))
    return first, second, build_tools(engagement)
