# SPDX-License-Identifier: AGPL-3.0-or-later
"""The tool registry: the pinned list of tool plugins OP-06D ships with.

``SHIPPED_PLUGINS`` is a static tuple, imported statically: there is no
dynamic loading, and adding a tool means writing its plugin module in
``op06d/plugins/`` and adding one line here. ``REGISTRY`` is built from it
once, at import, and is frozen (``op06d.toolplugin.Registry``).

``build_tools`` is the only function that constructs tools: it calls each
plugin's ``build`` and returns the tools for ``GatedToolbox``, which is the
only place they live. The registry itself holds descriptions, never tools.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Mapping

from op06d.plugins import httpx, nmap, nuclei
from op06d.toolplugin import BuildContext, Registry, ToolPlugin

if TYPE_CHECKING:
    from op06d.engagement import Engagement
    from op06d.tools import Tool

SHIPPED_PLUGINS: tuple[ToolPlugin, ...] = (
    nmap.PLUGIN,
    httpx.PLUGIN,
    nuclei.PLUGIN,
)

REGISTRY = Registry(SHIPPED_PLUGINS)


def build_tools(
    engagement: "Engagement",
    *,
    template_dir: str | None = None,
    templates_pin: str = "",
    options: Mapping[str, Mapping[str, Any]] | None = None,
) -> list["Tool"]:
    """The tools for one run, in plugin order, configured from the engagement.
    A plugin whose ``build`` returns None is left out (nuclei without a pinned
    template directory). ``options``: keyword overrides per plugin name."""
    from op06d.toolplugin import active_registry

    context = BuildContext(engagement, template_dir, templates_pin, dict(options or {}))
    tools: list[Tool] = []
    for plugin in active_registry().plugins:
        tool = plugin.build(context)
        if tool is not None:
            tools.append(tool)
    return tools
