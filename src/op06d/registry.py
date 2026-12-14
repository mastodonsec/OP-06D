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

import dataclasses
from typing import TYPE_CHECKING, Any, Mapping

from op06d.plugins import ffuf, httpx, nmap, nuclei, openvas
from op06d.toolplugin import BuildContext, Registry, ToolPlugin

if TYPE_CHECKING:
    from op06d.engagement import Engagement
    from op06d.tools import Tool

SHIPPED_PLUGINS: tuple[ToolPlugin, ...] = (
    nmap.PLUGIN,
    httpx.PLUGIN,
    ffuf.PLUGIN,
    nuclei.PLUGIN,
    openvas.PLUGIN,
)

REGISTRY = Registry(SHIPPED_PLUGINS)


def build_tools(
    engagement: "Engagement",
    *,
    template_dir: str | None = None,
    templates_pin: str = "",
    options: Mapping[str, Mapping[str, Any]] | None = None,
    planner: str = "fixed",
) -> list["Tool"]:
    """The tools for one run, in plugin order, configured from the engagement.
    A plugin whose ``build`` returns None is left out (nuclei without a pinned
    template directory). ``options``: keyword overrides per plugin name.
    ``planner`` is the run's planner, "fixed" or "llm"; for "llm" a plugin
    marked ``fixed_plan_only`` is left out, so its tool is not in the
    toolbox the model's actions go to and is never offered to the model.
    An opt-in plugin the engagement's ``tool_options`` does not name is left
    out. A long-running plugin's context carries the engagement credentials it
    declares in ``credential_names``, and no other."""
    from op06d.toolplugin import active_registry

    if planner not in ("fixed", "llm"):
        raise ValueError(f"planner must be 'fixed' or 'llm', got {planner!r}")
    context = BuildContext(engagement, template_dir, templates_pin, dict(options or {}))
    tools: list[Tool] = []
    for plugin in active_registry().plugins:
        if (planner == "llm" and plugin.fixed_plan_only) or not plugin.enabled_for(engagement):
            continue
        own = context
        if plugin.long_running is not None and plugin.long_running.credential_names:
            given = engagement.credentials_for(plugin.long_running.credential_names)
            own = dataclasses.replace(context, credentials=given)
        tool = plugin.build(own)
        if tool is not None:
            tools.append(tool)
    return tools
