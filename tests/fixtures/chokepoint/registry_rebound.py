# SPDX-License-Identifier: AGPL-3.0-or-later
"""Negative fixture: a core module that replaces the plugin registry, so a
tool that is not in the shipped tuple would be built and planned."""

import op06d.registry
import op06d.toolplugin
from op06d.registry import REGISTRY  # a read-only import: allowed
from op06d.toolplugin import Registry
from op06d.toolplugin import active_registry as REGISTRY

REGISTRY = Registry(())


def widen(extra):
    op06d.registry.REGISTRY = Registry((*op06d.registry.SHIPPED_PLUGINS, extra))
    setattr(op06d.registry, "REGISTRY", Registry((extra,)))
    vars(op06d.registry)["REGISTRY"] = Registry((extra,))


def swap(registry):
    op06d.toolplugin.active_registry = lambda: registry


def active_registry():
    return REGISTRY
