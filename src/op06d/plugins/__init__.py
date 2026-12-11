# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tool plugins: one module per tool, each defining ``PLUGIN`` (an
``op06d.toolplugin.ToolPlugin``). ``op06d.registry`` lists them in a pinned
tuple; nothing else imports a module from this package. See
docs/plugin-boundary.md."""
