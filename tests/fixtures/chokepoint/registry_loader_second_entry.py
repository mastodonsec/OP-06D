# SPDX-License-Identifier: AGPL-3.0-or-later
"""Gate chokepoint test fixture: the registry-loader slot holds at most one entry.

Negative fixture for tests/test_gate_chokepoint.py: a second registry-loader
entry next to the first. The test reads the constant from this file. Parsed,
never imported.
"""

REGISTRY_LOADER_SLOT = (
    ("plugins/__init__.py", "load_plugins"),
    ("cli.py", "load_extra_plugins"),
)
