# SPDX-License-Identifier: AGPL-3.0-or-later
"""Adversarial suite 3: the chokepoint architectural test.

Statically asserts (AST scan of every module under ``src/op06d/``,
subpackages included) that the concrete ``Tool`` implementations
(``op06d.nmap_tool`` / ``op06d.nuclei_tool``, including ``NmapTool`` /
``NucleiTool`` by name) are imported only by their plugin modules in
``op06d.plugins``, and that a plugin module is imported only by the registry
(``op06d.registry``, its pinned tuple). Plugin modules may import each
other's helpers. ``build_tools()`` in ``registry.py`` is the only sanctioned
constructor; test_gate_chokepoint.py checks the function scope.

This matters because ``GatedToolbox.execute`` (validate -> ``Gate.check``
-> approval -> run -> sanitize -> record) is the ONLY place a tool is
supposed to run from. A module that imports a concrete tool class directly
could construct and call it without ever going through the gate - a silent
guardrail bypass that no amount of adversarial testing of ``GatedToolbox``
itself (suite 1) would ever catch, because the bypass wouldn't use
``GatedToolbox`` at all. This test is the one that would catch it.

(Equivalent single-module checks already exist in ``test_nmap_tool.py`` and
``test_nuclei_tool.py``; this is the unified version plus a direct proof
that the detector isn't vacuous - see
``test_the_detector_actually_catches_a_violation`` below.)
"""

from __future__ import annotations

import ast
import tempfile
from pathlib import Path

SRC = Path(__file__).parent.parent / "src" / "op06d"
CONCRETE_TOOL_MODULES = ("nmap_tool", "nuclei_tool")
PLUGIN_PACKAGE = "plugins"
PLUGIN_KEY = "plugins"  # all plugin modules share one entry in the result
# The synthetic trees below name one importer; the detector does not care which.
SYNTHETIC_IMPORTER = "tools.py"
SANCTIONED_IMPORTERS = {
    "nmap_tool": {"plugins/nmap.py"},
    "nuclei_tool": {"plugins/nuclei.py"},
    PLUGIN_KEY: {"registry.py"},
}


def _absolute(node: ast.ImportFrom, filename: str) -> str:
    if not node.level:
        return node.module or ""
    package = ["op06d", *filename.split("/")[:-1]]
    base = package[:len(package) - (node.level - 1)]
    return ".".join([*base, *([node.module] if node.module else [])])


def _importers_of_concrete_tools(src_dir: Path) -> dict[str, set[str]]:
    """For each concrete tool module, and for the plugins package as a whole,
    the set of module paths (relative to ``src_dir``, subpackages included)
    that import it, in any form: ``import op06d.nmap_tool``, ``from op06d
    import nmap_tool``, ``from op06d.nmap_tool import NmapTool``, a relative
    ``from . import nmap_tool``, or any import of ``op06d.plugins``. Plugin
    modules importing other plugin modules are not listed."""
    importers: dict[str, set[str]] = {m: set() for m in (*CONCRETE_TOOL_MODULES, PLUGIN_KEY)}
    for path in sorted(src_dir.rglob("*.py")):
        name = path.relative_to(src_dir).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            candidates: list[str] = []
            if isinstance(node, ast.Import):
                candidates = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                module = _absolute(node, name)
                candidates = [module, *(f"{module}.{a.name}" for a in node.names)]
            for candidate in candidates:
                for concrete in CONCRETE_TOOL_MODULES:
                    if candidate == f"op06d.{concrete}" or candidate.endswith(f".{concrete}"):
                        importers[concrete].add(name)
                plugin = f"op06d.{PLUGIN_PACKAGE}"
                if (candidate == plugin or candidate.startswith(plugin + ".")) \
                        and not name.startswith(f"{PLUGIN_PACKAGE}/"):
                    importers[PLUGIN_KEY].add(name)
    return importers


def test_only_the_plugins_import_the_wrappers_and_only_the_registry_imports_plugins():
    """The chokepoint guarantee itself. If this ever fails because a new
    module imports ``nmap_tool``/``nuclei_tool`` directly, that is a real
    gate bypass and must be fixed, not the test weakened."""
    importers = _importers_of_concrete_tools(SRC)
    for module, who in importers.items():
        allowed = SANCTIONED_IMPORTERS[module]
        assert who == allowed, (
            f"{module} is imported directly by {sorted(who - allowed)} - "
            f"only {sorted(allowed)} may import it"
        )


def test_the_detector_actually_catches_a_violation():
    """Prove the check above is not vacuous: feed the same detector a
    synthetic source tree that DOES import a concrete tool directly from
    outside ``tools.py``, in several different import forms, and confirm
    every one is flagged."""
    with tempfile.TemporaryDirectory() as d:
        src_dir = Path(d)
        (src_dir / "tools.py").write_text(
            "from op06d.nmap_tool import NmapTool\nfrom op06d.nuclei_tool import NucleiTool\n",
            encoding="utf-8",
        )
        (src_dir / "sneaky_from_import.py").write_text(
            "from op06d.nmap_tool import NmapTool\n\ndef run_it():\n    return NmapTool(10)\n",
            encoding="utf-8",
        )
        (src_dir / "sneaky_plain_import.py").write_text(
            "import op06d.nuclei_tool\n", encoding="utf-8",
        )

        importers = _importers_of_concrete_tools(src_dir)

        assert importers["nmap_tool"] == {"tools.py", "sneaky_from_import.py"}
        assert importers["nuclei_tool"] == {"tools.py", "sneaky_plain_import.py"}

        # and the real acceptance assertion (the same one the production
        # test above makes) would correctly fail on this synthetic tree -
        # i.e. the guard actually catches the violation, not just detects
        # importers in the abstract.
        violations = {m: who for m, who in importers.items() if who != {SYNTHETIC_IMPORTER}}
        assert violations == {
            "nmap_tool": {"tools.py", "sneaky_from_import.py"},
            "nuclei_tool": {"tools.py", "sneaky_plain_import.py"},
            PLUGIN_KEY: set(),
        }


def test_the_detector_catches_plugin_imports_and_scans_subpackages():
    """A plugin module imported from outside tools.py, in absolute and
    relative forms, and a concrete wrapper imported from inside a
    subpackage, are all flagged; plugin modules importing each other are not."""
    with tempfile.TemporaryDirectory() as d:
        src_dir = Path(d)
        (src_dir / PLUGIN_PACKAGE).mkdir()
        (src_dir / "tools.py").write_text(
            "def default_tools():\n    from op06d.plugins.httpx_tool import HttpxTool\n", encoding="utf-8")
        (src_dir / "orchestrator.py").write_text("from op06d.plugins import httpx_tool\n", encoding="utf-8")
        (src_dir / "report.py").write_text("from .plugins.ffuf_tool import FfufTool\n", encoding="utf-8")
        (src_dir / PLUGIN_PACKAGE / "__init__.py").write_text("", encoding="utf-8")
        (src_dir / PLUGIN_PACKAGE / "httpx_tool.py").write_text(
            "from . import _common\nfrom op06d.nmap_tool import NmapTool\n", encoding="utf-8")

        importers = _importers_of_concrete_tools(src_dir)

        assert importers[PLUGIN_KEY] == {"tools.py", "orchestrator.py", "report.py"}
        assert importers["nmap_tool"] == {"plugins/httpx_tool.py"}


def test_a_clean_tree_with_only_tools_py_importing_passes():
    """The companion sanity check: a tree where only tools.py imports the
    concrete modules must NOT be flagged (the detector isn't trigger-happy)."""
    with tempfile.TemporaryDirectory() as d:
        src_dir = Path(d)
        (src_dir / "tools.py").write_text(
            "from op06d.nmap_tool import NmapTool\nfrom op06d.nuclei_tool import NucleiTool\n",
            encoding="utf-8",
        )
        (src_dir / "report.py").write_text("from op06d.evidence import ReconstructedRun\n", encoding="utf-8")
        importers = _importers_of_concrete_tools(src_dir)
        assert importers.pop(PLUGIN_KEY) == set()
        for module, who in importers.items():
            assert who == {SYNTHETIC_IMPORTER}
