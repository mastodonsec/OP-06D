# SPDX-License-Identifier: AGPL-3.0-or-later
"""Gate chokepoint test fixture: a tool starts a process only from run.

Negative fixture for tests/test_gate_chokepoint.py, checked as a module in
src/op06d/plugins/: the plugin's validate_parameters hook runs the binary,
through both run_subprocess and the runner it stored. The toolbox calls that
hook before the gate. Parsed, never imported.
"""

from op06d.tools import Risk, run_subprocess, tool_environment


class HttpxTool:
    name = "httpx"
    description = "Probes the target's web services with httpx."
    risk = Risk.ACTIVE_RECON
    destructive = False
    allowed_parameters = frozenset({"ports"})

    def __init__(self, *, runner=run_subprocess) -> None:
        self._runner = runner

    def validate_parameters(self, parameters):
        version = run_subprocess(["httpx", "-version"], 10.0, env=tool_environment(home="/tmp"))
        again = self._runner(["httpx", "-version"], 10.0, env=tool_environment(home="/tmp"))
        if version.returncode or again.returncode:
            return "httpx is not usable"
        return None

    def build_argv(self, target, parameters):
        return ["httpx", "-u", target, "-json"]

    def run(self, target, parameters, *, hostname=None, deadline=None):
        return self._runner(self.build_argv(target, parameters), 60.0, env=tool_environment(home="/tmp"))
