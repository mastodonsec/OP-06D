# SPDX-License-Identifier: AGPL-3.0-or-later
"""Gate chokepoint test fixture: a long-running remote plugin that keeps every rule.

Positive fixture for tests/test_gate_chokepoint.py, checked as a module in
src/op06d/plugins/: its remote handle (a RemoteHandle subclass) and its
recovery stop open connections to the service; the tool's hooks, the handle
factory and the normalizer have no side effects. It must pass every check.
Parsed, never imported.
"""

from op06d.remote import RemoteHandle, RemoteStatus
from op06d.toolplugin import PER_ADDRESS, LongRunning, PlanStep, ToolPlugin
from op06d.tools import Risk


class GmpTool:
    name = "gmp"
    description = "A vulnerability scan on a remote service."
    risk = Risk.ACTIVE_RECON
    destructive = False
    allowed_parameters = frozenset({"config"})

    def __init__(self, credential=None):
        self.credential = credential

    def validate_parameters(self, parameters):
        return None

    def refusal_for(self, parameters):
        return None


class GmpHandle(RemoteHandle):
    def __init__(self, tool, request):
        self.request = request
        self.credential = tool.credential
        self.endpoint_ref = "gmp://scanner.example:9390"
        self.config_name = "full"
        self.task_id = None

    def targets(self):
        return [self.request.target]

    def _send(self, command):
        import socket

        with socket.create_connection(("scanner.example", 9390), timeout=30) as conn:
            conn.sendall(command.encode())
            return conn.recv(65536).decode()

    def create(self, targets):
        self.task_id = self._send(f"create {','.join(targets)}")
        return self.task_id

    def start(self):
        self._send(f"start {self.task_id}")

    def status(self):
        return RemoteStatus(self._send(f"status {self.task_id}"))

    def results(self):
        return []

    def stop_remote(self):
        self._send(f"stop {self.task_id}")


def stop_left_task(request):
    import socket

    with socket.create_connection(("scanner.example", 9390), timeout=30) as conn:
        conn.sendall(f"stop {request.task_id}".encode())
    return "stopped"


def normalize(findings, *, provenance, in_scope=None, severity_mapping=None):
    return [], []


def build(context):
    return GmpTool(context.credential("gmp"))


PLUGIN = ToolPlugin(
    name="gmp", plan_order=30, build=build, normalize=normalize, label=lambda p: "remote scan",
    coverage_text=lambda c: "the remote scan.",
    plan_steps=(PlanStep(PER_ADDRESS, {}, reason="recon: remote scan"),), fixed_plan_only=True,
    long_running=LongRunning(handle_factory=GmpHandle, min_run_seconds=600, stop_lead_seconds=120,
                             rate_mapping=lambda intensity: {"max_hosts": 1}, rate_floor=5,
                             recovery_stop=stop_left_task, credential_names=("gmp",)),
)
