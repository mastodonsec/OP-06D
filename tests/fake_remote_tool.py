# SPDX-License-Identifier: AGPL-3.0-or-later
"""A fake long-running remote tool, for tests only (never in SHIPPED_PLUGINS).

``FakeService`` is an in-process scanning service: a task created for some
addresses progresses on a clock (a ``FakeClock`` the test moves, or the real
one), produces results as it passes their percent, and can be stopped. It
records every call with the thread that made it. ``PLUGIN`` uses every
long-running hook: a remote handle, the rate mapping and floor, no
packets-per-second cap, a credential, and a recovery stop that finds the
service again by its endpoint.
"""

from __future__ import annotations

import hashlib
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from op06d.normalize import Asset, Category, Finding, Severity
from op06d.remote import RecoveryRequest, RemoteHandle, RemoteRequest, RemoteStatus
from op06d.toolplugin import PER_ADDRESS, LongRunning, PlanStep, ToolPlugin
from op06d.tools import Risk

NAME = "fakescan"
ENDPOINT = "fake://scanner.test:9390"
SECRET = "s3cret-fake-gmp-password"


class FakeClock:
    def __init__(self, start: datetime | None = None) -> None:
        self.t = start or datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += timedelta(seconds=seconds)


@dataclass
class FakeTask:
    targets: tuple[str, ...]
    config: str
    limits: dict[str, Any]
    started_at: datetime | None = None
    stopped_at_percent: int | None = None
    state: str = "New"


@dataclass
class FakeService:
    """``duration_s``: seconds from start to 100%. ``planned``: results as
    ``(percent, host or None for the task's own target, port, name, severity)``."""

    clock: Callable[[], datetime] = field(default_factory=lambda: (lambda: datetime.now(timezone.utc)))
    duration_s: float = 600.0
    password: str = SECRET
    planned: list[tuple[int, str | None, int, str, str]] = field(default_factory=lambda: [
        (10, None, 22, "SSH server allows weak MAC algorithms", "low"),
        (60, None, 80, "Apache httpd outdated", "medium"),
        (95, None, 443, "TLS certificate expires soon", "info"),
    ])
    reachable: bool = True
    stop_gate: threading.Event | None = None  # set: stop() waits for it (a slow or hanging stop)
    stop_fails: bool = False
    leak_secret_in_errors: bool = False
    on_status: Callable[[int], None] | None = None  # called with the status call count
    tasks: dict[str, FakeTask] = field(default_factory=dict)
    calls: list[tuple[str, str]] = field(default_factory=list)  # (call, thread name)

    def _call(self, name: str, password: str | None = None) -> None:
        self.calls.append((name, threading.current_thread().name))
        if not self.reachable:
            raise ConnectionError(f"cannot reach {ENDPOINT}"
                                  + (f" (login {self.password})" if self.leak_secret_in_errors else ""))
        if password is not None and password != self.password:
            raise PermissionError("authentication failed")

    def login(self, password: str | None) -> None:
        self._call("login", password or "")

    def create(self, targets: tuple[str, ...], config: str, limits: dict[str, Any]) -> str:
        self._call("create")
        task_id = f"task-{len(self.tasks) + 1:04d}"
        self.tasks[task_id] = FakeTask(tuple(targets), config, dict(limits), state="New")
        return task_id

    def start(self, task_id: str) -> None:
        self._call("start")
        task = self.tasks[task_id]
        task.started_at, task.state = self.clock(), "Requested"

    def percent(self, task: FakeTask) -> int:
        if task.stopped_at_percent is not None:
            return task.stopped_at_percent
        if task.started_at is None:
            return 0
        done = (self.clock() - task.started_at).total_seconds() / self.duration_s
        return max(0, min(100, int(done * 100)))

    def status(self, task_id: str) -> tuple[str, int]:
        self._call("status")
        n = sum(1 for c, _ in self.calls if c == "status")
        if self.on_status is not None:
            self.on_status(n)
        task = self.tasks[task_id]
        percent = self.percent(task)
        if task.stopped_at_percent is not None:
            task.state = "Stopped"
        elif percent >= 100:
            task.state = "Done"
        elif percent > 0:
            task.state = "Running"
        return task.state, percent

    def results(self, task_id: str) -> list[dict[str, Any]]:
        self._call("results")
        task = self.tasks[task_id]
        reached = self.percent(task)
        return [{"host": host or task.targets[0], "port": port, "name": name, "severity": severity}
                for at, host, port, name, severity in self.planned if at <= reached]

    def stop(self, task_id: str) -> None:
        self._call("stop")
        if self.stop_gate is not None:
            self.stop_gate.wait(10)
        if self.stop_fails:
            raise RuntimeError("stop_task failed")
        task = self.tasks[task_id]
        if task.stopped_at_percent is None:
            task.stopped_at_percent = self.percent(task)
        task.state = "Stopped"

    def kill(self, task_id: str) -> None:
        self._call("kill")
        task = self.tasks[task_id]
        if task.stopped_at_percent is None:
            task.stopped_at_percent = self.percent(task)
        task.state = "Stopped"


# Recovery finds a service by its endpoint, as a real plugin reconnects to its host.
SERVICES: dict[str, FakeService] = {}


class FakeRemoteTool:
    name = NAME
    description = "remote vulnerability scan on a fake service (test-only)"
    risk = Risk.ACTIVE_RECON
    destructive = False
    allowed_parameters = frozenset({"config"})

    def __init__(self, service: FakeService | None = None, credential: Any = None,
                 submit: list[str] | None = None) -> None:
        self.service = service or FakeService()
        self.credential = credential
        self.submit = submit  # a target list other than the pinned address (the mismatch test)


class FakeHandle(RemoteHandle):
    """The plugin's remote handle: every call goes to the fake service."""

    def __init__(self, tool: FakeRemoteTool, request: RemoteRequest) -> None:
        self.service = tool.service
        self.credential = tool.credential
        self.request = request
        self.submit = tool.submit
        self.endpoint_ref = ENDPOINT
        self.config_name = str(request.parameters.get("config", "fake-full"))
        self.task_id: str | None = None
        self.closed = False

    def __getattribute__(self, name: str):
        # A closed handle's connection is gone: every remote call fails.
        if name in ("create", "start", "status", "results") and object.__getattribute__(self, "closed"):
            raise ConnectionError("the connection was closed")
        return object.__getattribute__(self, name)

    def targets(self) -> list[str]:
        return list(self.submit) if self.submit is not None else [self.request.target]

    def create(self, targets: tuple[str, ...]) -> str:
        self.service.login(self.credential.reveal() if self.credential is not None else None)
        self.task_id = self.service.create(targets, self.config_name, dict(self.request.limits))
        return self.task_id

    def start(self) -> None:
        self.service.start(self.task_id)

    def status(self) -> RemoteStatus:
        state, percent = self.service.status(self.task_id)
        return RemoteStatus(state, percent, state in ("Done", "Stopped"))

    def results(self) -> list[dict[str, Any]]:
        return self.service.results(self.task_id)

    def stop_remote(self) -> None:
        if self.task_id is not None:
            self.service.stop(self.task_id)

    def kill_remote(self) -> None:
        if self.task_id is not None:
            self.service.kill(self.task_id)

    def close(self) -> None:
        self.closed = True
        self.service.calls.append(("close", threading.current_thread().name))


def recovery_stop(request: RecoveryRequest) -> str:
    service = SERVICES.get(request.endpoint_ref)
    if service is None:
        raise ConnectionError(f"no route to {request.endpoint_ref}")
    credential = request.credentials.get(NAME)
    service.login(credential.reveal() if credential is not None else None)
    task = service.tasks.get(request.task_id)
    if task is None:
        return "not found on the service"
    if task.state in ("Done", "Stopped"):
        return f"already {task.state.lower()}"
    service.stop(request.task_id)
    return "stopped"


def _finding_id(host: str, port: int, name: str) -> str:
    return hashlib.sha256(f"{NAME}|{host}|{port}|{name}".encode()).hexdigest()[:16]


def normalize(findings, *, provenance, in_scope=None, severity_mapping=None):
    out = []
    for r in (findings or {}).get("results") or []:
        asset = Asset(ip=r["host"], port=r["port"], protocol="tcp")
        out.append(Finding(finding_id=_finding_id(r["host"], r["port"], r["name"]), source_tool=NAME,
                           category=Category.VULNERABILITY, title=r["name"], severity=Severity(r["severity"]),
                           asset=asset, provenance=provenance))
    return out, []


def coverage_text(coverage) -> str:
    if not coverage:
        return "what it covered was not recorded."
    return (f"the fake service's {coverage.get('config')} scan of {', '.join(coverage.get('hosts') or [])} "
            f"({coverage.get('results', 0)} result(s)).")


def rate_mapping(intensity) -> dict[str, int]:
    return {"max_hosts": 1, "max_checks": max(1, intensity.max_rps // 5)}


def build(context) -> FakeRemoteTool:
    options = context.options_for(NAME)
    return FakeRemoteTool(options.get("service"), context.credential(NAME), options.get("submit"))


LONG_RUNNING = LongRunning(
    handle_factory=FakeHandle,
    min_run_seconds=300,
    stop_lead_seconds=10,
    rate_mapping=rate_mapping,
    rate_floor=5,
    recovery_stop=recovery_stop,
    has_packet_rate_cap=False,
    credential_names=(NAME,),
    poll_interval_s=30.0,
)

PLUGIN = ToolPlugin(
    name=NAME,
    plan_order=25,
    build=build,
    normalize=normalize,
    label=lambda parameters: "remote vulnerability scan (fake)",
    coverage_text=coverage_text,
    plan_steps=(PlanStep(PER_ADDRESS, {}, reason="recon: remote vulnerability scan"),),
    fixed_plan_only=True,
    long_running=LONG_RUNNING,
)
