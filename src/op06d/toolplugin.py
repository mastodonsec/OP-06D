# SPDX-License-Identifier: AGPL-3.0-or-later
"""What a tool plugin declares, and the frozen registry that holds them.

A ``ToolPlugin`` describes one tool to the rest of OP-06D: how to build it,
how to normalize its findings, what the report says about it, what the image
records for it, how the severity mapping names it and which steps it adds to
the fixed plan. It never holds a tool instance. ``op06d.registry`` lists the
shipped plugins in a pinned tuple and builds the toolbox's tools from them;
the built tools live only inside ``GatedToolbox``.

Core modules reach the plugins through ``active_registry()`` and never import
a plugin module. ``build`` is called only by ``op06d.registry.build_tools``
(a chokepoint test enforces it). docs/plugin-boundary.md describes the rules.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Callable, Iterator, Mapping, Sequence

from op06d.egress import REFUSAL_CODES as EGRESS_REFUSAL_CODES

if TYPE_CHECKING:  # annotations only: nothing here imports a tool at run time
    from op06d.engagement import Credential, Engagement, Intensity
    from op06d.remote import RecoveryRequest, RemoteHandle, RemoteRequest
    from op06d.tools import Tool

# How a fixed-plan step picks its targets from the scope.
PER_ADDRESS = "address"  # once per resolved address; a listed range is scanned as a range
PER_ENTRY = "entry"      # per listed hostname and IP by intensity.name_and_ip; ranges are not scanned

_EMPTY: Mapping[str, Any] = MappingProxyType({})


class FrozenRegistryError(TypeError):
    """A registry cannot be changed once it is built."""


@dataclass(frozen=True)
class BuildContext:
    """What ``ToolPlugin.build`` gets. ``template_dir`` and ``templates_pin`` are
    the run's ``--template-dir`` and ``--templates-pin``; ``options`` holds
    keyword overrides per plugin name, for tests and lab scripts."""

    engagement: "Engagement"
    template_dir: str | None = None
    templates_pin: str = ""
    options: Mapping[str, Mapping[str, Any]] = field(default_factory=lambda: _EMPTY)
    # The engagement's tool_credentials this plugin declares (LongRunning.credential_names),
    # by name. build_tools fills it per plugin, so a plugin never gets another's credential.
    credentials: Mapping[str, "Credential"] = field(default_factory=lambda: _EMPTY)

    def options_for(self, name: str) -> dict[str, Any]:
        return dict(self.options.get(name) or {})

    def credential(self, name: str) -> "Credential | None":
        """The credential the engagement gives under ``name``, or None."""
        return self.credentials.get(name)


@dataclass(frozen=True)
class PlanStep:
    """One action a plugin adds to the fixed plan for each target it picks.

    ``per`` is ``PER_ADDRESS`` or ``PER_ENTRY``. ``range_reason`` is the reason
    for a listed range (``PER_ADDRESS`` only); None means the step does not
    scan ranges. ``grouped_verb`` says, in the report's address note, what the
    tool did once per address ("port-scanned"), for a run whose stored address
    groups say it ran once per address."""

    per: str
    parameters: Mapping[str, Any]
    reason: str
    range_reason: str | None = None
    grouped_verb: str = "scanned"


@dataclass(frozen=True)
class LongRunning:
    """What a long-running remote tool adds to its plugin: a separate service
    driven over an API (a vulnerability manager), whose scans take hours. The
    toolbox drives it (``op06d.remote``); docs/long-running-tools.md describes
    every field.

    ``handle_factory(tool, request)`` builds the ``op06d.remote.RemoteHandle``
    for one action from the plugin's tool and the ``RemoteRequest`` (the
    pinned address, the parameters, the mapped limits, the deadline); it
    makes no network call. ``min_run_seconds``: the least time a scan needs.
    ``stop_lead_seconds``: how long before the deadline the toolbox asks the
    remote task to stop; at least ``op06d.remote.MIN_STOP_LEAD_S``. With less
    than ``min_run_seconds + stop_lead_seconds`` left before the deadline the
    action is refused as ``window_too_short``.
    ``rate_mapping(intensity)``: a pure function from the engagement's
    intensity to the tool's own limits (``{"max_hosts": 1, "max_checks": 4}``).
    ``rate_floor``: the lowest ``max_rps`` it runs at; below it the action is
    refused as ``rate_below_floor``. ``has_packet_rate_cap``: False when the
    tool cannot be held to a packets-per-second rate; then it runs only when
    the engagement lists it in ``intensity.allow_uncapped`` (pre-approved, no
    prompt for that reason), and is refused as ``uncapped_not_authorized``
    otherwise. ``credential_names``: the ``tool_credentials``
    names it accepts. ``recovery_stop(request)``: stops a remote task a
    run left behind (``op06d runs --close``) and says how it ended.
    ``poll_interval_s``: seconds between status polls. ``max_result_rows`` and
    ``max_result_bytes``: the results kept per action, at most (and by
    default) ``op06d.remote.MAX_RESULT_ROWS`` and ``MAX_RESULT_BYTES``.
    ``readiness(engagement)``: the service's own readiness check, run on its
    own with no scan (``op06d preflight``): ``(op06d.remote.READY | NOT_READY |
    CANNOT_ASK, lines)``; it only reads, and creates nothing on the service."""

    handle_factory: Callable[[Any, "RemoteRequest"], "RemoteHandle"]
    min_run_seconds: int
    stop_lead_seconds: int
    rate_mapping: Callable[["Intensity"], Mapping[str, Any]]
    rate_floor: int
    recovery_stop: Callable[["RecoveryRequest"], str]
    has_packet_rate_cap: bool = False
    credential_names: tuple[str, ...] = ()
    poll_interval_s: float = 30.0
    max_result_rows: int | None = None
    max_result_bytes: int | None = None
    readiness: Callable[[Any], tuple[str, list[str]]] | None = None

    def __post_init__(self) -> None:
        from op06d.remote import MAX_RESULT_BYTES, MAX_RESULT_ROWS, MIN_STOP_LEAD_S

        object.__setattr__(self, "credential_names", tuple(self.credential_names))
        for key, cap in (("max_result_rows", MAX_RESULT_ROWS), ("max_result_bytes", MAX_RESULT_BYTES)):
            value = getattr(self, key)
            if value is None:
                object.__setattr__(self, key, cap)
            elif isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= cap:
                raise ValueError(f"long-running {key} must be an integer from 1 to {cap}, got {value!r}")
        for key in ("min_run_seconds", "stop_lead_seconds", "rate_floor"):
            value = getattr(self, key)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"long-running {key} must be a positive integer, got {value!r}")
        if self.stop_lead_seconds < MIN_STOP_LEAD_S:
            raise ValueError(f"long-running stop_lead_seconds must be at least {MIN_STOP_LEAD_S} (the deadline "
                             f"stop lead plus the terminate grace), got {self.stop_lead_seconds}")
        if isinstance(self.poll_interval_s, bool) or not self.poll_interval_s > 0:
            raise ValueError(f"long-running poll_interval_s must be positive, got {self.poll_interval_s!r}")
        for name in self.credential_names:
            if not isinstance(name, str) or not name.isidentifier():
                raise ValueError(f"credential name {name!r} must be an identifier")
        for key in ("handle_factory", "rate_mapping", "recovery_stop"):
            if not callable(getattr(self, key)):
                raise ValueError(f"long-running {key} must be callable")


RATE_BELOW_FLOOR = "rate_below_floor"  # refusal code: max_rps under a long-running tool's floor
# Refusal code: a tool without a packets-per-second cap that the engagement does not
# list in intensity.allow_uncapped.
UNCAPPED_NOT_AUTHORIZED = "uncapped_not_authorized"


Normalizer = Callable[..., tuple[list[Any], list[Any]]]
# What one finding shows of an HTTP response on its host and port: "scheme"
# ("http" or "https"), "port" (int), and when the tool records them "status"
# (int) and "location" (the Location header, never followed); "panel" (bool)
# when the finding is a login or administration panel.
HttpObservation = Mapping[str, Any]
FindingView = Callable[[str, "int | None", "str | None", dict[str, Any]],
                       tuple[str, list[tuple[str, str]], dict[str, Any]]]


@dataclass(frozen=True, eq=False)  # compared and hashed by identity: one object per plugin
class ToolPlugin:
    """One tool, as the rest of OP-06D sees it.

    Required: ``name`` (the action's ``tool``), ``plan_order`` (where its plan
    steps and its tool sit among the plugins), ``build`` (the only way the tool
    is constructed; None leaves the tool out of this run), ``normalize``
    (``(findings, *, provenance, in_scope, severity_mapping) -> (findings,
    issues)``), ``label`` (what the report calls one action, from its
    parameters) and ``coverage_text`` (what one completed action assessed,
    from the coverage facts the tool recorded).

    Optional: ``plan_steps`` for the fixed planner; ``status_causes`` (plain
    words for the tool's own failure statuses); ``refusal_limitations`` (a
    refusal code the tool gives before it runs, such as ``no_open_ports``,
    and the Limitations entry kind the report lists it under);
    ``once_per_run_issue_kinds``
    (issues the report lists once however many actions stored them);
    ``stderr_issue_kind`` (the issue that keeps the tool's raw stderr as
    evidence); ``skipped_hosts`` (``(issue kind, detail) -> hosts`` the tool
    skipped while still finishing ok) and ``limitation_detail`` (``(kind,
    detail, planner) -> detail`` as the report shows it); ``url_coverage``
    (its coverage may name the URLs it assessed); ``finding_view`` and
    ``references`` / ``references_label`` (how the report shows its findings);
    ``toolchain_keys`` (keys the image's toolchain file carries for it) and
    ``version_lines`` (its ``op06d --version`` lines from them);
    ``version_keys`` (the run's recorded tool versions it shows, the first
    being its own version) and ``version_display`` (its Methodology line);
    ``run_versions`` (``coverages -> {key: version}``: versions a remote
    service reported during the run, from the coverage of the tool's executed
    actions; the report adds them to the run's tool versions and shows them
    with ``version_display``);
    ``severity_source`` with ``severity_rule_keys`` and ``severity_rule``
    (its rules in the severity mapping); ``http_observation`` (what one of its
    findings shows of an HTTP response, for the run-level cleartext-HTTP
    rules); ``decline_examples`` (louder variants the LLM planner is told not
    to propose after a decline); ``fixed_plan_only`` (the tool runs only as a
    step of the fixed plan: a run with the LLM planner leaves it out of its
    toolbox, so the model is never offered it and an action that names it is
    refused as an unknown tool); ``performs`` (items of the report's
    not-performed list, ``op06d.report.NOT_PERFORMED``, that a completed
    action of the tool covers: the report leaves them out of a run in which
    one completed); ``performs_from`` (``findings -> items``: the same list,
    for an item the tool covers only in some runs, read from its stored
    findings); ``coverage_from`` (``findings -> text``: a sentence or more
    after ``coverage_text``, from the findings one action stored);
    ``login_note`` (long-running plugins only: the tool's own checks can make
    a login attempt. ``findings -> text``: what the report's approach text
    says about it once a scan of the tool was started in the run);
    ``long_running`` (a ``LongRunning``: the tool is a remote
    service the toolbox drives through a remote handle; it must be
    ``fixed_plan_only``, and its ``rate_below_floor`` refusal, and without a
    packets-per-second cap its ``uncapped_not_authorized`` refusal, are listed
    under ``<name>_not_run`` unless ``refusal_limitations`` names another kind);
    ``check_options`` (``(options, credential names) -> options``: checks the
    engagement file's ``tool_options.<name>`` entry, given the names under
    ``tool_credentials``, and raises ``ValueError`` for a bad one; a plugin
    without it accepts no entry) and ``opt_in`` (the tool is built and
    planned only for an engagement whose ``tool_options`` names it; it needs
    ``check_options``); ``methodology`` (``(coverages, findings) -> lines``:
    the report's Methodology lines for the tool, from the coverage facts of
    its executed actions and its stored findings) and ``egress_gateway``
    (the tool's packets leave only through the OpenVAS egress gateway,
    ``op06d.egress``: the toolbox refuses each action unless the gateway holds
    this run's allowlist and the egress check passed, and its refusals are
    listed under ``<name>_not_run``; needs a long-running, opt-in plugin);
    ``health_signals`` (``findings -> signals``: what one result of the tool
    says about the target's health, as data, ``op06d.target_health``; the
    toolbox calls it after every action that ran, ok or not, and decides from
    the signals whether the address is suspect or degraded. Pure: no process,
    network or file use);
    ``web_facts`` (``(coverage, findings) -> facts``: what one executed action
    shows of each web service, from its coverage facts and the findings it
    stored, for ``op06d.default_answer``. Each fact is a dict with ``scheme``
    and ``port``, and either ``root``, the answer to the base URL as
    ``{"status", "title", "certificate"}`` (the certificate's subject common
    name), or a path search: ``url``, ``searched`` (it ran to its end there),
    ``paths`` (how many it found), ``requests`` and ``errors``)."""

    name: str
    plan_order: int
    build: Callable[[BuildContext], "Tool | None"]
    normalize: Normalizer
    label: Callable[[Mapping[str, Any]], str]
    coverage_text: Callable[["Mapping[str, Any] | None"], str]
    plan_steps: tuple[PlanStep, ...] = ()
    status_causes: Mapping[str, str] = field(default_factory=lambda: _EMPTY)
    refusal_limitations: Mapping[str, str] = field(default_factory=lambda: _EMPTY)
    once_per_run_issue_kinds: frozenset[str] = frozenset()
    stderr_issue_kind: str | None = None
    skipped_hosts: Callable[[str, str], "str | None"] | None = None
    limitation_detail: Callable[[str, str, str], str] | None = None
    url_coverage: bool = False
    finding_view: FindingView | None = None
    references: Callable[[list[str], list[str], "str | None"], list[str]] | None = None
    references_label: str = "References"
    toolchain_keys: tuple[str, ...] = ()
    version_keys: tuple[str, ...] = ()
    version_display: Callable[[Mapping[str, Any]], str] | None = None
    version_lines: Callable[[Mapping[str, str]], list[str]] | None = None
    run_versions: Callable[[list[Mapping[str, Any]]], Mapping[str, str]] | None = None
    severity_source: str | None = None
    severity_rule_keys: tuple[str, ...] = ()
    severity_rule: Callable[[dict, str, dict], Any] | None = None
    http_observation: Callable[[Any], "HttpObservation | None"] | None = None
    decline_examples: str | None = None
    fixed_plan_only: bool = False
    performs: tuple[str, ...] = ()
    performs_from: Callable[[list[Any]], Sequence[str]] | None = None
    coverage_from: Callable[[list[Any]], str] | None = None
    login_note: Callable[[list[Any]], str] | None = None
    long_running: LongRunning | None = None
    check_options: Callable[[Mapping[str, Any], frozenset[str]], Mapping[str, Any]] | None = None
    opt_in: bool = False
    methodology: Callable[[list[Mapping[str, Any]], list[Any]], list[str]] | None = None
    egress_gateway: bool = False
    health_signals: Callable[[Any], Sequence[Mapping[str, Any]]] | None = None
    web_facts: Callable[["Mapping[str, Any] | None", list[Any]], Sequence[Mapping[str, Any]]] | None = None

    def __post_init__(self) -> None:
        if not self.name or not self.name.isidentifier():
            raise ValueError(f"plugin name {self.name!r} must be a non-empty identifier")
        if self.opt_in and self.check_options is None:
            raise ValueError(f"plugin {self.name}: an opt-in plugin needs check_options")
        if self.login_note is not None and self.long_running is None:
            raise ValueError(f"plugin {self.name}: login_note needs a long-running plugin")
        object.__setattr__(self, "status_causes", MappingProxyType(dict(self.status_causes)))
        refusals = dict(self.refusal_limitations)
        if self.long_running is not None:
            if not isinstance(self.long_running, LongRunning):
                raise ValueError(f"plugin {self.name}: long_running must be a LongRunning")
            if not self.fixed_plan_only:
                raise ValueError(f"plugin {self.name}: a long-running plugin must be fixed_plan_only")
            refusals.setdefault(RATE_BELOW_FLOOR, f"{self.name}_not_run")
            if not self.long_running.has_packet_rate_cap:
                refusals.setdefault(UNCAPPED_NOT_AUTHORIZED, f"{self.name}_not_run")
        if self.egress_gateway:
            if self.long_running is None or not self.opt_in:
                raise ValueError(f"plugin {self.name}: egress_gateway needs a long-running, opt-in plugin")
            for code in EGRESS_REFUSAL_CODES:
                refusals.setdefault(code, f"{self.name}_not_run")
        object.__setattr__(self, "refusal_limitations", MappingProxyType(refusals))
        for key in ("plan_steps", "toolchain_keys", "version_keys", "severity_rule_keys", "performs"):
            object.__setattr__(self, key, tuple(getattr(self, key)))
        for step in self.plan_steps:
            if step.per not in (PER_ADDRESS, PER_ENTRY):
                raise ValueError(f"plugin {self.name}: plan step per={step.per!r}")
        if self.fixed_plan_only and not self.plan_steps:
            raise ValueError(f"plugin {self.name}: fixed_plan_only needs a fixed-plan step")

    def enabled_for(self, engagement: "Engagement") -> bool:
        """Whether this engagement builds and plans the tool: always, unless the
        plugin is opt-in and the engagement's ``tool_options`` does not name it."""
        return not self.opt_in or engagement.tool_options_for(self.name) is not None


class Registry:
    """An ordered, immutable set of plugins (by ``plan_order``). It holds
    descriptions, never tool instances; it has no way to add, remove or
    replace a plugin once built."""

    __slots__ = ("_plugins", "_by_name")

    def __init__(self, plugins: Sequence[ToolPlugin]) -> None:
        ordered = tuple(sorted(plugins, key=lambda p: (p.plan_order, p.name)))
        names = [p.name for p in ordered]
        if len(set(names)) != len(names):
            raise ValueError(f"plugin names must be unique: {names}")
        orders = [p.plan_order for p in ordered]
        if len(set(orders)) != len(orders):
            raise ValueError(f"plugin plan_order values must be unique: {orders}")
        object.__setattr__(self, "_plugins", ordered)
        object.__setattr__(self, "_by_name", MappingProxyType({p.name: p for p in ordered}))

    def __setattr__(self, name: str, value: object) -> None:
        raise FrozenRegistryError("the tool registry is frozen once built")

    def __delattr__(self, name: str) -> None:
        raise FrozenRegistryError("the tool registry is frozen once built")

    @property
    def plugins(self) -> tuple[ToolPlugin, ...]:
        return self._plugins

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(p.name for p in self._plugins)

    def get(self, name: object) -> ToolPlugin | None:
        return self._by_name.get(name) if isinstance(name, str) else None

    def __iter__(self) -> Iterator[ToolPlugin]:
        return iter(self._plugins)

    def __len__(self) -> int:
        return len(self._plugins)

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and name in self._by_name

    # --- lookups the core uses ---------------------------------------------------

    def with_steps(self, per: str) -> list[tuple[ToolPlugin, PlanStep]]:
        return [(p, s) for p in self._plugins for s in p.plan_steps if s.per == per]

    def status_cause(self, status: str) -> str | None:
        for p in self._plugins:
            if status in p.status_causes:
                return p.status_causes[status]
        return None

    def refusal_limitation(self, tool: object, reason: str) -> tuple[str, str] | None:
        """``(issue kind, text)`` for an action of ``tool`` refused before it
        ran with ``deny: <code>: <text>``, when ``tool``'s plugin lists
        ``<code>`` in its ``refusal_limitations``; else None."""
        plugin = self.get(tool)
        if plugin is None or not reason.startswith("deny: "):
            return None
        code, _, text = reason[len("deny: "):].partition(": ")
        kind = plugin.refusal_limitations.get(code)
        return (kind, text.strip()) if kind and text.strip() else None

    def once_per_run_issue_kinds(self) -> frozenset[str]:
        return frozenset().union(*(p.once_per_run_issue_kinds for p in self._plugins))

    def toolchain_keys(self) -> tuple[str, ...]:
        keys: list[str] = []
        for p in self._plugins:
            keys += [k for k in p.toolchain_keys if k not in keys]
        return tuple(keys)

    def version_keys(self) -> tuple[str, ...]:
        """Each plugin's own version key: the first of its version keys."""
        return tuple(p.version_keys[0] for p in self._plugins if p.version_keys)

    def credential_names(self) -> dict[str, str]:
        """Every ``tool_credentials`` name a plugin declares, and that plugin's name."""
        return {c: p.name for p in self._plugins if p.long_running is not None
                for c in p.long_running.credential_names}

    def severity_sources(self) -> dict[str, ToolPlugin]:
        return {p.severity_source: p for p in self._plugins
                if p.severity_source and p.severity_rule is not None}


def active_registry() -> Registry:
    """The registry this process runs with: ``op06d.registry.REGISTRY``. Read at
    call time, so the core never imports a plugin module itself."""
    from op06d.registry import REGISTRY

    return REGISTRY
