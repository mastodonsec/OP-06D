# SPDX-License-Identifier: AGPL-3.0-or-later
"""The fixed planner's targets: each address is port-scanned once.

A scope often lists one host by name and by address. Scanning every entry
would scan that host twice for the same results. ``plan_targets`` groups the
in-scope entries that resolve to the same address and plans each registered
plugin's ``plan_steps`` (``op06d.registry``), in plugin order:

* a ``PER_ADDRESS`` step (nmap) once per address. A step that scans ranges
  scans a listed range as a range, so an address inside it (and a smaller
  range inside it) gets no separate action from that step; a step that does
  not scan ranges still runs once on each listed address inside one.
* a ``PER_ENTRY`` step (httpx, ffuf, nuclei) per entry, by the engagement's
  ``intensity.name_and_ip``: ``once`` (default) runs it on each listed
  hostname and skips a listed IP that a listed hostname resolves to (the
  hostname reaches the named virtual host); ``both`` runs it on each hostname
  and on the IP (its default virtual host). Ranges are not scanned, and no
  name is guessed: only listed names are requested.

Actions follow the order of the scope's entries, each entry's steps in plugin
order. The port scan that covers an address (its own, or the scan of the range
that contains it) comes before every other action on that address: when an
entry is listed before its range, the range's scan moves in front of it.

An opt-in plugin (``ToolPlugin.opt_in``) is planned only for an engagement
whose ``tool_options`` names it; otherwise neither its actions nor its name
appear in the plan, its notices or its stored address groups.

Addresses come from ``Gate.preview``: the gate's own resolve-once pin, so the
plan and enforcement see the same address. An entry the gate would refuse
(window closed, out of scope) is planned as itself and refused at the gate as
usual. Planning allows nothing: every action still goes through
``GatedToolbox.execute``.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any, Callable

from op06d.engagement import Engagement
from op06d.toolplugin import PER_ADDRESS, PER_ENTRY, PlanStep, Registry, ToolPlugin, active_registry
from op06d.tools import ToolAction

# target -> the addresses the gate would hand a tool, () for an IP/CIDR, None if refused.
Preview = Callable[[str], "tuple[str, ...] | None"]


def _ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _join(items: tuple[str, ...] | list[str]) -> str:
    items = list(items)
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


@dataclass(frozen=True)
class AddressGroup:
    """Scope entries that share one address (or one range inside another)."""

    address: str
    entries: tuple[str, ...]
    address_target: str | None  # the entry range-scanning PER_ADDRESS steps run against; None when a listed range covers it
    covering_range: str | None
    entry_targets: tuple[str, ...]  # the entries PER_ENTRY steps run against
    skipped_ips: tuple[str, ...]  # listed IPs PER_ENTRY steps do not scan (name_and_ip: once)
    opted_in: frozenset[str] = frozenset()  # the opt-in plugins this engagement enables

    def notice(self) -> str:
        names = _join(self.entries)
        if len(self.entries) > 1:
            subject = f"scope: {names} resolve to the same address"
            if self.covering_range:
                subject += f", inside {self.covering_range}"
        else:
            subject = f"scope: {names} is inside {self.covering_range}"
        registry = active_registry()
        once = [(f"{p.name} scans it as part of {self.covering_range}"
                  if self.covering_range and _scans_ranges(p) else f"{p.name} scans it once")
                for p in _step_plugins(registry, PER_ADDRESS, self.opted_in)
                if _scans_ranges(p) or "/" not in self.address]
        parts = [", ".join(once)] if once else []
        per_entry = [p.name for p in _step_plugins(registry, PER_ENTRY, self.opted_in)]
        if self.entry_targets and per_entry:
            n = len(self.entry_targets)
            each = "each scan" if len(per_entry) > 1 else "scans"
            if len(self.entries) > 1 and n == len(self.entries):
                text = (f"{_join(per_entry)} {each} {'both' if n == 2 else f'all {n}'} "
                        f"({n} runs{' each' if len(per_entry) > 1 else ''} for this address)")
            else:
                text = f"{_join(per_entry)} {each} {_join(self.entry_targets)}"
            if self.skipped_ips:
                text += (f" ({_join(self.skipped_ips)} default vhost not scanned; "
                         "set name_and_ip: both to include it)")
            parts.append(text)
        return "; ".join([subject, *parts])

    def _entry_target(self) -> str | None:
        """The entry a PER_ADDRESS step that does not scan ranges runs on."""
        return None if "/" in self.address else self.entries[0]

    def as_dict(self) -> dict[str, Any]:
        """As stored with the run: each plugin's targets under ``<name>_target``
        (PER_ADDRESS) or ``<name>_targets`` (PER_ENTRY)."""
        registry = active_registry()
        out: dict[str, Any] = {"address": self.address, "entries": list(self.entries)}
        out.update({f"{p.name}_target": self.address_target if _scans_ranges(p) else self._entry_target()
                    for p in _step_plugins(registry, PER_ADDRESS, self.opted_in)})
        out["covering_range"] = self.covering_range
        out.update({f"{p.name}_targets": list(self.entry_targets) for p in _step_plugins(registry, PER_ENTRY, self.opted_in)})
        out["skipped_ips"] = list(self.skipped_ips)
        return out


def _scans_ranges(plugin: ToolPlugin) -> bool:
    """Whether the plugin's PER_ADDRESS step scans a listed range as a range."""
    return any(s.per == PER_ADDRESS and s.range_reason is not None for s in plugin.plan_steps)


def _step_plugins(registry: Registry, per: str, opted_in: frozenset[str]) -> list[ToolPlugin]:
    """The plugins with a plan step of kind ``per``, in plugin order; an opt-in
    plugin only when it is in ``opted_in``."""
    return list(dict.fromkeys(p for p, _ in registry.with_steps(per) if not p.opt_in or p.name in opted_in))


@dataclass(frozen=True)
class TargetPlan:
    mode: str
    actions: tuple[ToolAction, ...]
    groups: tuple[AddressGroup, ...]  # only groups that changed what is scanned
    opted_in: frozenset[str] = frozenset()  # the opt-in plugins this engagement enables

    def plan_line(self) -> str:
        """``plan: 1 nmap + 2 httpx + 2 ffuf + 2 nuclei``: actions per plugin with
        plan steps, in plugin order."""
        counts = [f"{sum(a.tool == p.name for a in self.actions)} {p.name}"
                  for p in active_registry().plugins
                  if p.plan_steps and (not p.opt_in or p.name in self.opted_in)]
        return f"plan: {' + '.join(counts)}"

    def as_dict(self) -> dict[str, Any]:
        return {"name_and_ip": self.mode, "groups": [g.as_dict() for g in self.groups]}


def _action(plugin: ToolPlugin, step: PlanStep, entry: str) -> ToolAction:
    reason = step.range_reason if "/" in entry and step.range_reason else step.reason
    return ToolAction(plugin.name, entry, dict(step.parameters), reason=reason)


def opted_in_for(engagement: Engagement) -> frozenset[str]:
    """The opt-in plugins ``engagement`` enables (its ``tool_options`` names them)."""
    return frozenset(p.name for p in active_registry() if p.opt_in and p.enabled_for(engagement))


def plan_targets(engagement: Engagement, preview: Preview | None = None) -> TargetPlan:
    """Plan the registered plugins' steps for ``engagement.scope.in_scope``.
    Without ``preview`` nothing is resolved, so nothing is grouped: each step
    once per hostname or IP, and each range-capable PER_ADDRESS step once per
    range. A ``*.`` wildcard is a scope pattern, not a host, so it is not
    scanned; a PER_ENTRY step cannot target a range."""
    mode = engagement.intensity.name_and_ip
    registry = active_registry()
    opted_in = opted_in_for(engagement)
    look: Preview = preview or (lambda target: None)
    entries = list(dict.fromkeys(engagement.scope.in_scope))

    ranges = [(e, ipaddress.ip_network(e)) for e in entries if "/" in e and look(e) is not None]

    def covering(net, exclude: str | None = None) -> str | None:
        for entry, outer in ranges:
            if entry != exclude and outer.version == net.version and net.subnet_of(outer):
                return entry
        return None

    groups: list[AddressGroup] = []
    nested: dict[str, AddressGroup] = {}
    for entry, net in ranges:
        outer = covering(net, exclude=entry)
        if outer:
            nested[entry] = AddressGroup(entry, (entry,), None, outer, (), (), opted_in)

    by_address: dict[str, list[str]] = {}
    for entry in entries:
        if "/" in entry or entry.startswith("*."):
            continue
        resolved = look(entry)
        if resolved is None:
            continue
        addr = _ip(entry) if _ip(entry) is not None else (_ip(resolved[0]) if resolved else None)
        if addr is not None:
            by_address.setdefault(str(addr), []).append(entry)

    member: dict[str, AddressGroup] = {}
    for address, members in by_address.items():
        hosts = tuple(e for e in members if _ip(e) is None)
        ips = tuple(e for e in members if _ip(e) is not None)
        outer = covering(ipaddress.ip_network(address))
        if mode == "both" or not hosts:
            per_entry, skipped = tuple(members), ()
        else:
            per_entry, skipped = hosts, ips
        group = AddressGroup(address, tuple(members), None if outer else members[0], outer, per_entry, skipped,
                             opted_in)
        for e in members:
            member[e] = group
        if len(members) > 1 or outer:
            groups.append(group)

    steps = [(p, s) for p in registry.plugins if not p.opt_in or p.name in opted_in for s in p.plan_steps]
    actions: list[ToolAction] = []
    scanned: set[str] = set()  # the ranges whose scan is already in the plan

    def scan_range(entry: str) -> None:
        if entry not in scanned:
            scanned.add(entry)
            actions.extend(_action(p, s, entry) for p, s in steps
                           if s.per == PER_ADDRESS and s.range_reason is not None and entry not in nested)

    for entry in entries:
        if entry.startswith("*."):
            continue
        if "/" in entry:
            scan_range(entry)
            continue
        group = member.get(entry)
        if group is not None and group.covering_range is not None:
            # The range may be listed later, and inside another range that is the one scanned.
            for outer, net in ranges:
                if outer not in nested and ipaddress.ip_address(group.address) in net:
                    scan_range(outer)
        for plugin, step in steps:
            if group is None:
                wanted = True
            elif step.per == PER_ADDRESS and step.range_reason is None:
                wanted = group.entries[0] == entry  # a range scan does not cover it
            elif step.per == PER_ADDRESS:
                wanted = group.address_target == entry
            else:
                wanted = entry in group.entry_targets
            if wanted:
                actions.append(_action(plugin, step, entry))

    ordered = sorted([*nested.values(), *groups], key=lambda g: entries.index(g.entries[0]))
    return TargetPlan(mode, tuple(actions), tuple(ordered), opted_in)
