# SPDX-License-Identifier: AGPL-3.0-or-later
"""Load the bundled severity mapping (``severity_mapping.json``).

The file is reviewable data: rules that raise the severity of named nuclei
templates' findings, rules that rate nmap port findings for web services
served over HTTP without TLS, and a tag -> category table. ``op06d.normalize`` applies
it (``SeverityMapping``, ``apply_severity_mapping``) and stays free of I/O;
this module only reads and checks the file. A rule's ``source_tool`` names a
registered plugin (``op06d.registry``), which checks the rest of that rule.

Loading is fail-closed, like the false-positive list: a missing, unreadable
or non-JSON file, or one of the wrong shape, raises ``SeverityMappingError``
and the run refuses to start. A run never reports severities without the
mapping it was built with.
"""

from __future__ import annotations

import json
import os
from typing import Any

from op06d.normalize import Category, SeverityMapping, SeverityRule
from op06d.toolplugin import active_registry

__all__ = ["DEFAULT_SEVERITY_MAPPING_PATH", "SeverityMappingError", "load_severity_mapping"]

DEFAULT_SEVERITY_MAPPING_PATH = os.path.join(os.path.dirname(__file__), "severity_mapping.json")

# Keys every rule may carry; each plugin adds its own (ToolPlugin.severity_rule_keys).
_COMMON_RULE_KEYS = {"id", "source_tool", "condition", "severity", "category", "reason"}
_REQUIRED_RULE_KEYS = {"id", "source_tool", "condition", "severity", "reason"}
_TOP_KEYS = {"description", "rules", "tag_categories"}
_REFUSAL = "refusing to run rather than report severities without the mapping"


class SeverityMappingError(Exception):
    """The severity mapping could not be loaded. Fail-closed: the run must
    refuse to start rather than report severities without it."""


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _rule(entry: Any, where: str) -> SeverityRule:
    """A rule's common keys, checked here; then its source tool's plugin
    (``severity_source`` in the registry) checks and builds the rest."""
    sources = active_registry().severity_sources()
    if not isinstance(entry, dict):
        raise SeverityMappingError(f"{where} is not an object")
    rule_keys = _COMMON_RULE_KEYS.union(*(p.severity_rule_keys for p in sources.values()))
    unknown = sorted(set(entry) - rule_keys)
    if unknown:
        raise SeverityMappingError(f"{where} has unknown key(s) {unknown}")
    missing = sorted(k for k in _REQUIRED_RULE_KEYS if k not in entry)
    if missing:
        raise SeverityMappingError(f"{where} is missing {missing}")
    for key in ("id", "reason"):
        if not _text(entry[key]):
            raise SeverityMappingError(f"{where} needs a non-empty {key!r}")
    plugin = sources.get(entry["source_tool"]) if isinstance(entry["source_tool"], str) else None
    if plugin is None:
        raise SeverityMappingError(
            f"{where} has source_tool {entry['source_tool']!r}; expected one of {list(sources)}")
    category = entry.get("category")
    if "category" in entry and category not in {c.value for c in Category}:
        raise SeverityMappingError(f"{where} has unknown category {category!r}")
    common = dict(id=entry["id"].strip(), source_tool=entry["source_tool"],
                  category=Category(category) if category else None, reason=entry["reason"].strip())
    for other, owner in sources.items():
        misplaced = [k for k in owner.severity_rule_keys if k in entry and k not in plugin.severity_rule_keys]
        if other != plugin.severity_source and misplaced:
            raise SeverityMappingError(f"{where}: {misplaced} are used only in {other} rules")
    return plugin.severity_rule(entry, where, common)


def port_list(entry: dict, key: str, where: str) -> tuple[int, ...]:
    """A rule's optional list of port numbers under ``key`` (empty when absent)."""
    if key not in entry:
        return ()
    ports = entry[key]
    if (not isinstance(ports, list) or not ports
            or any(isinstance(p, bool) or not isinstance(p, int) or not 1 <= p <= 65535 for p in ports)):
        raise SeverityMappingError(f"{where}: {key!r} must be a non-empty list of port numbers (1-65535)")
    if len(set(ports)) != len(ports):
        raise SeverityMappingError(f"{where}: {key!r} lists a port twice")
    return tuple(ports)


def load_severity_mapping(path: str = DEFAULT_SEVERITY_MAPPING_PATH) -> SeverityMapping:
    """Read and check the mapping. Raises ``SeverityMappingError`` if the file
    is missing, unreadable or not JSON, or if it is not exactly the expected
    shape: a ``description`` string, a ``rules`` list and a ``tag_categories``
    object. Each rule needs ``id``, ``source_tool``, a known ``condition``, a
    ``severity``, an optional known ``category`` and a ``reason``. A nuclei
    rule also needs a non-empty ``template_ids`` list of exact ids (``value``
    with ``extracted_contains`` only) and a severity above info. An nmap rule
    takes no template ids, an nmap condition, any severity, and optionally
    ``ports`` or ``excluded_ports`` (not both). Rule ids are unique and a
    template id belongs to one rule at most."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as exc:
        raise SeverityMappingError(
            f"could not read the severity mapping {path!r}: {exc}; {_REFUSAL}") from None
    try:
        return _mapping(data)
    except SeverityMappingError as exc:
        raise SeverityMappingError(f"the severity mapping {path!r} is invalid: {exc}; {_REFUSAL}") from None


def _mapping(data: Any) -> SeverityMapping:
    if not isinstance(data, dict):
        raise SeverityMappingError("the file is not a JSON object")
    if set(data) != _TOP_KEYS:
        raise SeverityMappingError(f"expected exactly the keys {sorted(_TOP_KEYS)}, found {sorted(data)}")
    if not _text(data["description"]):
        raise SeverityMappingError("'description' must be a non-empty string")
    if not isinstance(data["rules"], list):
        raise SeverityMappingError("'rules' must be a list")
    rules = [_rule(entry, f"rule {i + 1}") for i, entry in enumerate(data["rules"])]
    seen_ids: set[str] = set()
    seen_templates: dict[str, str] = {}
    for rule in rules:
        if rule.id in seen_ids:
            raise SeverityMappingError(f"rule id {rule.id!r} is used twice")
        seen_ids.add(rule.id)
        for template_id in rule.template_ids:
            if template_id in seen_templates:
                raise SeverityMappingError(
                    f"template id {template_id!r} is in rules {seen_templates[template_id]!r} and {rule.id!r}")
            seen_templates[template_id] = rule.id
    table = data["tag_categories"]
    if not isinstance(table, dict):
        raise SeverityMappingError("'tag_categories' must be an object")
    categories = {c.value for c in Category}
    for tag, category in table.items():
        if not _text(tag) or tag != tag.strip().lower():
            raise SeverityMappingError(f"tag {tag!r} must be a non-empty lower-case string")
        if category not in categories:
            raise SeverityMappingError(f"tag {tag!r} maps to unknown category {category!r}")
    return SeverityMapping(rules=tuple(rules),
                           tag_categories={t: Category(c) for t, c in table.items()})
