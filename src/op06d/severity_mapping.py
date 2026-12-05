# SPDX-License-Identifier: AGPL-3.0-or-later
"""Load the bundled severity mapping (``severity_mapping.json``).

The file is reviewable data: rules that raise the severity of named nuclei
templates' findings, rules that rate nmap port findings for web services
served over HTTP without TLS, and a tag -> category table. ``op06d.normalize`` applies
it (``SeverityMapping``, ``apply_severity_mapping``) and stays free of I/O;
this module only reads and checks the file.

Loading is fail-closed, like the false-positive list: a missing, unreadable
or non-JSON file, or one of the wrong shape, raises ``SeverityMappingError``
and the run refuses to start. A run never reports severities without the
mapping it was built with.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any

from op06d.normalize import (
    NMAP_SEVERITY_CONDITIONS,
    SEVERITY_CONDITIONS,
    Category,
    Severity,
    SeverityMapping,
    SeverityRule,
)

__all__ = ["DEFAULT_SEVERITY_MAPPING_PATH", "SeverityMappingError", "load_severity_mapping"]

DEFAULT_SEVERITY_MAPPING_PATH = os.path.join(os.path.dirname(__file__), "severity_mapping.json")

_SOURCE_TOOLS = ("nuclei", "nmap")
_RULE_KEYS = {"id", "source_tool", "template_ids", "condition", "value", "ports", "excluded_ports",
              "severity", "category", "reason"}
_REQUIRED_RULE_KEYS = {"id", "source_tool", "condition", "severity", "reason"}
_NUCLEI_ONLY_KEYS = ("template_ids", "value")
_NMAP_ONLY_KEYS = ("ports", "excluded_ports")
_TOP_KEYS = {"description", "rules", "tag_categories"}
_RAISING_SEVERITIES = tuple(s.value for s in Severity if s is not Severity.INFO)
_NMAP_SEVERITIES = tuple(s.value for s in Severity)
_TOKEN_RE = re.compile(r"[A-Za-z0-9]+")
_TEMPLATE_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_REFUSAL = "refusing to run rather than report severities without the mapping"


class SeverityMappingError(Exception):
    """The severity mapping could not be loaded. Fail-closed: the run must
    refuse to start rather than report severities without it."""


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _rule(entry: Any, where: str) -> SeverityRule:
    if not isinstance(entry, dict):
        raise SeverityMappingError(f"{where} is not an object")
    unknown = sorted(set(entry) - _RULE_KEYS)
    if unknown:
        raise SeverityMappingError(f"{where} has unknown key(s) {unknown}")
    missing = sorted(k for k in _REQUIRED_RULE_KEYS if k not in entry)
    if missing:
        raise SeverityMappingError(f"{where} is missing {missing}")
    for key in ("id", "reason"):
        if not _text(entry[key]):
            raise SeverityMappingError(f"{where} needs a non-empty {key!r}")
    if entry["source_tool"] not in _SOURCE_TOOLS:
        raise SeverityMappingError(
            f"{where} has source_tool {entry['source_tool']!r}; expected one of {list(_SOURCE_TOOLS)}")
    category = entry.get("category")
    if "category" in entry and category not in {c.value for c in Category}:
        raise SeverityMappingError(f"{where} has unknown category {category!r}")
    common = dict(id=entry["id"].strip(), source_tool=entry["source_tool"],
                  category=Category(category) if category else None, reason=entry["reason"].strip())
    if entry["source_tool"] == "nmap":
        return _nmap_rule(entry, where, common)
    return _nuclei_rule(entry, where, common)


def _nuclei_rule(entry: dict, where: str, common: dict) -> SeverityRule:
    misplaced = [k for k in _NMAP_ONLY_KEYS if k in entry]
    if misplaced:
        raise SeverityMappingError(f"{where}: {misplaced} are used only in nmap rules")
    ids = entry.get("template_ids")
    if not isinstance(ids, list) or not ids:
        raise SeverityMappingError(f"{where} needs a non-empty template_ids list")
    for template_id in ids:
        if not isinstance(template_id, str) or not _TEMPLATE_ID_RE.fullmatch(template_id):
            raise SeverityMappingError(
                f"{where} has template id {template_id!r}; list each id exactly, without wildcards")
    if len(set(ids)) != len(ids):
        raise SeverityMappingError(f"{where} lists a template id twice")
    condition = entry["condition"]
    if condition not in SEVERITY_CONDITIONS:
        raise SeverityMappingError(
            f"{where} has unknown condition {condition!r}; expected one of {list(SEVERITY_CONDITIONS)}")
    value = entry.get("value")
    if condition == "extracted_contains":
        if not isinstance(value, str) or not _TOKEN_RE.fullmatch(value):
            raise SeverityMappingError(
                f"{where}: extracted_contains needs a 'value' of letters and digits only")
    elif "value" in entry:
        raise SeverityMappingError(f"{where}: 'value' is used only with extracted_contains")
    if entry["severity"] not in _RAISING_SEVERITIES:
        raise SeverityMappingError(
            f"{where} has severity {entry['severity']!r}; expected one of {list(_RAISING_SEVERITIES)}")
    return SeverityRule(
        **common, template_ids=tuple(ids), condition=condition,
        value=value.lower() if condition == "extracted_contains" else None,
        severity=Severity(entry["severity"]),
    )


def _port_list(entry: dict, key: str, where: str) -> tuple[int, ...]:
    if key not in entry:
        return ()
    ports = entry[key]
    if (not isinstance(ports, list) or not ports
            or any(isinstance(p, bool) or not isinstance(p, int) or not 1 <= p <= 65535 for p in ports)):
        raise SeverityMappingError(f"{where}: {key!r} must be a non-empty list of port numbers (1-65535)")
    if len(set(ports)) != len(ports):
        raise SeverityMappingError(f"{where}: {key!r} lists a port twice")
    return tuple(ports)


def _nmap_rule(entry: dict, where: str, common: dict) -> SeverityRule:
    misplaced = [k for k in _NUCLEI_ONLY_KEYS if k in entry]
    if misplaced:
        raise SeverityMappingError(f"{where}: {misplaced} are used only in nuclei rules")
    condition = entry["condition"]
    if condition not in NMAP_SEVERITY_CONDITIONS:
        raise SeverityMappingError(
            f"{where} has unknown condition {condition!r}; expected one of {list(NMAP_SEVERITY_CONDITIONS)}")
    ports = _port_list(entry, "ports", where)
    excluded = _port_list(entry, "excluded_ports", where)
    if ports and excluded:
        raise SeverityMappingError(f"{where}: use 'ports' or 'excluded_ports', not both")
    if entry["severity"] not in _NMAP_SEVERITIES:
        raise SeverityMappingError(
            f"{where} has severity {entry['severity']!r}; expected one of {list(_NMAP_SEVERITIES)}")
    return SeverityRule(**common, condition=condition, ports=ports, excluded_ports=excluded,
                        severity=Severity(entry["severity"]))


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
