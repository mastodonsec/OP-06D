# SPDX-License-Identifier: AGPL-3.0-or-later
"""Load the bundled severity mapping (``severity_mapping.json``).

The file is reviewable data: rules that raise the severity of named nuclei
templates' findings, and a tag -> category table. ``op06d.normalize`` applies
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

from op06d.normalize import SEVERITY_CONDITIONS, Category, Severity, SeverityMapping, SeverityRule

__all__ = ["DEFAULT_SEVERITY_MAPPING_PATH", "SeverityMappingError", "load_severity_mapping"]

DEFAULT_SEVERITY_MAPPING_PATH = os.path.join(os.path.dirname(__file__), "severity_mapping.json")

_SOURCE_TOOLS = ("nuclei",)
_RULE_KEYS = {"id", "source_tool", "template_ids", "condition", "value", "severity", "category", "reason"}
_REQUIRED_RULE_KEYS = {"id", "source_tool", "template_ids", "condition", "severity", "reason"}
_TOP_KEYS = {"description", "rules", "tag_categories"}
_RAISING_SEVERITIES = tuple(s.value for s in Severity if s is not Severity.INFO)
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
    ids = entry["template_ids"]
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
    category = entry.get("category")
    if "category" in entry and category not in {c.value for c in Category}:
        raise SeverityMappingError(f"{where} has unknown category {category!r}")
    return SeverityRule(
        id=entry["id"].strip(), source_tool=entry["source_tool"], template_ids=tuple(ids),
        condition=condition, value=value.lower() if condition == "extracted_contains" else None,
        severity=Severity(entry["severity"]), category=Category(category) if category else None,
        reason=entry["reason"].strip(),
    )


def load_severity_mapping(path: str = DEFAULT_SEVERITY_MAPPING_PATH) -> SeverityMapping:
    """Read and check the mapping. Raises ``SeverityMappingError`` if the file
    is missing, unreadable or not JSON, or if it is not exactly the expected
    shape: a ``description`` string, a ``rules`` list and a ``tag_categories``
    object. Each rule needs ``id``, ``source_tool`` ("nuclei"), a non-empty
    ``template_ids`` list of exact ids, a known ``condition`` (``value`` with
    ``extracted_contains`` only), a ``severity`` above info, an optional known
    ``category`` and a ``reason``. Rule ids are unique and a template id
    belongs to one rule at most."""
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
