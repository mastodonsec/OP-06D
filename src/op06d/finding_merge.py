# SPDX-License-Identifier: AGPL-3.0-or-later
"""Merge duplicate findings for the report, from the bundled rule file
(``finding_merge.json``).

One fact often reaches the report as several findings: three tools each
identify the same web server on one port, or a scanner reports dozens of
version checks against one installed version. The rule file names, per issue
class, which tool findings belong to it and what identifies one instance of it
(the host and port, or the host alone). ``merge_findings`` applies it to a
run's findings and returns the merge groups; it is pure and deterministic: the
same findings and rules always give the same groups, ids and order.

What a merge never does:

* join findings of two rules, two hosts or two ports (a ``host`` rule joins
  one host's findings across ports);
* join a finding the severity mapping rated: that rating is about an issue of
  its own (the nmap port finding of a web service served over HTTP without
  TLS, a version-disclosing banner), so the finding stays as it is;
* re-score: the merged severity and CVSS are the highest of the members'
  stored values, the CVEs their union;
* change or drop a tool finding: the evidence store keeps every finding as the
  tool reported it, and the groups are stored beside them
  (``EvidenceStore.record_merges``).

Loading is fail-closed, like the severity mapping: a missing, unreadable or
invalid file raises ``FindingMergeError`` and the run refuses to start.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import string
from dataclasses import dataclass
from typing import Any, Iterable, Sequence

from op06d.normalize import Category, Severity, nmap_service_confirmed, url_scheme_port

__all__ = [
    "DEFAULT_FINDING_MERGE_PATH",
    "KIND_SAME_FACT",
    "KIND_VERSION_CHECK",
    "FindingMergeError",
    "MemberSelector",
    "MergeRule",
    "MergeRules",
    "MergeGroup",
    "load_finding_merge",
    "merge_findings",
    "finding_text",
]

DEFAULT_FINDING_MERGE_PATH = os.path.join(os.path.dirname(__file__), "finding_merge.json")
KIND_SAME_FACT = "same_fact"
KIND_VERSION_CHECK = "version_check"
IDENTITY_HOST_PORT = "host_port"
IDENTITY_HOST = "host"
_KINDS = (KIND_SAME_FACT, KIND_VERSION_CHECK)
_IDENTITIES = (IDENTITY_HOST_PORT, IDENTITY_HOST)
_TOP_KEYS = {"description", "version", "rules"}
_RULE_KEYS = {"id", "kind", "product", "identity", "category", "title", "description", "members"}
_LIST_KEYS = ("template_ids", "matcher_names", "oids", "families", "titles")
_PATTERN_KEYS = ("title_pattern", "text_pattern", "version_pattern")
_TOOL_ONLY = {"template_ids": "nuclei", "matcher_names": "nuclei", "oids": "openvas", "families": "openvas"}
_SELECTOR_KEYS = {"source_tool", *_LIST_KEYS, *_PATTERN_KEYS}
_TITLE_FIELDS = {"product", "version"}
_MAX_PATTERN = 300
_SEVERITY_RANK = {s.value: n for n, s in enumerate(Severity)}
_REFUSAL = "refusing to run rather than report without the merge rules"


class FindingMergeError(Exception):
    """The finding merge rules could not be loaded. Fail-closed: the run must
    refuse to start rather than report without them."""


@dataclass(frozen=True)
class MemberSelector:
    """Which findings of one tool belong to a rule: every key it names must match."""

    source_tool: str
    template_ids: tuple[str, ...] = ()
    matcher_names: tuple[str, ...] = ()
    oids: tuple[str, ...] = ()
    families: tuple[str, ...] = ()
    titles: tuple[str, ...] = ()
    title_pattern: re.Pattern[str] | None = None
    text_pattern: re.Pattern[str] | None = None
    version_pattern: re.Pattern[str] | None = None

    def matches(self, f: Any) -> bool:
        if f.source_tool != self.source_tool:
            return False
        ev = f.evidence if isinstance(f.evidence, dict) else {}
        if self.template_ids and ev.get("template_id") not in self.template_ids:
            return False
        if self.matcher_names and str(ev.get("matcher_name") or "").lower() not in self.matcher_names:
            return False
        if self.oids and ev.get("oid") not in self.oids:
            return False
        if self.families and ev.get("family") not in self.families:
            return False
        if self.titles and f.title not in self.titles:
            return False
        if self.title_pattern is not None and not self.title_pattern.search(f.title or ""):
            return False
        if self.text_pattern is not None and not self.text_pattern.search(finding_text(f)):
            return False
        return True

    def version(self, f: Any) -> str | None:
        if self.version_pattern is None:
            return None
        m = self.version_pattern.search(finding_text(f))
        return m.group("version") if m and m.group("version") else None


@dataclass(frozen=True)
class MergeRule:
    id: str
    kind: str
    product: str
    identity: str
    category: Category
    title: str
    description: str
    members: tuple[MemberSelector, ...]


@dataclass(frozen=True)
class MergeRules:
    version: str
    sha256: str
    file: str
    rules: tuple[MergeRule, ...]

    def as_dict(self) -> dict[str, str]:
        return {"file": self.file, "version": self.version, "sha256": self.sha256}


@dataclass(frozen=True)
class MergeGroup:
    """One merged finding: what the report shows in place of its members."""

    merged_id: str
    rule_id: str
    rules_version: str
    kind: str
    title: str
    description: str
    severity: str
    category: str
    sources: tuple[str, ...]
    hostname: str | None
    ip: str | None
    port: int | None
    protocol: str | None
    member_ids: tuple[str, ...]
    versions: tuple[str, ...]
    cve: tuple[str, ...]
    cvss_score: float | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "merged_id": self.merged_id, "rule_id": self.rule_id, "rules_version": self.rules_version,
            "kind": self.kind, "title": self.title, "description": self.description,
            "severity": self.severity, "category": self.category, "sources": list(self.sources),
            "hostname": self.hostname, "ip": self.ip, "port": self.port, "protocol": self.protocol,
            "member_ids": list(self.member_ids), "versions": list(self.versions), "cve": list(self.cve),
            "cvss_score": self.cvss_score,
        }


# --- loading -------------------------------------------------------------------

def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _pattern(value: Any, where: str, *, version: bool) -> re.Pattern[str]:
    if not _text(value) or len(value) > _MAX_PATTERN:
        raise FindingMergeError(f"{where} must be a non-empty string of at most {_MAX_PATTERN} characters")
    try:
        compiled = re.compile(value)
    except re.error as exc:
        raise FindingMergeError(f"{where} is not a regular expression: {exc}") from None
    if version and "version" not in compiled.groupindex:
        raise FindingMergeError(f"{where} needs a named group 'version'")
    return compiled


def _selector(entry: Any, where: str, tools: frozenset[str]) -> MemberSelector:
    if not isinstance(entry, dict):
        raise FindingMergeError(f"{where} is not an object")
    unknown = sorted(set(entry) - _SELECTOR_KEYS)
    if unknown:
        raise FindingMergeError(f"{where} has unknown key(s) {unknown}")
    tool = entry.get("source_tool")
    if tool not in tools:
        raise FindingMergeError(f"{where} has source_tool {tool!r}; expected one of {sorted(tools)}")
    if not set(entry) - {"source_tool", "version_pattern"}:
        raise FindingMergeError(f"{where} names no key besides source_tool and version_pattern, so it "
                                f"would take every {tool} finding")
    values: dict[str, Any] = {}
    for key in _LIST_KEYS:
        if key not in entry:
            continue
        if _TOOL_ONLY.get(key, tool) != tool:
            raise FindingMergeError(f"{where}: {key!r} is used only with source_tool {_TOOL_ONLY[key]!r}")
        items = entry[key]
        if not isinstance(items, list) or not items or not all(_text(i) for i in items):
            raise FindingMergeError(f"{where}: {key!r} must be a non-empty list of non-empty strings")
        if len(set(items)) != len(items):
            raise FindingMergeError(f"{where}: {key!r} lists a value twice")
        values[key] = tuple(i.lower() if key == "matcher_names" else i for i in items)
    for key in _PATTERN_KEYS:
        if key in entry:
            values[key] = _pattern(entry[key], f"{where}: {key!r}", version=key == "version_pattern")
    return MemberSelector(source_tool=tool, **values)


def _rule(entry: Any, where: str, tools: frozenset[str]) -> MergeRule:
    if not isinstance(entry, dict):
        raise FindingMergeError(f"{where} is not an object")
    unknown = sorted(set(entry) - _RULE_KEYS)
    if unknown:
        raise FindingMergeError(f"{where} has unknown key(s) {unknown}")
    missing = sorted(_RULE_KEYS - set(entry))
    if missing:
        raise FindingMergeError(f"{where} is missing {missing}")
    for key in ("id", "product", "title", "description"):
        if not _text(entry[key]):
            raise FindingMergeError(f"{where} needs a non-empty {key!r}")
    if entry["kind"] not in _KINDS:
        raise FindingMergeError(f"{where} has kind {entry['kind']!r}; expected one of {list(_KINDS)}")
    if entry["identity"] not in _IDENTITIES:
        raise FindingMergeError(f"{where} has identity {entry['identity']!r}; expected one of {list(_IDENTITIES)}")
    if entry["category"] not in {c.value for c in Category}:
        raise FindingMergeError(f"{where} has unknown category {entry['category']!r}")
    try:
        fields = {name for _, name, _, _ in string.Formatter().parse(entry["title"]) if name is not None}
    except ValueError as exc:
        raise FindingMergeError(f"{where}: 'title' is not a valid pattern: {exc}") from None
    if not fields <= _TITLE_FIELDS or "product" not in fields:
        raise FindingMergeError(f"{where}: 'title' must name {{product}} and may name {{version}}, nothing else")
    members = entry["members"]
    if not isinstance(members, list) or not members:
        raise FindingMergeError(f"{where} needs a non-empty 'members' list")
    selectors = tuple(_selector(m, f"{where} member {n + 1}", tools) for n, m in enumerate(members))
    if entry["kind"] == KIND_VERSION_CHECK:
        if len({s.source_tool for s in selectors}) != 1:
            raise FindingMergeError(f"{where} is a version_check: all its members must name one source_tool")
        if any(s.version_pattern is None for s in selectors):
            raise FindingMergeError(f"{where} is a version_check: every member needs a version_pattern")
    return MergeRule(id=entry["id"].strip(), kind=entry["kind"], product=entry["product"].strip(),
                     identity=entry["identity"], category=Category(entry["category"]),
                     title=entry["title"], description=entry["description"].strip(), members=selectors)


def _known_tools() -> frozenset[str]:
    from op06d.toolplugin import active_registry
    return frozenset(p.name for p in active_registry().plugins)


def load_finding_merge(path: str = DEFAULT_FINDING_MERGE_PATH,
                       tools: Iterable[str] | None = None) -> MergeRules:
    """Read and check the rule file. Raises ``FindingMergeError`` if it is
    missing, unreadable or not JSON, or not exactly the expected shape: a
    ``description``, a ``version`` string and a ``rules`` list. Each rule
    needs a unique ``id``, a ``kind`` (``same_fact`` or ``version_check``), a
    ``product``, an ``identity`` (``host_port`` or ``host``), a known
    ``category``, a ``title`` naming ``{product}`` (and optionally
    ``{version}``), a ``description`` and a non-empty ``members`` list. Each
    member names a registered tool and at least one key besides
    ``version_pattern``; ``template_ids`` and ``matcher_names`` are nuclei
    keys, ``oids`` and ``families`` openvas keys. A version_check rule's
    members all name one tool and each has a ``version_pattern``.
    ``tools``: the tool names a member may name (default: the registered
    plugins)."""
    try:
        with open(path, "rb") as f:
            raw = f.read()
        data = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError) as exc:
        raise FindingMergeError(f"could not read the finding merge rules {path!r}: {exc}; {_REFUSAL}") from None
    try:
        return _rules(data, hashlib.sha256(raw).hexdigest(), os.path.basename(path),
                      frozenset(tools) if tools is not None else _known_tools())
    except FindingMergeError as exc:
        raise FindingMergeError(f"the finding merge rules {path!r} are invalid: {exc}; {_REFUSAL}") from None


def _rules(data: Any, sha256: str, file: str, tools: frozenset[str]) -> MergeRules:
    if not isinstance(data, dict):
        raise FindingMergeError("the file is not a JSON object")
    if set(data) != _TOP_KEYS:
        raise FindingMergeError(f"expected exactly the keys {sorted(_TOP_KEYS)}, found {sorted(data)}")
    if not _text(data["description"]):
        raise FindingMergeError("'description' must be a non-empty string")
    if not _text(data["version"]):
        raise FindingMergeError("'version' must be a non-empty string")
    if not isinstance(data["rules"], list):
        raise FindingMergeError("'rules' must be a list")
    rules = tuple(_rule(entry, f"rule {n + 1}", tools) for n, entry in enumerate(data["rules"]))
    seen: set[str] = set()
    for rule in rules:
        if rule.id in seen:
            raise FindingMergeError(f"rule id {rule.id!r} is used twice")
        seen.add(rule.id)
    return MergeRules(version=data["version"].strip(), sha256=sha256, file=file, rules=rules)


# --- merging -------------------------------------------------------------------

def finding_text(f: Any) -> str:
    """The text a member's ``text_pattern`` and ``version_pattern`` read: nmap,
    a confirmed service's product, version and CPEs (never a guess); httpx, the
    Server header and the technologies, one per line; nuclei, the extracted
    values, one per line; openvas, the result's detection text."""
    ev = f.evidence if isinstance(f.evidence, dict) else {}
    if f.source_tool == "nmap":
        svc = ev.get("service")
        if not isinstance(svc, dict) or not nmap_service_confirmed(svc):
            return ""
        product = " ".join(str(svc.get(k) or "") for k in ("product", "version")).strip()
        return "\n".join([product, *(str(c) for c in svc.get("cpe") or [] if c)])
    if f.source_tool == "httpx":
        tech = ev.get("technologies")
        return "\n".join([str(ev.get("server") or ""), *(str(t) for t in tech if t)] if isinstance(tech, list)
                         else [str(ev.get("server") or "")])
    if f.source_tool == "nuclei":
        extracted = ev.get("extracted")
        return "\n".join(str(v) for v in extracted) if isinstance(extracted, list) else ""
    if f.source_tool == "openvas":
        return str(ev.get("detection") or "")
    return ""


def _asset(f: Any, name: str) -> Any:
    """An asset field of a stored finding (``FindingRow``) or a normalized one (``Finding.asset``)."""
    asset = getattr(f, "asset", None)
    return getattr(asset, name) if asset is not None else getattr(f, name)


def _rated(f: Any) -> bool:
    """The severity mapping rated this finding: it carries an issue of its own."""
    ev = f.evidence if isinstance(f.evidence, dict) else {}
    return isinstance(ev.get("severity_rule"), dict)


def _port(f: Any) -> int | None:
    """The finding's port; for a finding stored without one (nuclei), its result URL's."""
    if _asset(f, "port") is not None:
        return _asset(f, "port")
    ev = f.evidence if isinstance(f.evidence, dict) else {}
    url = ev.get("matched_at") or ev.get("url")
    return url_scheme_port(url)[1] if isinstance(url, str) and url else None


def _host(f: Any) -> str:
    return _asset(f, "ip") or _asset(f, "hostname") or ""


def _merged_id(rule_id: str, member_ids: Sequence[str]) -> str:
    canonical = "\x1f".join(("merge", rule_id, *member_ids))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def _group(rule: MergeRule, version: str, members: list[tuple[Any, str | None]],
           port: int | None, protocol: str | None) -> MergeGroup:
    findings = sorted((f for f, _ in members), key=lambda f: f.finding_id)
    member_ids = tuple(f.finding_id for f in findings)
    versions = tuple(sorted({v for _, v in members if v}))
    shown = " " + " / ".join(versions) if versions else ""
    cvss = [f.cvss_score for f in findings if f.cvss_score is not None]
    hostnames = sorted({_asset(f, "hostname") for f in findings if _asset(f, "hostname")})
    ips = sorted({_asset(f, "ip") for f in findings if _asset(f, "ip")})
    return MergeGroup(
        merged_id=_merged_id(rule.id, member_ids), rule_id=rule.id, rules_version=version, kind=rule.kind,
        title=rule.title.format(product=rule.product, version=shown), description=rule.description,
        severity=max((str(getattr(f.severity, "value", f.severity)) for f in findings),
                     key=lambda s: _SEVERITY_RANK.get(s, -1)),
        category=rule.category.value, sources=tuple(sorted({f.source_tool for f in findings})),
        hostname=hostnames[0] if hostnames else None, ip=ips[0] if ips else None,
        port=port, protocol=protocol, member_ids=member_ids, versions=versions,
        cve=tuple(sorted({c for f in findings for c in f.cve or []})),
        cvss_score=max(cvss) if cvss else None,
    )


def merge_findings(findings: Sequence[Any], rules: MergeRules) -> list[MergeGroup]:
    """The merge groups for ``findings`` (``FindingRow`` or anything with the
    same fields). Rules apply in file order; each finding joins at most one
    group, and a group needs two members or more. A ``host_port`` rule's
    identity is the host and the port (with the protocol, tcp when none is
    recorded); a ``host`` rule's is the host. A version_check rule also needs
    the same installed version: a member whose version cannot be read stays
    out. Groups come sorted by host, port, rule order and id."""
    pool = sorted((f for f in findings if not _rated(f)), key=lambda f: f.finding_id)
    taken: set[str] = set()
    out: list[tuple[tuple, MergeGroup]] = []
    for order, rule in enumerate(rules.rules):
        buckets: dict[tuple, list[tuple[Any, str | None]]] = {}
        for f in pool:
            if f.finding_id in taken:
                continue
            selector = next((s for s in rule.members if s.matches(f)), None)
            if selector is None:
                continue
            version = selector.version(f)
            if rule.kind == KIND_VERSION_CHECK and version is None:
                continue
            host = _host(f)
            if not host:
                continue
            if rule.identity == IDENTITY_HOST_PORT:
                port = _port(f)
                if port is None:
                    continue
                where: tuple = (port, (_asset(f, "protocol") or "tcp").lower())
            else:
                where = (None, None)
            key = (host, *where, version if rule.kind == KIND_VERSION_CHECK else None)
            buckets.setdefault(key, []).append((f, version))
        for key in sorted(buckets, key=lambda k: tuple("" if v is None else str(v) for v in k)):
            members = buckets[key]
            if len(members) < 2:
                continue
            group = _group(rule, rules.version, members, key[1], key[2])
            taken.update(group.member_ids)
            out.append(((key[0], key[1] if key[1] is not None else -1, order, group.merged_id), group))
    return [g for _, g in sorted(out, key=lambda item: item[0])]
