# SPDX-License-Identifier: AGPL-3.0-or-later
"""Merge duplicate findings for the report, from the bundled rule file
(``finding_merge.json``).

One fact often reaches the report as several findings: several tools each
identify the same product on one port, or a scanner reports many version
checks against one installed version. The rule file names, per issue class,
which tool findings belong to it. ``merge_findings`` applies it to a run's
findings and returns the merge groups; it is pure and deterministic: the same
findings and rules always give the same groups, ids and order, whatever the
order of the findings or of the rules.

Two kinds of rule:

* ``same_product``: findings that identify the same product (its CPE
  ``part:vendor:product``) on the same host and port, or on the same host for
  results reported without a port (gvmd's ``general/tcp``). The CPE comes from
  nmap's confirmed service, from the ``CPE: cpe:/...`` line of an OpenVAS
  detection result named by OID, or, for a tool that gives none, from the
  rule's product table (a nuclei template or tech-detect matcher, an OpenVAS
  banner result whose banner names the product). Each source's version is
  kept and shown; differing versions are never resolved. When the rule sets
  ``openvas_cpe_port_from_location``, an OpenVAS detection result named by
  OID that has no port of its own (gvmd's ``general/tcp``) is keyed by the
  port its detection text names in its one ``Location: <port>/<tcp|udp>``
  line, so it joins the findings on that port; the stored finding keeps no
  port.
* ``version_check``: one tool's version-check results for the same product and
  installed version on the same host and port.

What a merge never does:

* join findings of two rules, two hosts or two ports;
* join a finding the severity mapping rated: that rating is about an issue of
  its own (the nmap port finding of a web service served over HTTP without
  TLS, a version-disclosing banner), so the finding stays as it is;
* take httpx's per-service finding (``HTTP <status> on <port>``): it states
  the service's response, not one product. Its technologies are cited on a
  merged finding of the same host and port as "also seen by httpx", and the
  httpx finding stays its own;
* take a finding two rules could take: it stays its own, so no result depends
  on the order of the rules;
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
    "KIND_SAME_PRODUCT",
    "KIND_VERSION_CHECK",
    "FindingMergeError",
    "MemberSelector",
    "Product",
    "MergeRule",
    "MergeRules",
    "MergeGroup",
    "load_finding_merge",
    "merge_findings",
    "finding_text",
]

DEFAULT_FINDING_MERGE_PATH = os.path.join(os.path.dirname(__file__), "finding_merge.json")
KIND_SAME_PRODUCT = "same_product"
KIND_VERSION_CHECK = "version_check"
_KINDS = (KIND_SAME_PRODUCT, KIND_VERSION_CHECK)
_TOP_KEYS = {"description", "version", "rules"}
_COMMON_RULE_KEYS = {"id", "kind", "category", "title", "description"}
_SAME_PRODUCT_KEYS = _COMMON_RULE_KEYS | {"openvas_cpe_oids", "openvas_banner_oids", "openvas_cpe_port_from_location",
                                          "products"}
_VERSION_CHECK_KEYS = _COMMON_RULE_KEYS | {"product", "members"}
_PRODUCT_KEYS = {"name", "cpes", "banner_pattern", "nuclei_templates", "nuclei_matchers", "httpx_technologies"}
_LIST_KEYS = ("template_ids", "matcher_names", "oids", "families", "titles", "anchor_cpes")
_PATTERN_KEYS = ("title_pattern", "text_pattern", "version_pattern")
_TOOL_ONLY = {"template_ids": "nuclei", "matcher_names": "nuclei", "oids": "openvas", "families": "openvas"}
_SELECTOR_KEYS = {"source_tool", *_LIST_KEYS, *_PATTERN_KEYS}
_HTTPX = "httpx"
_MAX_PATTERN = 300
_SEVERITY_RANK = {s.value: n for n, s in enumerate(Severity)}
_CPE_RE = re.compile(r"cpe:(?:/|2\.3:)([aho]):([^:\s]+):([^:\s]+)(?::([^:\s]+))?", re.IGNORECASE)
_CPE_KEY_RE = re.compile(r"[aho]:[a-z0-9._~%-]+:[a-z0-9._~%-]+")
_DETECTION_CPE_RE = re.compile(r"CPE:\s*(cpe:\S+)")
_LOCATION_RE = re.compile(r"(?<![A-Za-z])Location:[ \t]*(\S*)")
_LOCATION_PORT_RE = re.compile(r"([0-9]{1,5})/(tcp|udp)")
_REFUSAL = "refusing to run rather than report without the merge rules"


class FindingMergeError(Exception):
    """The finding merge rules could not be loaded. Fail-closed: the run must
    refuse to start rather than report without them."""


# --- the rules -----------------------------------------------------------------

def _cpes(text: str) -> list[tuple[str, str | None]]:
    """``(part:vendor:product, version)`` for every CPE in ``text``, lower case."""
    out = []
    for part, vendor, product, version in _CPE_RE.findall(text or ""):
        v = version if version and version not in ("-", "*") else None
        out.append((f"{part}:{vendor}:{product}".lower(), v))
    return out


def _one_cpe(cpes: list[tuple[str, str | None]]) -> tuple[str, str | None] | None:
    """The one product the CPEs name: an application CPE before an OS one; None
    when they name none or more than one product."""
    for part in ("a", "o"):
        keys = {k for k, _ in cpes if k.startswith(part + ":")}
        if len(keys) == 1:
            key = keys.pop()
            return key, next((v for k, v in cpes if k == key and v), None)
        if keys:
            return None
    return None


@dataclass(frozen=True)
class MemberSelector:
    """A version_check rule's member: every key it names must match."""

    source_tool: str
    template_ids: tuple[str, ...] = ()
    matcher_names: tuple[str, ...] = ()
    oids: tuple[str, ...] = ()
    families: tuple[str, ...] = ()
    titles: tuple[str, ...] = ()
    anchor_cpes: tuple[str, ...] = ()
    title_pattern: re.Pattern[str] | None = None
    text_pattern: re.Pattern[str] | None = None
    version_pattern: re.Pattern[str] | None = None

    def matches(self, f: Any) -> bool:
        if f.source_tool != self.source_tool:
            return False
        ev = _evidence(f)
        text = finding_text(f)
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
        if self.text_pattern is not None and not self.text_pattern.search(text):
            return False
        if self.anchor_cpes:
            named = {k for k, _ in _cpes(text)}
            if named and not named & set(self.anchor_cpes):
                return False  # the text names a product's CPE, and not this one
        return True

    def version(self, f: Any) -> str | None:
        if self.version_pattern is None:
            return None
        m = self.version_pattern.search(finding_text(f))
        return m.group("version") if m and m.group("version") else None


@dataclass(frozen=True)
class Product:
    """A product a same_product rule names for tools that give no CPE."""

    name: str
    cpes: tuple[str, ...]
    banner_pattern: re.Pattern[str] | None = None
    nuclei_templates: tuple[str, ...] = ()
    nuclei_matchers: tuple[str, ...] = ()
    httpx_technologies: tuple[str, ...] = ()

    @property
    def key(self) -> str:
        return self.cpes[0]


@dataclass(frozen=True)
class MergeRule:
    id: str
    kind: str
    category: Category
    title: str
    description: str
    # version_check
    product: str = ""
    members: tuple[MemberSelector, ...] = ()
    # same_product
    openvas_cpe_oids: tuple[str, ...] = ()
    openvas_banner_oids: tuple[str, ...] = ()
    openvas_cpe_port_from_location: bool = False
    products: tuple[Product, ...] = ()

    def product_of(self, cpe_key: str) -> Product | None:
        return next((p for p in self.products if cpe_key in p.cpes), None)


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
    product: str
    cpe: str | None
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
    # (tool, version, finding_id) per member that reported a version
    source_versions: tuple[tuple[str, str, str], ...]
    # (tool, finding_id, what it saw): findings that support it without joining it
    also_seen: tuple[tuple[str, str, str], ...]
    cve: tuple[str, ...]
    cvss_score: float | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "merged_id": self.merged_id, "rule_id": self.rule_id, "rules_version": self.rules_version,
            "kind": self.kind, "product": self.product, "cpe": self.cpe, "title": self.title,
            "description": self.description, "severity": self.severity, "category": self.category,
            "sources": list(self.sources), "hostname": self.hostname, "ip": self.ip, "port": self.port,
            "protocol": self.protocol, "member_ids": list(self.member_ids), "versions": list(self.versions),
            "source_versions": [list(v) for v in self.source_versions],
            "also_seen": [list(a) for a in self.also_seen], "cve": list(self.cve), "cvss_score": self.cvss_score,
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


def _strings(entry: dict, key: str, where: str, *, required: bool = False, lower: bool = False) -> tuple[str, ...]:
    if key not in entry:
        if required:
            raise FindingMergeError(f"{where} is missing {key!r}")
        return ()
    items = entry[key]
    if not isinstance(items, list) or (required and not items) or not all(_text(i) for i in items):
        raise FindingMergeError(f"{where}: {key!r} must be a {'non-empty ' if required else ''}list of "
                                "non-empty strings")
    if len(set(items)) != len(items):
        raise FindingMergeError(f"{where}: {key!r} lists a value twice")
    return tuple(i.strip().lower() if lower else i.strip() for i in items)


def _cpe_keys(entry: dict, key: str, where: str, *, required: bool) -> tuple[str, ...]:
    keys = _strings(entry, key, where, required=required, lower=True)
    bad = [k for k in keys if not _CPE_KEY_RE.fullmatch(k)]
    if bad:
        raise FindingMergeError(f"{where}: {key!r} needs part:vendor:product CPE names (part a, h or o), "
                                f"not {bad}")
    return keys


def _selector(entry: Any, where: str, tools: frozenset[str]) -> MemberSelector:
    if not isinstance(entry, dict):
        raise FindingMergeError(f"{where} is not an object")
    unknown = sorted(set(entry) - _SELECTOR_KEYS)
    if unknown:
        raise FindingMergeError(f"{where} has unknown key(s) {unknown}")
    tool = entry.get("source_tool")
    if tool == _HTTPX:
        raise FindingMergeError(f"{where}: httpx's service findings are never merged")
    if tool not in tools:
        raise FindingMergeError(f"{where} has source_tool {tool!r}; expected one of {sorted(tools - {_HTTPX})}")
    if not set(entry) - {"source_tool", "version_pattern", "anchor_cpes"}:
        raise FindingMergeError(f"{where} names no key besides source_tool, version_pattern and anchor_cpes, "
                                f"so it would take every {tool} finding")
    values: dict[str, Any] = {}
    for key in _LIST_KEYS:
        if key in entry and _TOOL_ONLY.get(key, tool) != tool:
            raise FindingMergeError(f"{where}: {key!r} is used only with source_tool {_TOOL_ONLY[key]!r}")
        if key == "anchor_cpes":
            values[key] = _cpe_keys(entry, key, where, required=False)
        elif key in entry:
            values[key] = _strings(entry, key, where, required=True, lower=key == "matcher_names")
    for key in _PATTERN_KEYS:
        if key in entry:
            values[key] = _pattern(entry[key], f"{where}: {key!r}", version=key == "version_pattern")
    return MemberSelector(source_tool=tool, **values)


def _title(entry: dict, where: str, fields: set[str]) -> str:
    try:
        named = {name for _, name, _, _ in string.Formatter().parse(entry["title"]) if name is not None}
    except ValueError as exc:
        raise FindingMergeError(f"{where}: 'title' is not a valid pattern: {exc}") from None
    if not named <= fields or "product" not in named:
        raise FindingMergeError(f"{where}: 'title' must name {{product}} and may name {{version}}, nothing else")
    return entry["title"]


def _product(entry: Any, where: str) -> Product:
    if not isinstance(entry, dict):
        raise FindingMergeError(f"{where} is not an object")
    unknown = sorted(set(entry) - _PRODUCT_KEYS)
    if unknown:
        raise FindingMergeError(f"{where} has unknown key(s) {unknown}")
    if not _text(entry.get("name")):
        raise FindingMergeError(f"{where} needs a non-empty 'name'")
    banner = entry.get("banner_pattern")
    return Product(
        name=entry["name"].strip(), cpes=_cpe_keys(entry, "cpes", where, required=True),
        banner_pattern=_pattern(banner, f"{where}: 'banner_pattern'", version=False) if banner is not None else None,
        nuclei_templates=_strings(entry, "nuclei_templates", where),
        nuclei_matchers=_strings(entry, "nuclei_matchers", where, lower=True),
        httpx_technologies=_strings(entry, "httpx_technologies", where, lower=True),
    )


def _oids(entry: dict, key: str, where: str) -> tuple[str, ...]:
    oids = _strings(entry, key, where)
    bad = [o for o in oids if not re.fullmatch(r"[0-9]+(\.[0-9]+)+", o)]
    if bad:
        raise FindingMergeError(f"{where}: {key!r} needs NVT OIDs, not {bad}")
    return oids


def _rule(entry: Any, where: str, tools: frozenset[str]) -> MergeRule:
    if not isinstance(entry, dict):
        raise FindingMergeError(f"{where} is not an object")
    kind = entry.get("kind")
    if kind not in _KINDS:
        raise FindingMergeError(f"{where} has kind {kind!r}; expected one of {list(_KINDS)}")
    allowed = _SAME_PRODUCT_KEYS if kind == KIND_SAME_PRODUCT else _VERSION_CHECK_KEYS
    unknown = sorted(set(entry) - allowed)
    if unknown:
        raise FindingMergeError(f"{where} has unknown key(s) {unknown} for a {kind} rule")
    required = _COMMON_RULE_KEYS | ({"products"} if kind == KIND_SAME_PRODUCT else {"product", "members"})
    missing = sorted(required - set(entry))
    if missing:
        raise FindingMergeError(f"{where} is missing {missing}")
    for key in ("id", "title", "description") + (("product",) if kind == KIND_VERSION_CHECK else ()):
        if not _text(entry[key]):
            raise FindingMergeError(f"{where} needs a non-empty {key!r}")
    if entry["category"] not in {c.value for c in Category}:
        raise FindingMergeError(f"{where} has unknown category {entry['category']!r}")
    common = dict(id=entry["id"].strip(), kind=kind, category=Category(entry["category"]),
                  title=_title(entry, where, {"product", "version"}), description=entry["description"].strip())
    if kind == KIND_SAME_PRODUCT:
        products = entry["products"]
        if not isinstance(products, list):
            raise FindingMergeError(f"{where}: 'products' must be a list")
        table = tuple(_product(p, f"{where} product {n + 1}") for n, p in enumerate(products))
        seen: dict[str, str] = {}
        for p in table:
            for value in (*p.cpes, *(f"template {t}" for t in p.nuclei_templates),
                          *(f"matcher {m}" for m in p.nuclei_matchers),
                          *(f"technology {t}" for t in p.httpx_technologies)):
                if value in seen:
                    raise FindingMergeError(f"{where}: {value!r} is in products {seen[value]!r} and {p.name!r}")
                seen[value] = p.name
        cpe_oids = _oids(entry, "openvas_cpe_oids", where)
        banner_oids = _oids(entry, "openvas_banner_oids", where)
        if set(cpe_oids) & set(banner_oids):
            raise FindingMergeError(f"{where}: an OID is in both openvas_cpe_oids and openvas_banner_oids")
        if banner_oids and not any(p.banner_pattern for p in table):
            raise FindingMergeError(f"{where}: openvas_banner_oids need a product with a banner_pattern")
        by_location = entry.get("openvas_cpe_port_from_location", False)
        if not isinstance(by_location, bool):
            raise FindingMergeError(f"{where}: 'openvas_cpe_port_from_location' must be true or false")
        if by_location and not cpe_oids:
            raise FindingMergeError(f"{where}: 'openvas_cpe_port_from_location' needs openvas_cpe_oids")
        return MergeRule(**common, openvas_cpe_oids=cpe_oids, openvas_banner_oids=banner_oids,
                         openvas_cpe_port_from_location=by_location, products=table)
    members = entry["members"]
    if not isinstance(members, list) or not members:
        raise FindingMergeError(f"{where} needs a non-empty 'members' list")
    selectors = tuple(_selector(m, f"{where} member {n + 1}", tools) for n, m in enumerate(members))
    if len({s.source_tool for s in selectors}) != 1:
        raise FindingMergeError(f"{where} is a version_check: all its members must name one source_tool")
    if any(s.version_pattern is None for s in selectors):
        raise FindingMergeError(f"{where} is a version_check: every member needs a version_pattern")
    return MergeRule(**common, product=entry["product"].strip(), members=selectors)


def _known_tools() -> frozenset[str]:
    from op06d.toolplugin import active_registry
    return frozenset(p.name for p in active_registry().plugins)


def load_finding_merge(path: str = DEFAULT_FINDING_MERGE_PATH,
                       tools: Iterable[str] | None = None) -> MergeRules:
    """Read and check the rule file. Raises ``FindingMergeError`` if it is
    missing, unreadable or not JSON, or not exactly the expected shape: a
    ``description``, a ``version`` string and a ``rules`` list of uniquely
    named rules, each with a ``kind``, a known ``category``, a ``title``
    naming ``{product}`` (and optionally ``{version}``) and a ``description``.

    A ``same_product`` rule has a ``products`` table (``name``, ``cpes`` as
    ``part:vendor:product``, optional ``banner_pattern``, ``nuclei_templates``,
    ``nuclei_matchers`` and ``httpx_technologies``; no value in two products)
    and optional ``openvas_cpe_oids`` and ``openvas_banner_oids`` (NVT OIDs),
    and ``openvas_cpe_port_from_location`` (true or false; true needs
    ``openvas_cpe_oids``).
    A ``version_check`` rule has a ``product`` and ``members`` that all name one
    registered tool other than httpx, each with a ``version_pattern`` and at
    least one other key; ``template_ids`` and ``matcher_names`` are nuclei
    keys, ``oids`` and ``families`` openvas keys. An OID or nuclei template in
    two rules is refused. ``tools``: the tool names a member may name
    (default: the registered plugins)."""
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
    seen_ids: set[str] = set()
    owner: dict[str, str] = {}
    for rule in rules:
        if rule.id in seen_ids:
            raise FindingMergeError(f"rule id {rule.id!r} is used twice")
        seen_ids.add(rule.id)
        named = {*(f"OID {o}" for o in (*rule.openvas_cpe_oids, *rule.openvas_banner_oids)),
                 *(f"nuclei template {t}" for p in rule.products for t in p.nuclei_templates),
                 *(f"OID {o}" for s in rule.members for o in s.oids),
                 *(f"nuclei template {t}" for s in rule.members for t in s.template_ids)}
        for value in sorted(named):
            if value in owner:
                raise FindingMergeError(f"{value} is in rules {owner[value]!r} and {rule.id!r}")
            owner[value] = rule.id
    return MergeRules(version=data["version"].strip(), sha256=sha256, file=file, rules=rules)


# --- reading findings ----------------------------------------------------------

def _evidence(f: Any) -> dict[str, Any]:
    return f.evidence if isinstance(f.evidence, dict) else {}


def finding_text(f: Any) -> str:
    """The text a version_check member's patterns read: nmap, a confirmed
    service's product, version and CPEs (never a guess); httpx, the Server
    header and the technologies, one per line; nuclei, the extracted values,
    one per line; openvas, the result's detection text."""
    ev = _evidence(f)
    if f.source_tool == "nmap":
        svc = ev.get("service")
        if not isinstance(svc, dict) or not nmap_service_confirmed(svc):
            return ""
        product = " ".join(str(svc.get(k) or "") for k in ("product", "version")).strip()
        return "\n".join([product, *(str(c) for c in svc.get("cpe") or [] if c)])
    if f.source_tool == _HTTPX:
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
    return isinstance(_evidence(f).get("severity_rule"), dict)


def _port(f: Any) -> int | None:
    """The finding's port; for a nuclei finding stored without one, its result URL's."""
    if _asset(f, "port") is not None:
        return _asset(f, "port")
    if f.source_tool != "nuclei":
        return None
    url = _evidence(f).get("matched_at")
    return url_scheme_port(url)[1] if isinstance(url, str) and url else None


def _host(f: Any) -> str:
    return _asset(f, "ip") or _asset(f, "hostname") or ""


def _where(f: Any) -> tuple[int | None, str | None]:
    """(port, protocol), or (None, None) for a host-level finding."""
    port = _port(f)
    return (port, (_asset(f, "protocol") or "tcp").lower()) if port is not None else (None, None)


def _location(text: str) -> tuple[int, str] | None:
    """(port, protocol) from the one ``Location: <port>/<tcp|udp>`` line of a
    detection text; None for no Location, several, or one that does not parse."""
    found = _LOCATION_RE.findall(text or "")
    if len(found) != 1:
        return None
    m = _LOCATION_PORT_RE.fullmatch(found[0])
    if m is None or not 1 <= int(m.group(1)) <= 65535:
        return None
    return int(m.group(1)), m.group(2)


def _same_product_where(rule: MergeRule, f: Any) -> tuple[int | None, str | None]:
    """Where a same_product candidate is keyed: its own port, or, for a portless
    OpenVAS detection result named by OID when the rule says so, its Location."""
    where = _where(f)
    if (where[0] is None and rule.openvas_cpe_port_from_location and f.source_tool == "openvas"
            and _evidence(f).get("oid") in rule.openvas_cpe_oids):
        located = _location(finding_text(f))
        if located is not None:
            return located
    return where


def _banner(rule: MergeRule, text: str) -> tuple[Product, str | None] | None:
    """The one product whose banner pattern ``text`` matches; None for none or several."""
    hits = [(p, p.banner_pattern.search(text)) for p in rule.products if p.banner_pattern is not None]
    hits = [(p, m) for p, m in hits if m]
    if len(hits) != 1:
        return None
    p, m = hits[0]
    return p, (m.groupdict().get("version") or None)


def _same_product_candidate(rule: MergeRule, f: Any) -> tuple[str, str, str | None] | None:
    """(cpe key, product name, version) when ``f`` identifies one product for ``rule``."""
    ev = _evidence(f)
    found: tuple[str, str | None] | None = None
    if f.source_tool == "nmap":
        found = _one_cpe(_cpes(finding_text(f)))
        if found is not None and found[1] is None:
            version = str((ev.get("service") or {}).get("version") or "").strip()
            found = (found[0], version or None)
    elif f.source_tool == "openvas":
        oid = ev.get("oid")
        text = finding_text(f)
        if oid in rule.openvas_cpe_oids:
            found = _one_cpe(_cpes(" ".join(_DETECTION_CPE_RE.findall(text))))
        elif oid in rule.openvas_banner_oids:
            hit = _banner(rule, text)
            if hit is not None:
                found = (hit[0].key, hit[1])
    elif f.source_tool == "nuclei":
        template = ev.get("template_id")
        matcher = str(ev.get("matcher_name") or "").lower()
        for p in rule.products:
            if template in p.nuclei_templates or (template == "tech-detect" and matcher in p.nuclei_matchers):
                version = None
                if p.banner_pattern is not None:
                    m = p.banner_pattern.search(finding_text(f))
                    version = (m.groupdict().get("version") or None) if m else None
                found = (p.key, version)
                break
    if found is None:
        return None
    key, version = found
    product = rule.product_of(key)
    if product is not None:
        return product.key, product.name, version
    _, vendor, name = key.split(":")
    return key, f"{vendor} {name}".replace("_", " "), version


def _merged_id(rule_id: str, member_ids: Sequence[str]) -> str:
    canonical = "\x1f".join(("merge", rule_id, *member_ids))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def _httpx_seen(rule: MergeRule, product_key: str | None, httpx: list[Any],
                host: str, where: tuple[int | None, str | None]) -> tuple[tuple[str, str, str], ...]:
    """httpx findings on the same host and port whose technologies name the product."""
    product = rule.product_of(product_key) if product_key else None
    if product is None or not product.httpx_technologies or where[0] is None:
        return ()
    out = []
    for f in httpx:
        if _host(f) != host or _where(f) != where:
            continue
        tech = _evidence(f).get("technologies")
        named = [str(t) for t in tech if str(t).split(":")[0].strip().lower() in product.httpx_technologies] \
            if isinstance(tech, list) else []
        if named:
            out.append(("httpx", f.finding_id, ", ".join(named)))
    return tuple(sorted(out))


def _group(rule: MergeRule, version_label: str, members: list[tuple[Any, str | None]],
           where: tuple[int | None, str | None], product: str, cpe: str | None,
           also_seen: tuple[tuple[str, str, str], ...]) -> MergeGroup:
    findings = sorted((f for f, _ in members), key=lambda f: f.finding_id)
    member_ids = tuple(f.finding_id for f in findings)
    versions = tuple(sorted({v for _, v in members if v}))
    shown = f" {versions[0]}" if len(versions) == 1 else ""
    cvss = [f.cvss_score for f in findings if f.cvss_score is not None]
    hostnames = sorted({_asset(f, "hostname") for f in findings if _asset(f, "hostname")})
    ips = sorted({_asset(f, "ip") for f in findings if _asset(f, "ip")})
    return MergeGroup(
        merged_id=_merged_id(rule.id, member_ids), rule_id=rule.id, rules_version=version_label, kind=rule.kind,
        product=product, cpe=cpe, title=rule.title.format(product=product, version=shown),
        description=rule.description,
        severity=max((str(getattr(f.severity, "value", f.severity)) for f in findings),
                     key=lambda s: _SEVERITY_RANK.get(s, -1)),
        category=rule.category.value, sources=tuple(sorted({f.source_tool for f in findings})),
        hostname=hostnames[0] if hostnames else None, ip=ips[0] if ips else None,
        port=where[0], protocol=where[1], member_ids=member_ids, versions=versions,
        source_versions=tuple(sorted((f.source_tool, v, f.finding_id) for f, v in members if v)),
        also_seen=also_seen, cve=tuple(sorted({c for f in findings for c in f.cve or []})),
        cvss_score=max(cvss) if cvss else None,
    )


def merge_findings(findings: Sequence[Any], rules: MergeRules) -> list[MergeGroup]:
    """The merge groups for ``findings`` (``FindingRow`` or ``Finding``). A
    group needs two members or more, all on one host and port (with the
    protocol, tcp when none is recorded), or on one host for findings
    reported without a port (an OpenVAS detection result without a port is
    keyed by its Location when the rule says so). A same_product group's
    members name one product (CPE); a version_check group's members are one tool's results for one
    product and installed version on one port. A finding the severity mapping
    rated, httpx's service findings, and a finding two rules could take are
    never members. Groups come sorted by host, port, rule id and merged id."""
    ordered = sorted(findings, key=lambda f: f.finding_id)
    httpx = [f for f in ordered if f.source_tool == _HTTPX]
    candidates: dict[str, list[tuple[MergeRule, tuple, str | None, str, str | None]]] = {}
    for f in ordered:
        if f.source_tool == _HTTPX or _rated(f) or not _host(f):
            continue
        where = _where(f)
        for rule in rules.rules:
            if rule.kind == KIND_SAME_PRODUCT:
                hit = _same_product_candidate(rule, f)
                if hit is not None:
                    key, name, version = hit
                    candidates.setdefault(f.finding_id, []).append(
                        (rule, (_host(f), *_same_product_where(rule, f), key), version, name, key))
            else:
                selector = next((s for s in rule.members if s.matches(f)), None)
                version = selector.version(f) if selector is not None else None
                if version is not None and where[0] is not None:
                    candidates.setdefault(f.finding_id, []).append(
                        (rule, (_host(f), *where, version), version, rule.product, None))
    by_id = {f.finding_id: f for f in ordered}
    buckets: dict[tuple, list[tuple[Any, str | None]]] = {}
    meta: dict[tuple, tuple[MergeRule, str, str | None]] = {}
    for finding_id, hits in candidates.items():
        if len({rule.id for rule, *_ in hits}) != 1:
            continue  # two rules could take it: it stays its own
        rule, key, version, name, cpe = hits[0]
        bucket = (rule.id, *key)
        buckets.setdefault(bucket, []).append((by_id[finding_id], version))
        meta[bucket] = (rule, name, cpe)
    out: list[tuple[tuple, MergeGroup]] = []
    for bucket, members in buckets.items():
        if len(members) < 2:
            continue
        rule, name, cpe = meta[bucket]
        host, port, protocol = bucket[1], bucket[2], bucket[3]
        seen = _httpx_seen(rule, cpe, httpx, host, (port, protocol)) if rule.kind == KIND_SAME_PRODUCT else ()
        group = _group(rule, rules.version, members, (port, protocol), name, cpe, seen)
        out.append(((host, port if port is not None else -1, rule.id, group.merged_id), group))
    return [g for _, g in sorted(out, key=lambda item: item[0])]
