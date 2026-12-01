"""Engagement-file schema and loader.

The engagement file is the safety boundary: the guardrail gate reads scope,
window and intensity from it. It is therefore validated strictly on load and
the resulting models are immutable. Any problem raises ``EngagementError``;
there is no partial or "best effort" load.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    field_validator,
    model_validator,
)

# RFC 1123 hostname label; an optional leading "*." wildcard is allowed.
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST_RE = re.compile(rf"^(?:\*\.)?{_LABEL}(?:\.{_LABEL})*$")

# Networks broader than this are almost certainly a mistake in a scope file.
_MIN_PREFIX_V4 = 8
_MIN_PREFIX_V6 = 32

NonEmptyStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]

# Engagement ID: the single source of truth, shared with the audit
# log (which uses it as "<id>.audit.jsonl"), so the two layers cannot drift.
# - 1-128 chars of [A-Za-z0-9._-], first char a letter or digit: no path
#   separators, no "."/".." or dotfiles, no leading "-" (option-looking), no
#   whitespace, control chars or unicode look-alikes (e.g. U+2215 "∕").
# - Windows reserved device names (CON, PRN, AUX, NUL, COM0-9, LPT0-9) are
#   refused case-insensitively, alone or before any ".": Windows treats
#   "nul.audit.jsonl" as the NUL device, so the audit file would vanish.
# Always use ENGAGEMENT_ID_RE.fullmatch(): "$" with match() also matches before
# a trailing newline, so "acme\n" would slip through.
ENGAGEMENT_ID_PATTERN = (
    r"(?!(?i:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(?:\.|\Z))"
    r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}"
)
ENGAGEMENT_ID_RE = re.compile(ENGAGEMENT_ID_PATTERN)
ENGAGEMENT_ID_RULE = (
    "engagement id must be 1-128 chars of [A-Za-z0-9._-], starting with a letter or "
    "digit, and not a Windows reserved device name (CON, PRN, AUX, NUL, COM0-9, LPT0-9)"
)


def is_valid_engagement_id(value: object) -> bool:
    """True if ``value`` is a str that fully matches ``ENGAGEMENT_ID_RE``."""
    return isinstance(value, str) and ENGAGEMENT_ID_RE.fullmatch(value) is not None


class EngagementError(Exception):
    """The engagement file could not be read or failed validation."""


def normalize_target(raw: str) -> str:
    """Validate one scope entry; return it normalized (lowercased hosts,
    canonical IP/CIDR form). Accepts hostnames, ``*.`` wildcards, IPs, CIDRs."""
    value = raw.strip().lower()
    if not value:
        raise ValueError("empty scope entry")

    if "/" in value:
        try:
            net = ipaddress.ip_network(value, strict=True)
        except ValueError as exc:
            raise ValueError(f"invalid CIDR {raw!r}: {exc}") from None
        floor = _MIN_PREFIX_V4 if net.version == 4 else _MIN_PREFIX_V6
        if net.prefixlen < floor:
            raise ValueError(f"CIDR {raw!r} is too broad (minimum /{floor})")
        return str(net)

    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass

    host = value.rstrip(".")
    if len(host) > 253 or not _HOST_RE.match(host):
        raise ValueError(f"invalid hostname or address {raw!r}")
    if host.startswith("*.") and host.count(".") < 2:
        # "*.com" would cover an entire TLD.
        raise ValueError(f"wildcard {raw!r} is too broad")
    return host


class _Frozen(BaseModel):
    # extra=forbid: a typo like "out_of_scop" must fail, not silently widen scope.
    model_config = ConfigDict(extra="forbid", frozen=True)


class Authorization(_Frozen):
    client: NonEmptyStr
    signed_scope_ref: NonEmptyStr
    authorized_by: NonEmptyStr
    window: tuple[datetime, datetime]

    @field_validator("window")
    @classmethod
    def _check_window(cls, v: tuple[datetime, datetime]) -> tuple[datetime, datetime]:
        for dt in v:
            if dt.tzinfo is None or dt.utcoffset() is None:
                raise ValueError("window times must include a timezone (e.g. 'Z')")
        start, end = (dt.astimezone(timezone.utc) for dt in v)
        if end <= start:
            raise ValueError("window end must be after window start")
        return start, end


class Scope(_Frozen):
    in_scope: list[NonEmptyStr] = Field(min_length=1)
    out_of_scope: list[NonEmptyStr] = Field(default_factory=list)

    @field_validator("in_scope", "out_of_scope")
    @classmethod
    def _check_targets(cls, v: list[str]) -> list[str]:
        return [normalize_target(item) for item in v]


NAME_AND_IP_MODES = ("once", "both")
DEFAULT_APPROVE_PORTS_OVER = 1000


class Intensity(_Frozen):
    max_rps: int = Field(gt=0, le=10_000)
    destructive: bool = False
    # A host listed in scope by name and by address: "once" (default) runs nuclei
    # on the name only; "both" also runs it on the address (its default virtual host).
    name_and_ip: str = "once"
    # An nmap call scanning more ports per host than this needs operator
    # approval, whatever its risk.
    approve_ports_over: int = DEFAULT_APPROVE_PORTS_OVER

    @field_validator("approve_ports_over", mode="before")
    @classmethod
    def _check_approve_ports_over(cls, v: object) -> object:
        if isinstance(v, bool) or not isinstance(v, int) or v < 1:
            raise ValueError(f"approve_ports_over must be an integer >= 1, got {v!r}")
        return v

    @field_validator("name_and_ip", mode="before")
    @classmethod
    def _check_name_and_ip(cls, v: object) -> object:
        if v not in NAME_AND_IP_MODES:
            raise ValueError(f"name_and_ip must be 'once' or 'both', got {v!r}")
        return v


LLM_PROVIDERS = ("anthropic", "local")
DEFAULT_ALLOWED_PROVIDER = "local"


class PlannerPolicy(_Frozen):
    """Which LLM providers may plan this engagement (``op06d run --planner llm``)."""

    allowed_providers: list[Literal["anthropic", "local"]] = Field(min_length=1)

    @field_validator("allowed_providers")
    @classmethod
    def _dedupe(cls, v: list[str]) -> list[str]:
        return sorted(set(v))


# Public out-of-band (interactsh) servers: callback data about a client's systems
# must never go to a third party, so these are refused outright.
PUBLIC_INTERACTSH_DOMAINS = (
    "oast.pro", "oast.live", "oast.site", "oast.online", "oast.fun", "oast.me",
    "interact.sh", "interactsh.com",
)


def _is_public_interactsh(host: str) -> bool:
    return any(host == d or host.endswith("." + d) for d in PUBLIC_INTERACTSH_DOMAINS)


class Engagement(_Frozen):
    engagement: NonEmptyStr
    authorization: Authorization
    scope: Scope
    intensity: Intensity
    objective: NonEmptyStr
    # Optional self-hosted interactsh server for out-of-band checks. Absent means
    # out-of-band detection stays OFF (nuclei is run with -no-interactsh).
    interactsh_server: NonEmptyStr | None = None
    planner: PlannerPolicy | None = None

    def provider_allowed(self, provider: str) -> bool:
        if provider not in LLM_PROVIDERS:
            return False
        if self.planner is None:
            return provider == DEFAULT_ALLOWED_PROVIDER
        return provider in self.planner.allowed_providers

    @field_validator("engagement")
    @classmethod
    def _check_engagement_id(cls, v: str) -> str:
        # Runs after NonEmptyStr strips outer whitespace, so " acme " loads as
        # "acme" (harmless); any whitespace, "/", "\" or NUL left inside fails.
        if not is_valid_engagement_id(v):
            raise ValueError(ENGAGEMENT_ID_RULE)
        return v

    @field_validator("interactsh_server")
    @classmethod
    def _check_interactsh(cls, v: str | None) -> str | None:
        if v is None:
            return None
        host = normalize_target(v)
        if "/" in host or host.startswith("*") or _is_public_interactsh(host):
            raise ValueError(
                "interactsh_server must be a plain self-hosted hostname, never a public "
                "interactsh server"
            )
        try:
            ipaddress.ip_address(host)
        except ValueError:
            return host
        raise ValueError("interactsh_server must be a hostname, not an IP address")

    @model_validator(mode="after")
    def _no_exact_overlap(self) -> Engagement:
        dup = set(self.scope.in_scope) & set(self.scope.out_of_scope)
        if dup:
            raise ValueError(
                f"entries listed as both in_scope and out_of_scope: {sorted(dup)}"
            )
        return self


def parse_engagement(text: str) -> Engagement:
    """Parse and validate engagement YAML text."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise EngagementError(f"invalid YAML: {exc}") from None
    if not isinstance(data, dict):
        raise EngagementError("engagement file must be a YAML mapping")
    try:
        return Engagement.model_validate(data)
    except ValidationError as exc:
        raise EngagementError(_format_errors(exc)) from None


def load_engagement(path: str | Path) -> Engagement:
    """Load and validate an engagement file from disk."""
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise EngagementError(f"cannot read {p}: {exc}") from None
    return parse_engagement(text)


def _format_errors(exc: ValidationError) -> str:
    lines = ["engagement file failed validation:"]
    for err in exc.errors():
        loc = ".".join(str(x) for x in err["loc"]) or "<root>"
        lines.append(f"  - {loc}: {err['msg']}")
    return "\n".join(lines)
