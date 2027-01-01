"""Engagement-file schema and loader.

The engagement file is the safety boundary: the guardrail gate reads scope,
window and intensity from it. It is therefore validated strictly on load and
the resulting models are immutable. Any problem raises ``EngagementError``;
there is no partial or "best effort" load.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Annotated, Any, Mapping

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PrivateAttr,
    StringConstraints,
    ValidationError,
    ValidationInfo,
    field_validator,
    model_validator,
)

from op06d.providers import LOCAL, normalize_provider
from op06d.redaction import MIN_SECRET_CHARS, register_secret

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
    # A host listed in scope by name and by address: "once" (default) runs httpx,
    # ffuf and nuclei on the name only; "both" also runs them on the address (its default
    # virtual host).
    name_and_ip: str = "once"
    # An nmap call scanning more ports per host than this needs operator
    # approval, whatever its risk.
    approve_ports_over: int = DEFAULT_APPROVE_PORTS_OVER
    # Tools without a packets-per-second cap (ToolPlugin long_running with
    # has_packet_rate_cap False) that the client's written authorization allows to
    # run: pre-approved, never asked at run time. A tool without a cap that is not
    # listed is refused before anything reaches its service. Each entry is a tool
    # name; the list form leaves room for a later per-tool entry with options.
    allow_uncapped: list[NonEmptyStr] = Field(default_factory=list)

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


# What a model may be used for. Each role has its own block in the engagement
# file, and an entry in one block never counts for the other.
MODEL_ROLES = ("planner", "console")
DEFAULT_ALLOWED_PROVIDER = LOCAL


class ProviderPolicy(_Frozen):
    """Which model providers may receive this engagement's data in one role:
    ``local``, ``anthropic`` or host names (``op06d.providers``)."""

    allowed_providers: list[str] = Field(min_length=1)

    @field_validator("allowed_providers")
    @classmethod
    def _normalize(cls, v: list[str]) -> list[str]:
        return sorted({normalize_provider(entry) for entry in v})


# Public out-of-band (interactsh) servers: callback data about a client's systems
# must never go to a third party, so these are refused outright.
PUBLIC_INTERACTSH_DOMAINS = (
    "oast.pro", "oast.live", "oast.site", "oast.online", "oast.fun", "oast.me",
    "interact.sh", "interactsh.com",
)


def _is_public_interactsh(host: str) -> bool:
    return any(host == d or host.endswith("." + d) for d in PUBLIC_INTERACTSH_DOMAINS)


# A tool credential's reference: an id the audit log, the report and the
# evidence store may show. Never the value.
CREDENTIAL_REF_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_ENV_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
CREDENTIAL_SOURCES = ("env:", "file:")


class CredentialError(ValueError):
    """A tool credential could not be read. The message never holds its value."""


class Credential:
    """A tool credential read from its source. Its value is registered with
    the secret redaction when it is read, and only ``reveal()`` returns it:
    ``repr`` and ``str`` show the reference."""

    __slots__ = ("name", "ref", "source", "_value")

    def __init__(self, name: str, ref: str, source: str, value: str) -> None:
        self.name, self.ref, self.source, self._value = name, ref, source, value

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return f"Credential(name={self.name!r}, ref={self.ref!r})"

    __str__ = __repr__

    def __reduce__(self) -> Any:
        raise TypeError("a credential is not serialized")


def check_credential_source(source: str, *, where: str = "an engagement file") -> str:
    """``source`` when it is ``env:NAME`` or ``file:/absolute/path``, else
    ``ValueError``. The message never repeats it: it may be the secret itself."""
    if source.startswith("env:"):
        if not _ENV_NAME_RE.fullmatch(source[4:]):
            raise ValueError("source env:NAME needs an environment variable name")
        return source
    if source.startswith("file:"):
        path = source[5:]
        if not (PurePosixPath(path).is_absolute() or PureWindowsPath(path).is_absolute()):
            raise ValueError("source file:/path needs an absolute path")
        return source
    raise ValueError("source must be env:NAME or file:/absolute/path; a literal credential value "
                     f"is never accepted in {where}")


def read_credential(name: str, ref: str, source: str) -> Credential:
    """Read a tool credential from ``env:NAME`` or ``file:/path`` and register
    its value with the secret redaction. On POSIX the file must be readable
    by its owner only (mode 0600 or stricter). Raises ``CredentialError``;
    the message names the reference and the source, never the value."""
    try:
        check_credential_source(source)
    except ValueError as exc:
        raise CredentialError(f"credential {ref!r}: {exc}") from None
    if source.startswith("env:"):
        value = os.environ.get(source[4:])
        if value is None:
            raise CredentialError(f"credential {ref!r}: environment variable {source[4:]} is not set")
    else:
        path = Path(source[5:])
        try:
            mode = path.stat().st_mode
            if os.name == "posix" and stat.S_IMODE(mode) & 0o077:
                raise CredentialError(
                    f"credential {ref!r}: {path} is mode {stat.S_IMODE(mode):04o}; it must be 0600 "
                    "(readable by its owner only)")
            value = path.read_text(encoding="utf-8")
        except CredentialError:
            raise
        except (OSError, UnicodeDecodeError) as exc:
            raise CredentialError(f"credential {ref!r}: cannot read {path} ({type(exc).__name__})") from None
        value = value.rstrip("\r\n")
    if len(value) < MIN_SECRET_CHARS:
        raise CredentialError(f"credential {ref!r}: the value is shorter than {MIN_SECRET_CHARS} "
                              "characters, too short to redact reliably")
    if any(ch in value for ch in "\r\n\x00"):
        raise CredentialError(f"credential {ref!r}: the value must be one line")
    register_secret(value)
    return Credential(name, ref, source, value)


class ToolCredential(_Frozen):
    """One ``tool_credentials`` entry: where a plugin's credential comes from."""

    ref: NonEmptyStr
    source: NonEmptyStr

    @field_validator("ref")
    @classmethod
    def _check_ref(cls, v: str) -> str:
        if not CREDENTIAL_REF_RE.fullmatch(v):
            raise ValueError("ref must be 1-64 chars of [A-Za-z0-9._-], starting with a letter or digit")
        return v

    @field_validator("source")
    @classmethod
    def _check_source(cls, v: str) -> str:
        return check_credential_source(v)


class TargetHealthSettings(_Frozen):
    """The engagement's ``target_health`` block: thresholds from
    ``op06d/target_health.json`` (``op06d.target_health.THRESHOLDS``) set
    stricter for this engagement. A value that would loosen one is refused."""

    request_error_ratio: Any = None
    request_errors_min: Any = None
    time_limit_sent_ratio: Any = None
    request_rate_ratio: Any = None
    request_rate_min_seconds: Any = None
    connection_failures_min_requests: Any = None
    watchdog_start_seconds: Any = None
    watchdog_interval_seconds: Any = None
    watchdog_silent_rounds: Any = None

    @field_validator("*", mode="before")
    @classmethod
    def _check_value(cls, v: object, info: Any) -> object:
        from op06d.target_health import threshold_problem

        if v is None:
            raise ValueError("give a value or leave the key out")
        problem = threshold_problem(info.field_name, v)
        if problem:
            raise ValueError(problem)
        return v

    @model_validator(mode="after")
    def _stricter_only(self) -> TargetHealthSettings:
        from op06d.target_health import TargetHealthError, load_target_health, loosening_text, looser

        try:
            base = load_target_health()
        except TargetHealthError as exc:
            raise ValueError(str(exc)) from None
        for name, value in self.values().items():
            if looser(name, value, base[name]):
                raise ValueError(f"{name}: {loosening_text(name, value, base[name], base.file)}")
        return self

    def values(self) -> dict[str, float]:
        """The thresholds this block sets."""
        return {k: v for k, v in self.model_dump().items() if v is not None}


def declared_credential_names() -> dict[str, str]:
    """The ``tool_credentials`` names the registered plugins accept, with the plugin that declares each."""
    from op06d.toolplugin import active_registry

    return active_registry().credential_names()


class Engagement(_Frozen):
    engagement: NonEmptyStr
    authorization: Authorization
    scope: Scope
    intensity: Intensity
    objective: NonEmptyStr
    # Optional self-hosted interactsh server for out-of-band checks. Absent means
    # out-of-band detection stays OFF (nuclei is run with -no-interactsh).
    interactsh_server: NonEmptyStr | None = None
    # The model providers allowed to plan, and to serve the console. Without a
    # block, that role gets the local provider only.
    planner: ProviderPolicy | None = None
    console: ProviderPolicy | None = None
    # Credentials for long-running remote tools, by the name a plugin declares:
    # a reference and where the value is read from, never the value itself.
    tool_credentials: dict[str, ToolCredential] | None = None
    # Settings for a plugin that takes them (ToolPlugin.check_options), by plugin
    # name. An opt-in plugin is built and planned only when it is named here.
    tool_options: dict[str, dict[str, Any]] | None = None
    # Target health thresholds made stricter for this engagement (op06d.target_health).
    target_health: TargetHealthSettings | None = None
    # The values, read at load (never in model_dump, repr or the audit log).
    _credentials: dict[str, Credential] = PrivateAttr(default_factory=dict)
    # tool_options as each plugin's check_options returned them.
    _tool_options: dict[str, dict[str, Any]] = PrivateAttr(default_factory=dict)

    def tool_options_for(self, name: str) -> dict[str, Any] | None:
        """The checked ``tool_options`` entry for plugin ``name``, or None when it has none."""
        options = self._tool_options.get(name)
        return dict(options) if options is not None else None

    def credentials_for(self, names: tuple[str, ...]) -> dict[str, Credential]:
        """The credentials read at load under ``names`` (for the plugin that declares them)."""
        return {n: self._credentials[n] for n in names if n in self._credentials}

    def credential_refs(self) -> dict[str, tuple[str, str]]:
        """``name -> (ref, source)`` for every tool credential: what may be recorded."""
        return {n: (c.ref, c.source) for n, c in (self.tool_credentials or {}).items()}

    def allowed_providers(self, role: str = "planner") -> tuple[str, ...]:
        """The providers (``op06d.providers.provider_of``) allowed in ``role``."""
        if role not in MODEL_ROLES:
            raise ValueError(f"role must be one of {MODEL_ROLES}")
        policy = self.planner if role == "planner" else self.console
        return (DEFAULT_ALLOWED_PROVIDER,) if policy is None else tuple(policy.allowed_providers)

    def provider_allowed(self, provider: str, role: str = "planner") -> bool:
        return provider in self.allowed_providers(role)

    def provider_refusal(self, provider: str, role: str = "planner") -> str | None:
        """Why ``provider`` may not be used in ``role``, naming the block to edit; None when it may."""
        if self.provider_allowed(provider, role):
            return None
        block = f"{role}.allowed_providers"
        if (self.planner if role == "planner" else self.console) is None:
            why = f"no {role} block, so only 'local' is allowed; add it to {block} in the engagement file"
        else:
            why = f"{block}: {list(self.allowed_providers(role))}; add it there in the engagement file"
        if provider != LOCAL:
            why += " only if the client's authorization covers sending findings to it"
        return f"the engagement does not allow the {provider!r} LLM provider ({why})"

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

    @field_validator("tool_credentials")
    @classmethod
    def _check_tool_credentials(cls, v: dict[str, ToolCredential] | None) -> dict[str, ToolCredential] | None:
        if v is None:
            return None
        declared = declared_credential_names()
        for name in v:
            if name not in declared:
                accepted = ", ".join(sorted(declared)) or "none: no plugin in this build takes a credential"
                raise ValueError(f"no plugin accepts a credential named {name!r} (accepted: {accepted})")
        return v

    @model_validator(mode="after")
    def _read_tool_credentials(self, info: ValidationInfo) -> Engagement:
        if (info.context or {}).get("read_credentials", True) is False:
            return self  # parse_engagement(read_credentials=False): facts about the file, no secret
        values: dict[str, Credential] = {}
        for name, entry in (self.tool_credentials or {}).items():
            try:
                values[name] = read_credential(name, entry.ref, entry.source)
            except CredentialError as exc:
                raise ValueError(f"tool_credentials.{name}: {exc}") from None
        self._credentials = values
        return self

    @model_validator(mode="after")
    def _check_tool_options(self) -> Engagement:
        from op06d.toolplugin import active_registry

        checked: dict[str, dict[str, Any]] = {}
        registry = active_registry()
        given = frozenset(self.tool_credentials or {})
        for name, entry in (self.tool_options or {}).items():
            plugin = registry.get(name)
            takes = sorted(p.name for p in registry if p.check_options is not None)
            if plugin is None or plugin.check_options is None:
                accepted = ", ".join(takes) or "none: no plugin in this build takes options"
                raise ValueError(f"tool_options: no plugin named {name!r} takes options (accepted: {accepted})")
            try:
                checked[name] = dict(plugin.check_options(dict(entry), given))
            except ValueError as exc:
                raise ValueError(f"tool_options.{name}: {exc}") from None
        self._tool_options = checked
        return self

    @model_validator(mode="after")
    def _check_allow_uncapped(self) -> Engagement:
        from op06d.toolplugin import active_registry

        registry = active_registry()
        uncapped = sorted(p.name for p in registry
                          if p.long_running is not None and not p.long_running.has_packet_rate_cap)
        accepted = ", ".join(uncapped) or "none: every tool in this build holds to max_rps"
        seen: set[str] = set()
        for name in self.intensity.allow_uncapped:
            plugin = registry.get(name)
            if plugin is None:
                raise ValueError(f"intensity.allow_uncapped: no tool named {name!r} (tools without a "
                                 f"packets-per-second cap: {accepted})")
            if name not in uncapped:
                raise ValueError(f"intensity.allow_uncapped: {name} holds to max_rps, so it is never "
                                 f"pre-approved; list only tools without a packets-per-second cap ({accepted})")
            if name in seen:
                raise ValueError(f"intensity.allow_uncapped: {name} is listed twice")
            seen.add(name)
        return self

    @model_validator(mode="after")
    def _no_exact_overlap(self) -> Engagement:
        dup = set(self.scope.in_scope) & set(self.scope.out_of_scope)
        if dup:
            raise ValueError(
                f"entries listed as both in_scope and out_of_scope: {sorted(dup)}"
            )
        return self


def parse_engagement(text: str, *, read_credentials: bool = True) -> Engagement:
    """Parse and validate engagement YAML text. With ``read_credentials``
    False the tool credentials' sources are validated but never read, so the
    result holds no credential value (``op06d launch-info``)."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise EngagementError(f"invalid YAML: {exc}") from None
    if not isinstance(data, dict):
        raise EngagementError("engagement file must be a YAML mapping")
    try:
        return Engagement.model_validate(data, context={"read_credentials": read_credentials})
    except ValidationError as exc:
        raise EngagementError(_format_errors(exc)) from None


def load_engagement(path: str | Path, *, sha256: str | None = None) -> Engagement:
    """Load and validate an engagement file from disk. With ``sha256``, what is
    parsed is what was hashed: a file with another SHA-256 is refused."""
    p = Path(path)
    try:
        if sha256 is None:
            text = p.read_text(encoding="utf-8")
        else:
            raw = p.read_bytes()
            if hashlib.sha256(raw).hexdigest() != sha256:
                raise EngagementError(f"{p} changed after it was chosen. Nothing was run")
            text = raw.decode("utf-8")
    except OSError as exc:
        raise EngagementError(f"cannot read {p}: {exc}") from None
    except UnicodeDecodeError:
        raise EngagementError(f"{p} is not UTF-8 text") from None
    return parse_engagement(text)


def _format_errors(exc: ValidationError) -> str:
    lines = ["engagement file failed validation:"]
    for err in exc.errors():
        loc = ".".join(str(x) for x in err["loc"]) or "<root>"
        lines.append(f"  - {loc}: {err['msg']}")
    return "\n".join(lines)
