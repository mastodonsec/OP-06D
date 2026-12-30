# SPDX-License-Identifier: AGPL-3.0-or-later
"""The operator's model profiles file (``--model-profiles``): named model
endpoints, each with its wire format, base URL, model and where its key is
read from. It is never part of the engagement file.

Loading validates every profile and reads no key. An error names the profile
and the field, never a value from the file, so a key written there by mistake
is not repeated.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, ValidationError, field_validator, model_validator

from op06d.engagement import CredentialError, check_credential_source, read_credential
from op06d.providers import LOCAL, endpoint_host, is_loopback, provider_of
from op06d.tool_env import TOOL_ENV_ALLOWLIST

__all__ = ["FORMATS", "ModelProfile", "ModelProfiles", "ProfileError", "load_model_profiles", "read_profile_key",
           "request_url"]

FORMATS = ("anthropic", "openai", "ollama", "llamacpp")
# What each format's adapter adds to base_url, which is used as it is written.
REQUEST_PATHS = {"anthropic": "/v1/messages", "openai": "/chat/completions", "ollama": "/api/chat",
                 "llamacpp": "/v1/chat/completions"}
PROFILE_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_FIELD_RE = re.compile(r"[a-z_]{1,32}")
MAX_FILE_BYTES = 256 * 1024


class ProfileError(ValueError):
    """The profiles file, the chosen profile or its key cannot be used. The message never holds a key."""


def request_url(format: str, base_url: str) -> str:
    """The URL requests go to: ``base_url`` as written, and the format's own path."""
    return base_url.rstrip("/") + REQUEST_PATHS[format]


class ModelProfile(BaseModel):
    """One profile. ``provider`` is where the data goes, from ``base_url`` alone."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True, hide_input_in_errors=True)

    format: Literal["anthropic", "openai", "ollama", "llamacpp"]
    base_url: str
    model: str = Field(min_length=1, max_length=200)
    key: str | None = None
    context_tokens: int | None = Field(default=None, ge=256)
    max_output_tokens: int | None = Field(default=None, ge=256)
    timeout: float | None = Field(default=None, gt=0, allow_inf_nan=False)
    allow_private: list[str] = Field(default_factory=list)
    price_input_per_mtok: float | None = Field(default=None, ge=0, allow_inf_nan=False)
    price_output_per_mtok: float | None = Field(default=None, ge=0, allow_inf_nan=False)
    # How the endpoint is asked to constrain the reply.
    output: Literal["json_schema", "json_object", "none"] | None = None
    token_limit_field: Literal["max_tokens", "max_completion_tokens"] | None = None
    temperature: Literal[0, "omit"] | None = None

    _name: str = PrivateAttr(default="")
    _provider: str = PrivateAttr(default="")

    @property
    def name(self) -> str:
        return self._name

    @property
    def provider(self) -> str:
        return self._provider

    @property
    def endpoint(self) -> str:
        """``host[:port]``, as it may be shown."""
        return endpoint_host(self.base_url)

    @field_validator("model")
    @classmethod
    def _check_model(cls, v: str) -> str:
        if not v.isprintable() or v != v.strip():
            raise ValueError("must be one printable line without leading or trailing spaces")
        return v

    @field_validator("key")
    @classmethod
    def _check_key(cls, v: str | None) -> str | None:
        if v is None:
            return None
        check_credential_source(v, where="a model profile")
        # A tool process inherits these variables, so a key in one of them would reach every tool.
        if v.startswith("env:") and v[4:].upper() in {name.upper() for name in TOOL_ENV_ALLOWLIST}:
            raise ValueError("this variable is passed on to every tool process; keep the key in another one")
        return v

    @model_validator(mode="after")
    def _check(self) -> ModelProfile:
        self._provider = provider_of(self.base_url, self.allow_private)
        self._check_path()
        if self.key is None and (self._provider != LOCAL or self.format == "anthropic"):
            raise ValueError("key is required (env:NAME or file:/absolute/path) for an endpoint that is not local, "
                             "and for the anthropic format")
        if self.key is not None and not self.base_url.lower().startswith("https://") and not is_loopback(self.base_url):
            raise ValueError("a key is sent over http only to a loopback address: use https:// for a private address")
        if (self.price_input_per_mtok is None) != (self.price_output_per_mtok is None):
            raise ValueError("give both price_input_per_mtok and price_output_per_mtok, or neither")
        for field, formats in (("output", ("openai", "ollama")), ("token_limit_field", ("openai",)),
                               ("temperature", ("openai", "ollama", "llamacpp"))):
            if getattr(self, field) is not None and self.format not in formats:
                raise ValueError(f"{field} applies to format {' or '.join(formats)} only")
        return self

    def _check_path(self) -> None:
        """Refuse a base_url that already ends in (the start of) the path the format adds."""
        path = self.base_url.lower().rstrip("/")
        added = REQUEST_PATHS[self.format]
        parts = added.strip("/").split("/")
        for n in range(len(parts), 0, -1):
            ending = "/" + "/".join(parts[:n])
            if path.endswith(ending):
                raise ValueError(f"base_url ends in {ending}, but the {self.format} format adds {added} itself: "
                                 f"leave {ending} out of base_url")


class ModelProfiles:
    """A loaded file: its profiles by name, its path and its SHA-256."""

    def __init__(self, path: Path, sha256: str, profiles: dict[str, ModelProfile]) -> None:
        self.path, self.sha256, self.profiles = path, sha256, profiles

    def get(self, name: str) -> ModelProfile:
        try:
            return self.profiles[name]
        except KeyError:
            raise ProfileError(f"{self.path} has no profile with the name given (it has: "
                               f"{', '.join(sorted(self.profiles))})") from None


class _Loader(yaml.SafeLoader):
    """YAML's safe loader, refusing a key given twice."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        seen = set()
        for key, _ in node.value:
            if isinstance(key, yaml.ScalarNode):
                if key.value in seen:
                    raise yaml.constructor.ConstructorError(None, None, "a key is given twice", key.start_mark)
                seen.add(key.value)
        return super().construct_mapping(node, deep=deep)


def _where(loc: tuple[Any, ...]) -> str:
    # An unknown key's name comes from the file: show it only when it looks like a field name.
    return ".".join(str(part) if isinstance(part, int) or _FIELD_RE.fullmatch(str(part)) else "(a key not shown)"
                    for part in loc)


def _parse(text: str, path: Path) -> dict[str, ModelProfile]:
    try:
        data = yaml.load(text, Loader=_Loader)  # noqa: S506 - a SafeLoader
    except (yaml.YAMLError, ValueError, RecursionError) as exc:
        mark = getattr(exc, "problem_mark", None)
        twice = getattr(exc, "problem", None) == "a key is given twice"
        raise ProfileError(f"{path}: " + ("a key is given twice" if twice else "invalid YAML")
                           + (f" (line {mark.line + 1})" if mark is not None else "")) from None
    if not isinstance(data, dict) or set(data) != {"profiles"}:
        raise ProfileError(f"{path}: the file must hold one key, profiles")
    entries = data["profiles"]
    if not isinstance(entries, dict) or not entries:
        raise ProfileError(f"{path}: profiles must map at least one name to a profile")
    out: dict[str, ModelProfile] = {}
    for n, (name, entry) in enumerate(entries.items(), start=1):
        if not isinstance(name, str) or not PROFILE_NAME_RE.fullmatch(name):
            raise ProfileError(f"{path}: profile {n}: a name is 1-64 characters of [A-Za-z0-9._-], starting with a "
                               "letter or digit")
        if not isinstance(entry, dict):
            raise ProfileError(f"{path}: profile {name}: must be a mapping of fields")
        try:
            profile = ModelProfile.model_validate(entry)
        except ValidationError as exc:
            problems = "; ".join(
                (f"{_where(e['loc'])}: " if e["loc"] else "") + e["msg"].removeprefix("Value error, ")
                for e in exc.errors(include_input=False, include_url=False))
            raise ProfileError(f"{path}: profile {name}: {problems}") from None
        profile._name = name
        out[name] = profile
    return out


def load_model_profiles(path: str | Path) -> ModelProfiles:
    """Read and validate the whole file. No key is read."""
    p = Path(path)
    try:
        with p.open("rb") as f:
            raw = f.read(MAX_FILE_BYTES + 1)
        if len(raw) > MAX_FILE_BYTES:
            raise ProfileError(f"{p} is larger than {MAX_FILE_BYTES // 1024} KiB: not a model profiles file")
        text = raw.decode("utf-8")
    except OSError as exc:
        raise ProfileError(f"cannot read the model profiles file {p}: {exc.strerror or type(exc).__name__}") from None
    except UnicodeDecodeError:
        raise ProfileError(f"{p} is not UTF-8 text") from None
    return ModelProfiles(p, hashlib.sha256(raw).hexdigest(), _parse(text, p))


def read_profile_key(profile: ModelProfile) -> str | None:
    """Read the profile's key from its source and register it with the secret
    redaction; None for a profile without one. Call it only once the
    engagement allows the profile's provider."""
    if profile.key is None:
        return None
    try:
        key = read_credential("model", profile.name, profile.key).reveal()
    except CredentialError as exc:
        raise ProfileError(f"model profile {profile.name}: {exc}") from None
    if any(c.isspace() for c in key):
        raise ProfileError(f"model profile {profile.name}: the key contains whitespace")
    if not key.isascii() or not key.isprintable():
        raise ProfileError(f"model profile {profile.name}: the key holds characters that no HTTP header can carry")
    return key
