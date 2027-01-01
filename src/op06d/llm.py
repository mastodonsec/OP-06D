# SPDX-License-Identifier: AGPL-3.0-or-later
"""Production adapters for the ``op06d.orchestrator.LLM`` protocol:

* ``AnthropicLLM`` - the hosted Claude Messages API (official ``anthropic``
  SDK, optional extra ``llm-anthropic``). The API key is read only from the
  ``ANTHROPIC_API_KEY`` environment variable.
* ``ChatLLM`` - a chat endpoint in the OpenAI-compatible, Ollama or
  llama.cpp format, local or not; ``LocalLLM`` is the one the ``--llm-*``
  flags describe, on loopback or on an explicitly allowed private address.

A model profile (``op06d.model_profiles``) selects either one, with its own
endpoint and key. Every adapter sends its key to its own endpoint only and
treats a redirect as an error.

Each adapter sets ``last_usage`` after every call. API failures raise
``LLMUnavailable`` after bounded retries; configuration problems raise
``LLMConfigError`` before anything runs.
"""

from __future__ import annotations

import functools
import json
import os
import random
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import urlsplit

from op06d import interrupt
from op06d.model_profiles import ModelProfile, ProfileError, read_profile_key, request_url
from op06d.providers import ANTHROPIC, LOCAL, ProviderError, endpoint_host, parse_ip, private_addresses
from op06d.redaction import register_secret, scrub_text

__all__ = [
    "LLMError", "LLMConfigError", "LLMUnavailable", "LLMRefused", "Usage", "RetryPolicy", "LLMSettings",
    "AnthropicLLM", "ChatLLM", "LocalLLM", "ReplyFormat", "FREE_TEXT", "action_reply", "choice_reply", "action_schema", "action_grammar",
    "validate_local_endpoint", "build_llm", "check_settings", "profile_key", "refuse_sdk_headers", "PROVIDERS", "LOCAL_RUNTIMES", "ANTHROPIC_API_KEY_ENV",
    "validate_anthropic_key", "MIN_ANTHROPIC_KEY_CHARS",
]

PROVIDERS = ("anthropic", "local")
LOCAL_RUNTIMES = ("ollama", "llamacpp", "openai")
ANTHROPIC_API_KEY_ENV = "ANTHROPIC_API_KEY"
ANTHROPIC_ENDPOINT = "https://api.anthropic.com"
# The SDK adds this variable's headers to every request, and no argument turns that off.
ANTHROPIC_HEADERS_ENV = "ANTHROPIC_CUSTOM_HEADERS"

DEFAULT_ANTHROPIC_MODEL = "claude-opus-5-6"
DEFAULT_LOCAL_MODEL = "llama3.1:8b-instruct-q5_K_M"
DEFAULT_LOCAL_ENDPOINT = "http://127.0.0.1:11434"

ANTHROPIC_PRICES_PER_MTOK: dict[str, tuple[float, float]] = {
    "claude-opus-5-6": (4.0, 20.0),
    "claude-opus-5-5": (4.0, 20.0),
    "claude-sonnet-5-5": (2.0, 10.0),
    "claude-haiku-5-5": (0.10, 0.50),
}

TRANSIENT_STATUSES = frozenset({408, 409, 425, 429, 500, 502, 503, 504, 529})
MAX_RETRY_AFTER_SECONDS = 60.0


MIN_ANTHROPIC_KEY_CHARS = 40
ANTHROPIC_KEY_PREFIX = "sk-ant-"
_ERROR_TYPE_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}")


class LLMError(Exception):
    """Base class for model-adapter failures.

    ``http_status`` and ``error_type`` say why a call failed (for example 401
    and ``authentication_error``) when the adapter knows; neither ever holds
    response text or key material.
    """

    http_status: int | None = None
    error_type: str | None = None

    def with_cause(self, http_status: object = None, error_type: object = None) -> "LLMError":
        if isinstance(http_status, int) and not isinstance(http_status, bool) and 100 <= http_status <= 599:
            self.http_status = http_status
        if isinstance(error_type, str) and _ERROR_TYPE_RE.fullmatch(error_type):
            self.error_type = error_type
        return self


class LLMConfigError(LLMError):
    """The adapter cannot be constructed as configured; nothing has run."""


class LLMUnavailable(LLMError):
    """The model could not produce a reply (non-retryable error or retries exhausted)."""


class LLMRefused(LLMError):
    """The model declined the request."""


class _BadRequest(LLMUnavailable):
    pass


def _capped(configured: int, cap: int | None) -> int:
    return configured if cap is None else max(1, min(configured, cap))


@dataclass(frozen=True)
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0


@dataclass(frozen=True)
class RetryPolicy:
    attempts: int = 4
    base_delay: float = 1.0
    max_delay: float = 30.0
    sleep: Callable[[float], None] = time.sleep
    jitter: Callable[[], float] = random.random

    def delay(self, attempt: int, retry_after: float | None) -> float:
        if retry_after is not None and retry_after >= 0:
            return min(retry_after, MAX_RETRY_AFTER_SECONDS)
        return min(self.base_delay * (2 ** attempt) + self.jitter(), self.max_delay)


class _Transient(Exception):
    def __init__(self, label: str, retry_after: float | None = None, *,
                 http_status: int | None = None, error_type: str | None = None) -> None:
        super().__init__(label)
        self.label = label
        self.retry_after = retry_after
        self.http_status = http_status
        self.error_type = error_type


def _with_retries(call: Callable[[], Any], policy: RetryPolicy, what: str) -> Any:
    last: _Transient | None = None
    for attempt in range(max(1, policy.attempts)):
        try:
            return call()
        except _Transient as exc:
            last = exc
            if attempt + 1 >= policy.attempts:
                break
            policy.sleep(policy.delay(attempt, exc.retry_after))
            if interrupt.stop_requested():
                break  # the run was stopped while this call was on its own thread: send nothing more
    label = last.label if last is not None else "unknown error"
    raise LLMUnavailable(
        scrub_text(f"{what}: gave up after {policy.attempts} attempts ({label})")
    ).with_cause(getattr(last, "http_status", None), getattr(last, "error_type", None))


def _api_error_type(exc: Exception) -> str | None:
    """The API's own error type (``authentication_error``, ...) from an SDK
    exception's parsed body. Only a short identifier is accepted, so no
    message text can come through."""
    body = getattr(exc, "body", None)
    if not isinstance(body, Mapping):
        return None
    inner = body.get("error")
    value = inner.get("type") if isinstance(inner, Mapping) else body.get("type")
    return value if isinstance(value, str) and _ERROR_TYPE_RE.fullmatch(value) else None


def refuse_sdk_headers() -> None:
    """Raise ``LLMConfigError`` when ``ANTHROPIC_CUSTOM_HEADERS`` is set: its
    headers could replace the credential. The message never holds its value."""
    if ANTHROPIC_HEADERS_ENV in os.environ:
        raise LLMConfigError(f"{ANTHROPIC_HEADERS_ENV} is set, and the anthropic SDK would add its headers to every "
                             "request; unset it to use the anthropic format")


def validate_anthropic_key(key: object, *, source: str = ANTHROPIC_API_KEY_ENV) -> str:
    """Return ``key`` if it is plausibly an Anthropic API key, else raise
    ``LLMConfigError``. The message names ``source`` and gives the length,
    never the value."""
    if not isinstance(key, str) or not key:
        raise LLMConfigError(
            f"{source} is not set; the API key is read only from the environment"
        )
    problem = None
    if any(c.isspace() for c in key):
        problem = "contains whitespace"
    elif not key.startswith(ANTHROPIC_KEY_PREFIX):
        problem = f"does not start with {ANTHROPIC_KEY_PREFIX!r}"
    elif len(key) < MIN_ANTHROPIC_KEY_CHARS:
        problem = f"is too short (a real key has at least {MIN_ANTHROPIC_KEY_CHARS} characters)"
    if problem:
        raise LLMConfigError(
            f"{source} does not look like an Anthropic API key: it {problem}; "
            f"the value is {len(key)} character(s) long. Set it again "
            "(a masked prompt can take a paste as a single character)"
        )
    return key


def _retry_after(headers: object) -> float | None:
    try:
        value = headers.get("retry-after") if headers is not None else None  # type: ignore[union-attr]
        return float(value) if value is not None else None
    except (TypeError, ValueError, AttributeError):
        return None


# --- the action schema -------------------------------------------------------

ToolParameters = Mapping[str, Mapping[str, Mapping[str, Any]]]
"""Per tool name, per parameter name, a JSON-schema fragment for the value
(``GatedToolbox.describe()``'s ``parameter_schema``)."""


def _action_branch(tool: dict[str, Any], parameters: dict[str, Any]) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "type": {"type": "string", "enum": ["action"]},
            "tool": tool,
            "target": {"type": "string"},
            "parameters": parameters,
            "reason": {"type": "string"},
        },
        "required": ["type", "tool", "target", "parameters", "reason"],
        "additionalProperties": False,
    }


def action_schema(tool_names: Sequence[str], tool_parameters: ToolParameters | None = None) -> dict[str, Any]:
    """JSON schema for one planner reply (action or done).

    One action branch per tool: ``tool`` is pinned to that name and
    ``parameters`` is an object of that tool's parameter fragments, none of
    them required and no others allowed. A tool with no entry in
    ``tool_parameters`` takes any object."""
    names = sorted({str(n) for n in tool_names})
    known = tool_parameters or {}
    branches = []
    for name in names:
        parameters: dict[str, Any] = {"type": "object"}
        if name in known:
            parameters.update(
                properties={str(k): dict(v) for k, v in sorted(known[name].items())},
                additionalProperties=False,
            )
        branches.append(_action_branch({"type": "string", "enum": [name]}, parameters))
    if not names:
        branches.append(_action_branch({"type": "string"}, {"type": "object"}))
    return {
        "anyOf": [
            *branches,
            {
                "type": "object",
                "properties": {
                    "type": {"type": "string", "enum": ["done"]},
                    "summary": {"type": "string"},
                },
                "required": ["type", "summary"],
                "additionalProperties": False,
            },
        ]
    }


_GBNF_COMMON = r'''
value ::= object | array | string | number | "true" | "false" | "null"
object ::= "{" ws ( string ws ":" ws value ( ws "," ws string ws ":" ws value )* )? ws "}"
array ::= "[" ws ( value ( ws "," ws value )* )? ws "]"
string ::= "\"" ( [^"\\\x7F\x00-\x1F] | "\\" ( ["\\/bfnrt] | "u" [0-9a-fA-F] [0-9a-fA-F] [0-9a-fA-F] [0-9a-fA-F] ) )* "\""
number ::= "-"? ( "0" | [1-9] [0-9]* ) ( "." [0-9]+ )? ( [eE] [-+]? [0-9]+ )?
integer ::= "-"? ( "0" | [1-9] [0-9]* )
ws ::= ( " " | "\n" | "\t" )*
'''


def _gbnf_quoted(text: object, what: str) -> str:
    """The GBNF literal that matches ``text`` as a JSON string."""
    if not isinstance(text, str) or not text or any(c in text for c in '"\\') or not text.isprintable():
        raise LLMConfigError(f"{what} {text!r} cannot be expressed in the grammar")
    return f'"\\"{text}\\""'


def _gbnf_value(fragment: Mapping[str, Any], what: str) -> str:
    """A GBNF expression for the values a parameter fragment admits. Enums of
    strings, the scalar types and arrays (with ``minItems`` of 0 or 1) are
    expressed; numeric ranges, ``maxItems`` and anything else are not, and
    fall back to the type or to any JSON value."""
    enum = fragment.get("enum")
    if isinstance(enum, (list, tuple)) and enum:
        return "( " + " | ".join(_gbnf_quoted(v, f"{what} value") for v in enum) + " )"
    kind = fragment.get("type")
    if kind == "array":
        items = fragment.get("items") if isinstance(fragment.get("items"), Mapping) else {}
        item = _gbnf_value(items, what)
        some = f'{item} ( ws "," ws {item} )*'
        if not fragment.get("minItems"):
            some = f"( {some} )?"
        return f'"[" ws {some} ws "]"'
    return {"string": "string", "integer": "integer", "number": "number",
            "boolean": '( "true" | "false" )', "object": "object"}.get(kind, "value")


def _gbnf_parameters(index: int, parameters: Mapping[str, Mapping[str, Any]], tool: str) -> list[str]:
    """Rules for one tool's ``parameters`` object: its keys only, each at most
    once and each optional, in name order."""
    keys = sorted(str(k) for k in parameters)
    if not keys:
        return [f'params-{index} ::= "{{" ws "}}"']
    rules = []
    for i, key in enumerate(keys):
        what = f"{tool} parameter"
        rules.append(f'p{index}-kv{i} ::= {_gbnf_quoted(key, what)} ws ":" ws '
                     f'{_gbnf_value(parameters[key], f"{what} {key}")}')
        if i + 1 < len(keys):  # what may follow key i: any later keys, still in order
            later = f"p{index}-rest{i + 1}" if i + 2 < len(keys) else ""
            rules.append(f'p{index}-rest{i} ::= ( ws "," ws p{index}-kv{i + 1} )? {later}'.rstrip())
    starts = " | ".join(f"p{index}-kv{i}" + (f" p{index}-rest{i}" if i + 1 < len(keys) else "")
                        for i in range(len(keys)))
    return [f'params-{index} ::= "{{" ws ( ( {starts} ) ws )? "}}"', *rules]


def action_grammar(tool_names: Sequence[str], tool_parameters: ToolParameters | None = None) -> str:
    """GBNF grammar (llama.cpp) for ``action_schema``: the same tool names, and
    per tool the same parameter keys and value shapes.

    It is narrower than the schema in one way and wider in two. Parameter
    keys must come in name order (JSON objects are unordered; the fixed order
    is what keeps each key optional and unrepeated in a grammar). Numeric
    ranges and ``maxItems`` are not expressed. ``validate_parameters`` decides
    either way."""
    names = sorted({str(n) for n in tool_names})
    known = tool_parameters or {}
    done = ('done ::= "{" ws "\\"type\\"" ws ":" ws "\\"done\\"" ws "," ws '
            '"\\"summary\\"" ws ":" ws string ws "}"')

    def action(rule: str, tool: str, parameters: str) -> str:
        return (f'{rule} ::= "{{" ws "\\"type\\"" ws ":" ws "\\"action\\"" ws "," ws '
                f'"\\"tool\\"" ws ":" ws {tool} ws "," ws "\\"target\\"" ws ":" ws string ws "," ws '
                f'"\\"parameters\\"" ws ":" ws {parameters} ws "," ws "\\"reason\\"" ws ":" ws string ws "}}"')

    quoted = [_gbnf_quoted(n, "tool name") for n in names]
    if not names:
        rules = ["root ::= action | done", action("action", "string", "object"), done]
        return "\n".join(rules) + _GBNF_COMMON
    rules = ["root ::= action | done",
             "action ::= " + " | ".join(f"action-{i}" for i in range(len(names))), done]
    for i, name in enumerate(names):
        if name in known:
            rules.append(action(f"action-{i}", quoted[i], f"params-{i}"))
            rules += _gbnf_parameters(i, known[name], name)
        else:
            rules.append(action(f"action-{i}", quoted[i], "object"))
    return "\n".join(rules) + _GBNF_COMMON


# --- message shaping ---------------------------------------------------------

def _alternating(messages: Sequence[Mapping[str, str]]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for m in messages:
        role = m.get("role") if m.get("role") in ("user", "assistant") else "user"
        content = str(m.get("content", ""))
        if out and out[-1]["role"] == role:
            out[-1]["content"] += "\n\n" + content
        else:
            out.append({"role": role, "content": content})
    if not out or out[0]["role"] != "user":
        out.insert(0, {"role": "user", "content": "Begin."})
    return out


# --- hosted: Anthropic ---------------------------------------------------------

class AnthropicLLM:
    """The Messages API through the ``anthropic`` SDK. Without ``key`` the key
    comes from ``ANTHROPIC_API_KEY`` and ``base_url`` stays Anthropic's own.
    The address, the credential and the redirect rule are always passed to
    the SDK, so none of its environment variables decides them."""

    def __init__(
        self,
        model: str = DEFAULT_ANTHROPIC_MODEL,
        *,
        client: Any = None,
        environ: Mapping[str, str] | None = None,
        key: str | None = None,
        base_url: str = ANTHROPIC_ENDPOINT,
        provider: str = ANTHROPIC,
        max_output_tokens: int = 16_000,
        timeout: float = 120.0,
        retry: RetryPolicy | None = None,
    ) -> None:
        if not isinstance(model, str) or not model.strip():
            raise LLMConfigError("a model name is required")
        self.provider = provider
        self.endpoint_class = "local" if provider == LOCAL else "hosted"
        if key is None:
            if base_url != ANTHROPIC_ENDPOINT:
                raise LLMConfigError(f"{ANTHROPIC_API_KEY_ENV} goes to {ANTHROPIC_ENDPOINT} only")
            key = (os.environ if environ is None else environ).get(ANTHROPIC_API_KEY_ENV) or ""
        else:
            self.output_mode = "none"  # a profile's run records it: the reply is not constrained
        if key:
            register_secret(key)
        if client is None:
            if provider == ANTHROPIC:
                validate_anthropic_key(key)
            refuse_sdk_headers()
            try:
                import anthropic
            except ImportError:
                raise LLMConfigError(
                    "the anthropic SDK is not installed (pip install 'op06d[llm-anthropic]')"
                ) from None
            client = anthropic.Anthropic(
                api_key=key, base_url=base_url, max_retries=0, timeout=timeout, open_telemetry=False,
                http_client=anthropic.DefaultHttpxClient(
                    follow_redirects=False, timeout=timeout, trust_env=provider != LOCAL),
            )
        self._client = client
        self.model = model
        self._max_output = max_output_tokens
        self._retry = retry or RetryPolicy()
        self._output_cap: int | None = None
        self.last_usage: Usage | None = None

    def set_output_cap(self, cap: int | None) -> None:
        """Bound the next requests' ``max_tokens`` to ``min(configured, cap)``."""
        self._output_cap = cap

    def _classify(self, exc: Exception) -> Exception:
        status = getattr(exc, "status_code", None)
        name = type(exc).__name__
        if isinstance(status, int):
            api_type = _api_error_type(exc)
            label = f"{name} (HTTP {status}{', ' + api_type if api_type else ''})"
            if status in TRANSIENT_STATUSES:
                return _Transient(label, _retry_after(getattr(getattr(exc, "response", None), "headers", None)),
                                  http_status=status, error_type=api_type)
            return LLMUnavailable(f"model API error: {label}").with_cause(status, api_type)
        mro = {c.__name__ for c in type(exc).__mro__}
        if mro & {"APIConnectionError", "APITimeoutError"} or isinstance(exc, (OSError, TimeoutError)):
            return _Transient(name, error_type=name)
        return LLMUnavailable(f"model API error: {name}").with_cause(None, name)

    def _call(self, system: str, messages: list[dict[str, str]]) -> Any:
        kwargs: dict[str, Any] = {
            "model": self.model, "max_tokens": _capped(self._max_output, self._output_cap),
            "system": system, "messages": messages,
        }
        try:
            return self._client.messages.create(**kwargs)
        except Exception as exc:
            raise self._classify(exc) from None

    def complete(self, system: str, messages: Sequence[Mapping[str, str]]) -> str:
        self.last_usage = None
        resp = _with_retries(
            lambda: self._call(system, _alternating(messages)), self._retry, "anthropic",
        )
        usage = getattr(resp, "usage", None)
        self.last_usage = Usage(
            int(getattr(usage, "input_tokens", 0) or 0), int(getattr(usage, "output_tokens", 0) or 0),
        )
        if getattr(resp, "stop_reason", None) == "refusal":
            raise LLMRefused("model declined the request (stop_reason=refusal)")
        return "".join(
            getattr(b, "text", "") for b in getattr(resp, "content", []) or []
            if getattr(b, "type", None) == "text"
        )


# --- chat endpoints: OpenAI-compatible / Ollama / llama.cpp ----------------------

Transport = Callable[[str, bytes, float], tuple[int, bytes, Mapping[str, str]]]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def _post_json(url: str, body: bytes, timeout: float, *, key: str | None = None,
               use_proxy: bool = False) -> tuple[int, bytes, Mapping[str, str]]:
    """POST ``body`` to ``url``, with ``key`` as its bearer token. No redirect
    is followed. With ``use_proxy`` the proxy variables count, as for any
    HTTPS client; without it they are ignored."""
    proxies = urllib.request.ProxyHandler() if use_proxy else urllib.request.ProxyHandler({})
    opener = urllib.request.build_opener(proxies, _NoRedirect())
    headers = {"Content-Type": "application/json"}
    if key is not None:
        headers["Authorization"] = f"Bearer {key}"
    req = urllib.request.Request(url, data=body, method="POST", headers=headers)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read() or b"", dict(exc.headers or {})


def validate_local_endpoint(endpoint: str, allowed_private: Sequence[str] = ()) -> str:
    """Return the normalized base URL, or raise ``LLMConfigError``. Accepted:
    ``localhost``, a loopback IP literal, or a private IP literal listed in
    ``allowed_private``."""
    if not isinstance(endpoint, str) or not endpoint:
        raise LLMConfigError("an endpoint URL is required")
    try:
        allowed = private_addresses(allowed_private)
    except ProviderError as exc:
        raise LLMConfigError(str(exc)) from None
    try:
        parts = urlsplit(endpoint)
        port = parts.port
    except ValueError as exc:
        raise LLMConfigError(f"invalid endpoint URL: {exc}") from None
    if parts.scheme not in ("http", "https"):
        raise LLMConfigError("endpoint must be an http:// or https:// URL")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise LLMConfigError("endpoint must not carry credentials, a query or a fragment")
    host = (parts.hostname or "").lower()
    if host != "localhost":
        ip = parse_ip(host)
        if ip is None:
            raise LLMConfigError(
                f"endpoint host {host!r} must be localhost or an IP literal (no DNS names)"
            )
        if not ip.is_loopback and ip not in allowed:
            raise LLMConfigError(
                f"endpoint {host} is not loopback and is not an explicitly allowed private address; "
                "refusing to send engagement data to it"
            )
    path = parts.path.rstrip("/")
    for suffix in ("/v1", "/api"):
        if path.endswith(suffix):
            path = path[: -len(suffix)]
    del port
    return f"{parts.scheme}://{parts.netloc}{path}"


@dataclass(frozen=True)
class ReplyFormat:
    """The shape a model's reply must have, given by the caller: a name and a
    JSON schema and, for llama.cpp, a function that returns the equivalent
    GBNF grammar."""
    name: str
    schema: Mapping[str, Any]
    grammar: Callable[[], str] | None = None


# No shape at all: the reply is text for a person, and nothing is asked of the endpoint.
FREE_TEXT = ReplyFormat("text", {})


def choice_reply(name: str, key: str, choices: ToolParameters) -> ReplyFormat:
    """A reply that names one of ``choices`` under ``key`` and gives its
    ``arguments``: ``{key: choice, "arguments": {...}}``, each argument optional."""
    def schema(choice: str) -> dict[str, Any]:
        return {"type": "object", "properties": {
            key: {"type": "string", "enum": [choice]},
            "arguments": {"type": "object", "properties": {k: dict(v) for k, v in choices[choice].items()},
                          "additionalProperties": False},
        }, "required": [key, "arguments"], "additionalProperties": False}

    def grammar() -> str:
        rules = ["root ::= " + " | ".join(f"choice-{i}" for i in range(len(choices)))]
        for i, (choice, parameters) in enumerate(choices.items()):
            rules.append(f'choice-{i} ::= "{{" ws {_gbnf_quoted(key, "key")} ws ":" ws {_gbnf_quoted(choice, "choice")} '
                         f'ws "," ws "\\"arguments\\"" ws ":" ws params-{i} ws "}}"')
            rules += _gbnf_parameters(i, parameters, choice)
        return "\n".join(rules) + _GBNF_COMMON

    return ReplyFormat(name, {"anyOf": [schema(choice) for choice in choices]}, grammar)


def action_reply(tool_names: Sequence[str], tool_parameters: ToolParameters | None = None) -> ReplyFormat:
    """The planner's reply format: one action, or done."""
    return ReplyFormat("op06d_planner_reply", action_schema(tool_names, tool_parameters),
                       lambda: action_grammar(tool_names, tool_parameters))


class ChatLLM:
    """A chat endpoint in the ``openai``, ``ollama`` or ``llamacpp`` format,
    local or not. ``url`` is the full request URL and ``provider`` where it
    sends the data (``op06d.providers``). ``output`` is how the endpoint is
    asked to constrain the reply; it is never changed, except by
    ``plain_json_fallback`` (Ollama only), and ``output_mode`` says what is in
    use. A key goes to ``url`` only, and a redirect is an error."""

    def __init__(
        self,
        model: str,
        *,
        url: str,
        format: str,
        provider: str,
        reply: ReplyFormat,
        key: str | None = None,
        output: str = "json_schema",
        token_limit_field: str = "max_tokens",
        send_temperature: bool = True,
        plain_json_fallback: bool = False,
        context_tokens: int = 8_192,
        max_output_tokens: int = 1_024,
        timeout: float = 300.0,
        retry: RetryPolicy | None = None,
        transport: Transport | None = None,
    ) -> None:
        if not isinstance(model, str) or not model.strip():
            raise LLMConfigError("a model name is required")
        if format not in LOCAL_RUNTIMES:
            raise LLMConfigError(f"runtime must be one of {LOCAL_RUNTIMES}")
        local = provider == LOCAL
        self.provider = provider
        self.endpoint_class = "local" if local else "hosted"
        self.url = url
        self.model = model
        self.format = format
        self.context_tokens = context_tokens
        self._max_output = max_output_tokens
        self._timeout = timeout
        self._retry = retry or RetryPolicy()
        self._transport = transport or functools.partial(_post_json, key=key, use_proxy=not local)
        self._what = "local endpoint" if local else f"model endpoint {endpoint_host(url)}"
        self._token_field = token_limit_field
        self._send_temperature = send_temperature
        self._fallback = plain_json_fallback and format == "ollama"
        self._output_cap: int | None = None
        self.output_mode = "grammar" if format == "llamacpp" else output
        self.last_usage: Usage | None = None
        self.set_reply_format(reply)

    def set_output_cap(self, cap: int | None) -> None:
        """Bound the next requests' output tokens to ``min(configured, cap)``."""
        self._output_cap = cap

    def set_reply_format(self, reply: ReplyFormat) -> None:
        """Constrain the next replies to ``reply``, as far as the endpoint can;
        ``FREE_TEXT`` asks for nothing."""
        grammar = None
        self._constrained = reply is not FREE_TEXT
        if self.format == "llamacpp" and self._constrained:
            if reply.grammar is None:
                raise LLMConfigError(f"the llamacpp format needs a grammar for {reply.name}")
            grammar = reply.grammar()
        self._reply_name, self._schema, self._grammar = reply.name, reply.schema, grammar

    def _request(self, system: str, messages: list[dict[str, str]]) -> dict[str, Any]:
        chat = [{"role": "system", "content": system}, *messages]
        max_output = _capped(self._max_output, self._output_cap)
        body: dict[str, Any] = {"model": self.model, "messages": chat, "stream": False}
        if self.format == "ollama":
            if self._constrained and self.output_mode != "none":
                body["format"] = self._schema if self.output_mode == "json_schema" else "json"
            body["options"] = {"num_ctx": self.context_tokens, "num_predict": max_output}
            if self._send_temperature:
                body["options"]["temperature"] = 0
            return body
        body[self._token_field] = max_output
        if self._send_temperature:
            body["temperature"] = 0
        if not self._constrained:
            return body
        if self.format == "llamacpp":
            body["grammar"] = self._grammar
        elif self.output_mode == "json_schema":
            # Not "strict": that mode wants every property listed in "required", and a
            # tool's parameters are all optional.
            body["response_format"] = {
                "type": "json_schema",
                "json_schema": {"name": self._reply_name, "schema": self._schema, "strict": False},
            }
        elif self.output_mode == "json_object":
            body["response_format"] = {"type": "json_object"}
        return body

    def _post(self, payload: bytes) -> dict[str, Any]:
        """One request. A failure is described by its status or exception type
        alone: neither the response body nor an exception's text is kept."""
        try:
            status, raw, headers = self._transport(self.url, payload, self._timeout)
        except (OSError, TimeoutError, urllib.error.URLError) as exc:
            raise _Transient(type(exc).__name__, error_type=type(exc).__name__) from None
        except Exception as exc:  # http.client's own errors can hold what the server sent
            raise LLMUnavailable(f"{self._what}: {type(exc).__name__}").with_cause(None, type(exc).__name__) from None
        if status in TRANSIENT_STATUSES:
            raise _Transient(f"HTTP {status}", _retry_after({k.lower(): v for k, v in headers.items()}),
                             http_status=status)
        if 300 <= status < 400:
            raise LLMUnavailable(f"{self._what} answered with a redirect (HTTP {status}), which is not followed"
                                 ).with_cause(status)
        if status == 404:
            raise LLMUnavailable(
                f"{self._what} returned 404 (is model {self.model!r} available on the server?)"
            ).with_cause(status)
        if status == 400:
            raise _BadRequest(f"{self._what} returned HTTP 400" + self._bad_request_hint()).with_cause(status)
        if not 200 <= status < 300:
            raise LLMUnavailable(f"{self._what} returned HTTP {status}").with_cause(status)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise LLMUnavailable(f"{self._what} returned a response that is not JSON") from None
        if not isinstance(data, dict):
            raise LLMUnavailable(f"{self._what} returned an unexpected response shape")
        return data

    def _bad_request_hint(self) -> str:
        return (f" (the request used output {self.output_mode}; if the endpoint does not take it, or the token limit "
                "field or the temperature, set output, token_limit_field or temperature in the model profile)")

    def complete(self, system: str, messages: Sequence[Mapping[str, str]]) -> str:
        self.last_usage = None
        chat = _alternating(messages)

        def send() -> dict[str, Any]:
            payload = json.dumps(self._request(system, chat)).encode("utf-8")
            return _with_retries(lambda: self._post(payload), self._retry,
                                 "local model" if self.provider == LOCAL else self._what)

        try:
            data = send()
        except _BadRequest:
            if not self._fallback or self.output_mode != "json_schema":
                raise
            self.output_mode = "json"
            data = send()
        try:
            if self.format == "ollama":
                text = data["message"]["content"]
                counts = data.get("prompt_eval_count"), data.get("eval_count")
            else:
                text = data["choices"][0]["message"]["content"]
                u = data.get("usage") or {}
                counts = u.get("prompt_tokens"), u.get("completion_tokens")
            # Without counts the run's budget is charged the caller's own estimate, not nothing.
            usage = None if counts == (None, None) else Usage(int(counts[0] or 0), int(counts[1] or 0))
        except (KeyError, IndexError, TypeError, ValueError, AttributeError):
            raise LLMUnavailable(f"{self._what} returned an unexpected response shape") from None
        self.last_usage = usage
        if not isinstance(text, str):
            raise LLMUnavailable(f"{self._what} returned non-text content")
        return text


class LocalLLM(ChatLLM):
    """The planner's local endpoint as the ``--llm-*`` flags describe it."""

    def __init__(
        self,
        model: str = DEFAULT_LOCAL_MODEL,
        *,
        endpoint: str = DEFAULT_LOCAL_ENDPOINT,
        runtime: str = "ollama",
        tool_names: Sequence[str] = (),
        tool_parameters: ToolParameters | None = None,
        reply: ReplyFormat | None = None,
        context_tokens: int = 8_192,
        max_output_tokens: int = 1_024,
        timeout: float = 300.0,
        allowed_private: Sequence[str] = (),
        retry: RetryPolicy | None = None,
        transport: Transport | None = None,
    ) -> None:
        base_url = validate_local_endpoint(endpoint, allowed_private)
        super().__init__(
            model, url=base_url + ("/api/chat" if runtime == "ollama" else "/v1/chat/completions"),
            format=runtime, provider=LOCAL, reply=reply or action_reply(tool_names, tool_parameters),
            plain_json_fallback=True, context_tokens=context_tokens, max_output_tokens=max_output_tokens,
            timeout=timeout, retry=retry, transport=transport)

    def _bad_request_hint(self) -> str:
        return ""


# --- settings + factory --------------------------------------------------------

@dataclass(frozen=True)
class LLMSettings:
    """The model a run uses: from the ``--llm-*`` flags, or from a model
    ``profile``, which then gives every other value."""
    provider: str
    model: str | None = None
    endpoint: str | None = None
    runtime: str = "ollama"
    context_tokens: int | None = None
    max_output_tokens: int | None = None
    timeout: float | None = None
    allowed_private: tuple[str, ...] = field(default_factory=tuple)
    profile: ModelProfile | None = None

    @classmethod
    def from_profile(cls, profile: ModelProfile) -> "LLMSettings":
        return cls(provider=profile.provider, model=profile.model, endpoint=profile.base_url,
                   runtime=profile.format, context_tokens=profile.context_tokens,
                   max_output_tokens=profile.max_output_tokens, timeout=profile.timeout,
                   allowed_private=tuple(profile.allow_private), profile=profile)

    def resolved(self) -> "LLMSettings":
        if self.profile is None and self.provider not in PROVIDERS:
            raise LLMConfigError(f"provider must be one of {PROVIDERS}")
        if self.provider == "anthropic":
            if self.profile is None and self.endpoint not in (None, ANTHROPIC_ENDPOINT):
                raise LLMConfigError(
                    f"the anthropic provider only talks to {ANTHROPIC_ENDPOINT}; --llm-endpoint is "
                    "for the local provider"
                )
            defaults = dict(model=DEFAULT_ANTHROPIC_MODEL, endpoint=ANTHROPIC_ENDPOINT,
                            context_tokens=200_000, max_output_tokens=16_000, timeout=120.0)
        elif self.provider == LOCAL:
            defaults = dict(model=DEFAULT_LOCAL_MODEL, endpoint=DEFAULT_LOCAL_ENDPOINT,
                            context_tokens=8_192, max_output_tokens=1_024, timeout=300.0)
        else:  # a profile of another service: it names its model and endpoint
            defaults = dict(model=self.model, endpoint=self.endpoint,
                            context_tokens=32_000, max_output_tokens=4_096, timeout=120.0)
        values = {k: getattr(self, k) if getattr(self, k) is not None else v for k, v in defaults.items()}
        for name in ("context_tokens", "max_output_tokens"):
            v = values[name]
            if isinstance(v, bool) or not isinstance(v, int) or v < 256:
                raise LLMConfigError(f"{name} must be an integer >= 256")
        if values["max_output_tokens"] >= values["context_tokens"]:
            raise LLMConfigError("max_output_tokens must be smaller than context_tokens")
        if not values["timeout"] or values["timeout"] <= 0:
            raise LLMConfigError("timeout must be positive")
        return LLMSettings(
            provider=self.provider, runtime=self.runtime, allowed_private=tuple(self.allowed_private),
            profile=self.profile, **values,
        )

    @property
    def endpoint_class(self) -> str:
        return "local" if self.provider == LOCAL else "hosted"

    @property
    def format(self) -> str:
        """The endpoint's wire format."""
        if self.profile is not None:
            return self.profile.format
        return "anthropic" if self.provider == "anthropic" else self.runtime

    def identity(self, role: str) -> dict[str, Any]:
        """What is shown and recorded of the model: never a key, where it is
        read from, or a URL with a path."""
        s = self.resolved()
        return {
            "role": role, **({"profile": s.profile.name} if s.profile is not None else {}),
            "provider": s.provider, "model": s.model, "endpoint_class": s.endpoint_class,
            "endpoint": endpoint_host(s.endpoint or ""), "format": s.format,
        }


def check_settings(settings: LLMSettings) -> None:
    """The checks the adapter makes before it is built, without a key and
    without sending anything. Raises ``LLMConfigError``."""
    if settings.format == "anthropic":
        refuse_sdk_headers()
    if settings.provider == LOCAL and settings.profile is None:
        validate_local_endpoint(settings.endpoint or "", settings.allowed_private)


def build_llm(settings: LLMSettings, *, tool_names: Sequence[str] = (),
              tool_parameters: ToolParameters | None = None,
              reply: ReplyFormat | None = None, retry: RetryPolicy | None = None) -> AnthropicLLM | ChatLLM:
    """The adapter for ``settings``. ``reply`` is the caller's reply format;
    without it, the planner's for ``tool_names``. ``retry`` replaces the
    default retries. A profile's key is read here: call this only once the engagement allows ``settings.provider``."""
    s = settings.resolved()
    reply = reply or action_reply(tool_names, tool_parameters)
    if s.profile is None:
        if s.provider == "anthropic":
            return AnthropicLLM(s.model, max_output_tokens=s.max_output_tokens, timeout=s.timeout, retry=retry)
        return LocalLLM(
            s.model, endpoint=s.endpoint, runtime=s.runtime, reply=reply,
            context_tokens=s.context_tokens, max_output_tokens=s.max_output_tokens,
            timeout=s.timeout, allowed_private=s.allowed_private, retry=retry,
        )
    p = s.profile
    check_settings(s)
    key = profile_key(p)
    if p.format == "anthropic":
        return AnthropicLLM(s.model, key=key, base_url=p.base_url, provider=p.provider,
                            max_output_tokens=s.max_output_tokens, timeout=s.timeout, retry=retry)
    return ChatLLM(
        s.model, url=request_url(p.format, p.base_url), format=p.format, provider=p.provider, reply=reply, key=key,
        output=p.output or "json_schema", token_limit_field=p.token_limit_field or "max_tokens",
        send_temperature=p.temperature != "omit", context_tokens=s.context_tokens,
        max_output_tokens=s.max_output_tokens, timeout=s.timeout, retry=retry,
    )


def profile_key(profile: ModelProfile) -> str | None:
    """The profile's key, read now and checked; ``LLMConfigError`` when it is missing or cannot be one."""
    try:
        key = read_profile_key(profile)
    except ProfileError as exc:
        raise LLMConfigError(str(exc)) from None
    if profile.provider == ANTHROPIC:
        validate_anthropic_key(key, source=f"the key of model profile {profile.name}")
    return key
