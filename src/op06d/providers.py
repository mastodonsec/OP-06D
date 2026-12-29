# SPDX-License-Identifier: AGPL-3.0-or-later
"""Provider identity: where a model endpoint sends the engagement's data.

``provider_of`` names the provider of a base URL: ``local`` (localhost, a
loopback IP, or a private IP literal the operator listed), ``anthropic`` (the
Claude API's own host) or the URL's host in lower case, with ``:port`` when
the port is not 443. ``normalize_provider`` gives an engagement file's
``allowed_providers`` entry the same form, so the two are compared as plain
strings. Nothing here resolves a name or opens a connection: a DNS name is
always a provider of its own, whatever address it resolves to.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Iterable
from urllib.parse import SplitResult, urlsplit

__all__ = ["ANTHROPIC", "LOCAL", "ProviderError", "endpoint_host", "is_loopback", "normalize_provider",
           "parse_ip", "private_addresses", "provider_of"]

LOCAL = "local"
ANTHROPIC = "anthropic"
ANTHROPIC_HOST = "api.anthropic.com"
HTTPS_PORT = 443

_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_NUMERIC_LABEL_RE = re.compile(r"[0-9]+|0x[0-9a-f]*")

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class ProviderError(ValueError):
    """The URL or the policy entry names no provider that may be used."""


def parse_ip(value: str) -> IPAddress | None:
    """The IP literal ``value``, an IPv4-mapped IPv6 address as its IPv4 one; None for anything else."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def private_addresses(entries: Iterable[str]) -> frozenset[IPAddress]:
    """The operator's list of private addresses a local endpoint may use."""
    allowed = set()
    for entry in entries:
        ip = parse_ip(str(entry))
        if ip is None or not ip.is_private or ip.is_global or ip.is_unspecified or ip.is_multicast:
            raise ProviderError(f"allowed private address {entry!r} is not a private IP address")
        allowed.add(ip)
    return frozenset(allowed)


def _split(url: str) -> SplitResult:
    if not isinstance(url, str) or not url:
        raise ProviderError("an endpoint URL is required")
    if "@" in url or "?" in url or "#" in url:  # first, and without the URL: it may hold a password
        raise ProviderError("the URL must not carry credentials, a query or a fragment")
    if not url.isascii() or not url.isprintable() or " " in url or "\\" in url:
        raise ProviderError("the URL must be plain ASCII without spaces, control characters or backslashes")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise ProviderError("the URL is not valid (check its host and port)") from None
    if parts.scheme not in ("http", "https"):
        raise ProviderError("the URL must start with http:// or https://")
    if not parts.hostname or port == 0 or parts.netloc.endswith(":"):
        raise ProviderError("the URL must name a host, and a port from 1 to 65535 when it names one")
    return parts


def _dns_provider(host: str, port: int | None) -> str:
    """The provider name of a DNS host; ``ProviderError`` for a host that is not a plain DNS name."""
    if host.endswith("."):
        raise ProviderError(f"host {host!r}: write it without the trailing dot")
    labels = host.split(".")
    if len(host) > 253 or not all(_LABEL_RE.fullmatch(label) for label in labels):
        raise ProviderError(f"host {host!r} is not a host name (no wildcards)")
    if _NUMERIC_LABEL_RE.fullmatch(labels[-1]):  # 127.1, 0x7f.1, 2130706433: addresses in disguise
        raise ProviderError(f"host {host!r} is neither a host name nor an IP address in its usual form")
    if len(labels) < 2 or labels[-1] == "localhost":
        raise ProviderError(f"host {host!r} is not a full host name (with a dot, for example api.example.com)")
    if port in (None, HTTPS_PORT):
        return ANTHROPIC if host == ANTHROPIC_HOST else host
    return f"{host}:{port}"


def provider_of(base_url: str, allow_private: Iterable[str] = ()) -> str:
    """The provider of ``base_url``, or ``ProviderError`` when the URL may not
    be used: credentials, a query or a fragment in it, a public IP literal, a
    private one that is not in ``allow_private``, or http to a host that is
    not local."""
    allowed = private_addresses(allow_private)
    parts = _split(base_url)
    host = (parts.hostname or "").lower()
    ip = parse_ip(host)
    if host == "localhost" or (ip is not None and (ip.is_loopback or ip in allowed)):
        return LOCAL
    if ip is not None:
        raise ProviderError(
            f"{host} is a private address that allow_private does not list" if ip.is_private and not ip.is_unspecified
            else f"{host} is an IP address that is neither loopback nor private: use the service's host name")
    provider = _dns_provider(host, parts.port)
    if parts.scheme != "https":
        raise ProviderError(f"{host} is not local, so its URL must start with https://")
    return provider


def is_loopback(base_url: str) -> bool:
    """Whether ``base_url`` stays on this host (localhost or a loopback IP)."""
    host = (_split(base_url).hostname or "").lower()
    ip = parse_ip(host)
    return host == "localhost" or (ip is not None and ip.is_loopback)


def endpoint_host(base_url: str) -> str:
    """``host[:port]`` of a URL as it may be shown and recorded: never its path or credentials."""
    return urlsplit(base_url).netloc.rpartition("@")[2].lower()


def normalize_provider(entry: str) -> str:
    """An ``allowed_providers`` entry in ``provider_of``'s form: ``local``,
    ``anthropic``, or a host name with an optional port."""
    value = entry.strip().lower()
    if value in (LOCAL, ANTHROPIC):
        return value
    if "@" in value or "/" in value or "?" in value or "#" in value:
        raise ProviderError("a provider is 'local', 'anthropic' or a host name with an optional :port, never a URL")
    parts = _split(f"https://{value}")
    host = parts.hostname or ""
    if host == "localhost" or parse_ip(host) is not None:
        raise ProviderError(f"{value!r} is an address, not a provider: list 'local' for a model on this host or on "
                            "a private address")
    return _dns_provider(host, parts.port)
