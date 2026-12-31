# SPDX-License-Identifier: AGPL-3.0-or-later
"""Web services where a run reached only a default answer.

A reverse proxy or a web server with name-based sites answers a request that
names none of them with a default: a 404, its own certificate, its welcome
page. Scans of that answer find nothing, and say nothing about the sites
behind it. ``default_answers`` names those services from a stored run, and the
host name that got the answer, for the report's Executive Summary and
Limitations & Notes.

The facts come from the tool plugins (``ToolPlugin.web_facts``); this module
names no tool. Titles and certificate names come from the target: they are
compared with ``KNOWN_DEFAULTS`` and never shown. What is shown for a match is
the list's own ``label``.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from op06d.evidence_read import ActionRow, ReconstructedRun
from op06d.normalize import for_host_name, host_name_key
from op06d.toolplugin import active_registry

__all__ = ["KNOWN_DEFAULTS", "DefaultAnswer", "KnownDefault", "default_answers", "limitation_text", "no_path_text",
           "summary_text"]

CERTIFICATE = "certificate"  # the certificate's subject common name
TITLE = "title"              # the page title of the root


@dataclass(frozen=True)
class KnownDefault:
    kind: str    # CERTIFICATE or TITLE
    value: str   # compared exactly
    label: str   # what the report calls it
    source: str  # where the value is defined or matched


_TEMPLATES = "https://github.com/projectdiscovery/nuclei-templates/blob/v10.5.1/http/technologies"

# Reviewed by hand: a value is added only with a published source for its exact text.
KNOWN_DEFAULTS: tuple[KnownDefault, ...] = (
    KnownDefault(CERTIFICATE, "TRAEFIK DEFAULT CERT", "Traefik's default certificate",
                 "https://github.com/traefik/traefik/blob/v3.3.0/pkg/tls/generate/generate.go"),
    KnownDefault(CERTIFICATE, "Kubernetes Ingress Controller Fake Certificate",
                 "the Kubernetes ingress controller's default certificate",
                 "https://github.com/kubernetes/ingress-nginx/blob/controller-v1.12.0/internal/net/ssl/ssl.go"),
    KnownDefault(TITLE, "Welcome to nginx!", "nginx's default page",
                 "https://github.com/nginx/nginx/blob/release-1.28.0/docs/html/index.html"),
    KnownDefault(TITLE, "Apache2 Debian Default Page: It works", "Apache's default page on Debian",
                 "https://salsa.debian.org/apache-team/apache2/-/blob/debian/2.4.62-1/debian/index.html"),
    KnownDefault(TITLE, "Apache2 Ubuntu Default Page: It works", "Apache's default page on Ubuntu",
                 f"{_TEMPLATES}/apache/default-apache2-ubuntu-page.yaml"),
    KnownDefault(TITLE, "IIS Windows Server", "the default page of IIS",
                 f"{_TEMPLATES}/microsoft/default-windows-server-page.yaml"),
    KnownDefault(TITLE, "IIS7", "the default page of IIS 7",
                 f"{_TEMPLATES}/microsoft/default-iis7-page.yaml"),
    KnownDefault(TITLE, "Microsoft Internet Information Services 8", "the default page of IIS 8",
                 f"{_TEMPLATES}/microsoft-iis-8.yaml"),
)

_NO_SITE = (404, 421)      # the root's status when the server has no site for the request
_LOGIN = (401, 403)        # something is served there, for those who may see it


@dataclass(frozen=True)
class DefaultAnswer:
    """One web service that gave only a default answer to one requested host
    name, or to a request for the bare address."""

    url: str
    name: str | None  # the listed host name requested there; None for the address itself
    signs: tuple[str, ...]
    other_names: bool  # an action of the run used a host name on this address


@dataclass
class _Requested:
    """What one host name (or the bare address) got from one service."""

    name: str | None = None
    roots: list[Mapping[str, Any]] = field(default_factory=list)
    searched: bool = False
    paths: int = 0

    def signs(self) -> tuple[str, ...]:
        """The signs that every root answer was a default one; empty when one was not or a path was found."""
        found = [_signs(root, self.searched) for root in self.roots]
        return () if self.paths or not found or not all(found) else tuple(
            dict.fromkeys(s for signs in found for s in signs))

    def reached_a_site(self) -> bool:
        """A path was found, or a root answer shows something is served there."""
        return bool(self.paths) or any(_served(root) for root in self.roots)


def _known(kind: str, value: object) -> str | None:
    return next((k.label for k in KNOWN_DEFAULTS if k.kind == kind and k.value == value), None)


def _login_or_redirect(status: object) -> bool:
    return status in _LOGIN or (isinstance(status, int) and 300 <= status < 400)


def _served(root: Mapping[str, Any]) -> bool:
    status = root.get("status")
    return _login_or_redirect(status) or (isinstance(status, int) and 200 <= status < 300
                                          and not _known(TITLE, root.get("title")))


def _signs(root: Mapping[str, Any], no_path: bool) -> tuple[str, ...]:
    """The signs that make this root's answer a default one; empty when it is not."""
    status = root.get("status")
    certificate, title = _known(CERTIFICATE, root.get("certificate")), _known(TITLE, root.get("title"))
    no_site = status in _NO_SITE
    if _login_or_redirect(status) or not ((no_site and (no_path or certificate)) or (title and no_path)):
        return ()
    return tuple(s for s in (
        f"the root answered {status}" if no_site else None,
        f"the page is {title}" if title else None,
        f"the certificate is {certificate}" if certificate else None,
        "path discovery completed and found no path" if no_path else None) if s)


def facts_of(run: ReconstructedRun, a: ActionRow) -> list[Mapping[str, Any]]:
    """What the action's plugin reads of each web service (``web_facts``), from its coverage and findings."""
    plugin = active_registry().get(a.tool)
    if plugin is None or plugin.web_facts is None or not a.executed:
        return []
    try:
        return list(plugin.web_facts(a.coverage, [f for f in run.findings if f.source_tool == a.tool
                                                  and f.action_id == a.action_id]))
    except Exception:
        return []


def _url(address: str, scheme: str, port: int) -> str:
    return f"{scheme}://{f'[{address}]' if ':' in address else address}:{port}/"


def _order(key: tuple[str, str, int]) -> tuple[Any, ...]:
    address, scheme, port = key
    try:
        ip = ipaddress.ip_address(address)
        return (0, ip.version, int(ip), "", port, scheme)
    except ValueError:
        return (1, 0, 0, address, port, scheme)


def default_answers(run: ReconstructedRun) -> list[DefaultAnswer]:
    """The services, by address and port, that gave only a default answer, one
    entry per host name requested there. Each name is judged on its own: every
    root answer it got in this run is a default one and no path was found for
    it. A request for the bare address is listed only when no name reached a
    site on that service. An action that found its target degraded says nothing
    about a service, and a path search counts as completed only when its action
    ended ok."""
    degraded = {e.get("action_id") for e in run.health_events if e.get("state") == "degraded"}
    services: dict[tuple[str, str, int], dict[str | None, _Requested]] = {}
    named: set[str] = set()  # addresses an action used a host name on
    for a in run.actions:
        address = a.scanned_ip or a.target
        name = a.target if a.target != address else None
        if a.executed and name:
            named.add(address)
        if a.action_id in degraded:
            continue
        for fact in facts_of(run, a):
            service = services.setdefault((address, fact["scheme"], fact["port"]), {})
            requested = service.setdefault(host_name_key(name), _Requested(name))
            if isinstance(fact.get("root"), Mapping):
                requested.roots.append(fact["root"])
            requested.paths += fact.get("paths") or 0
            if fact.get("searched") is True and (a.status or "ok") == "ok":
                requested.searched = True
    out: list[DefaultAnswer] = []
    for key in sorted(services, key=_order):
        service = services[key]
        a_site = any(r.reached_a_site() for n, r in service.items() if n is not None)
        for n in sorted(service, key=lambda n: n or ""):
            signs = service[n].signs()
            if signs and not (n is None and a_site):
                out.append(DefaultAnswer(url=_url(*key), name=service[n].name, signs=signs,
                                         other_names=key[0] in named))
    return out


def _and(items: Iterable[str]) -> str:
    listed = list(items)
    return listed[0] if len(listed) == 1 else ", ".join(listed[:-1]) + " and " + listed[-1]


def _where(a: DefaultAnswer) -> str:
    """The service, and the host name that got the default answer there."""
    return f"{a.url} when requested as {a.name}" if a.name else a.url


def _which(answers: list[DefaultAnswer]) -> str:
    return ("host names this run did not request" if any(a.other_names for a in answers) else "their own host names")


def summary_text(answers: list[DefaultAnswer]) -> str:
    """The Executive Summary's statement; empty when no service gave only a default answer."""
    if not answers:
        return ""
    return (f"OP-06D got only a default answer from {len({a.url for a in answers})} web service(s): "
            f"{_and(_where(a) for a in answers)}. If sites are served there under {_which(answers)}, they were not "
            "tested, and the absence of findings says nothing about them. See Limitations & Notes.")


def limitation_text(answers: list[DefaultAnswer]) -> str:
    """The run's one Limitations & Notes entry: the services, the signs seen for each and what to do."""
    if not answers:
        return ""
    listed = "; ".join(f"{_where(a)} ({'; '.join(a.signs)})" for a in answers)
    return (f"OP-06D got only a default answer from: {listed}. OP-06D does not know whether "
            f"other sites exist there. Sites may be served there under {_which(answers)}: ask the client for the host "
            "names served at these addresses, add them to the scope, and run again. OP-06D never guesses host names.")


def no_path_text(facts: Iterable[Mapping[str, Any]], hostname: str | None = None) -> str:
    """For a completed path search: each service where it found no path, with
    ``hostname``, the name it requested there, and the requests it sent."""
    out = []
    for fact in facts:
        if fact.get("searched") is not True or fact.get("paths"):
            continue
        sent = fact.get("requests")
        failed = f", {fact['errors']} of them failed" if fact.get("errors") else ""
        out.append(f"No path found on {for_host_name(str(fact.get('url')), hostname)}: "
                   + (f"{sent} requests sent there{failed}." if isinstance(sent, int) else
                      "the number of requests sent there was not recorded."))
    return " ".join(out)
