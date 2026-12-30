# SPDX-License-Identifier: AGPL-3.0-or-later
"""``op06d launch-info``: the facts the host launcher needs from an engagement
file (``op06d.host_launcher``), read-only.

``launch_info`` validates the file and returns its id, SHA-256, window and
the window's state, whether it enables openvas, openvas's socket paths and
the source of its credential, and the literal IPs and CIDRs in and out of
scope. With a model profile it also returns the profile's provider, whether
the engagement allows it, and the source of its key. It never reads a
credential or a key (only whether its file is there, its mode and whether
this user may read it), resolves no name (hostnames are counted, not listed
as addresses), sends nothing to a target, builds no model and writes no file. With ``egress_status`` it also asks the egress
gateway for its status, on its Unix socket.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

from op06d import __version__
from op06d.egress import GATEWAY_SOCKET_OPTION, PROBE_SOCKET_OPTION, EgressUnavailable, GatewayClient
from op06d.engagement import Engagement, EngagementError, parse_engagement
from op06d.launch import sanitize
from op06d.model_profiles import ProfileError, load_model_profiles
from op06d.preflight import WINDOW_OPEN, window_state
from op06d.targets import opted_in_for

__all__ = ["launch_info", "info_lines"]

OPENVAS = "openvas"
GMP_SOCKET_OPTION = "gmp_socket"
STATUS_KEYS = ("run_id", "count", "expires", "inside_net", "stand_ins", "inside_address", "outside_address",
               "generation", "counters", "counters_error")


def _literals(entries: Iterable[str]) -> tuple[list[str], int]:
    """The IPs and CIDRs of a scope list, and how many of its entries are names."""
    literal, names = [], 0
    for entry in entries:
        try:
            ipaddress.ip_network(entry)
        except ValueError:
            names += 1
        else:
            literal.append(entry)
    return literal, names


def _socket(path: str | None) -> dict[str, Any]:
    if not path:
        return {"path": None, "state": "not set"}
    try:
        mode = os.stat(path).st_mode
    except OSError:
        return {"path": path, "state": "missing"}
    return {"path": path, "state": "socket" if stat.S_ISSOCK(mode) else "not a socket"}


def _credential(eng: Engagement) -> dict[str, Any] | None:
    """Where openvas's credential comes from. The value is never read."""
    entry = eng.credential_refs().get(OPENVAS)
    if entry is None:
        return None
    ref, source = entry
    return _source(ref, source)


def _source(ref: str, source: str) -> dict[str, Any]:
    """An env:/file: source and, for a file, its state. The value is never read."""
    kind, _, where = source.partition(":")
    if kind == "env":
        return {"ref": ref, "source": "env", "name": where}
    out: dict[str, Any] = {"ref": ref, "source": "file", "path": where, "state": "missing"}
    try:
        mode = os.stat(where).st_mode
    except OSError:
        return out
    out["state"] = "file" if stat.S_ISREG(mode) else "not a file"
    out["mode"] = f"{stat.S_IMODE(mode):04o}"
    out["readable"] = os.access(where, os.R_OK)
    return out


def _openvas(eng: Engagement) -> dict[str, Any]:
    if OPENVAS not in opted_in_for(eng):
        return {"enabled": False}
    options = eng.tool_options_for(OPENVAS) or {}
    return {"enabled": True,
            GMP_SOCKET_OPTION: _socket(options.get(GMP_SOCKET_OPTION)),
            GATEWAY_SOCKET_OPTION: _socket(options.get(GATEWAY_SOCKET_OPTION)),
            PROBE_SOCKET_OPTION: _socket(options.get(PROBE_SOCKET_OPTION)),
            "credential": _credential(eng)}


def _status(eng: Engagement, gateway: Callable[[str], GatewayClient]) -> dict[str, Any] | None:
    options = eng.tool_options_for(OPENVAS)
    if options is None:
        return None
    path = options.get(GATEWAY_SOCKET_OPTION)
    if not path:
        return {"answered": False, "error": f"tool_options.{OPENVAS} sets no {GATEWAY_SOCKET_OPTION}"}
    try:
        status = gateway(str(path)).status()
    except EgressUnavailable as exc:
        return {"answered": False, "error": str(exc)}
    return {"answered": True, **{k: status.get(k) for k in STATUS_KEYS}}


def _planner_profile(eng: Engagement, path: str | Path, name: str) -> dict[str, Any]:
    """The chosen profile, whether the engagement allows its provider, and where its key comes from."""
    loaded = load_model_profiles(path)
    p = loaded.get(name)
    return {"name": p.name, "role": "planner", "sha256": loaded.sha256, "provider": p.provider,
            "format": p.format, "model": p.model, "endpoint": p.endpoint,
            "refusal": eng.provider_refusal(p.provider, "planner"),
            "key": _source(p.name, p.key) if p.key is not None else None}


def launch_info(path: str | Path, *, egress_status: bool = False, clock: Callable[[], datetime] | None = None,
                gateway: Callable[[str], GatewayClient] = GatewayClient, model_profiles: str | Path | None = None,
                planner_profile: str | None = None) -> dict[str, Any]:
    """The facts, as one JSON-ready object. ``EngagementError`` when the file
    cannot be read or does not validate, ``ProfileError`` for the profiles file."""
    if (model_profiles is None) != (planner_profile is None):
        raise ProfileError("--model-profiles and --planner-profile go together")
    p = Path(path)
    try:
        raw = p.read_bytes()
        text = raw.decode("utf-8")
    except OSError as exc:
        raise EngagementError(f"cannot read {p}: {exc.strerror or exc}") from None
    except UnicodeDecodeError:
        raise EngagementError(f"{p} is not UTF-8 text") from None
    eng = parse_engagement(text, read_credentials=False)
    now = (clock or (lambda: datetime.now(timezone.utc)))()
    state, window = window_state(eng, now)
    start, end = eng.authorization.window
    inside, inside_names = _literals(eng.scope.in_scope)
    outside, outside_names = _literals(eng.scope.out_of_scope)
    info: dict[str, Any] = {
        "op06d": __version__, "now": now.isoformat(), "engagement": eng.engagement,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "window": {"start": start.isoformat(), "end": end.isoformat(), "state": state,
                   "open": state == WINDOW_OPEN, "text": window},
        "openvas": _openvas(eng),
        "scope": {"in_scope": inside, "in_scope_names": inside_names,
                  "out_of_scope": outside, "out_of_scope_names": outside_names},
    }
    if model_profiles is not None and planner_profile is not None:
        info["planner_profile"] = _planner_profile(eng, model_profiles, planner_profile)
    if egress_status:
        info["egress_status"] = _status(eng, gateway)
    return sanitize(info)


def _source_text(source: dict[str, Any]) -> str:
    return (f"{source['source']}:{source.get('path') or source.get('name')}"
            + (f" ({source['state']})" if "state" in source else "") + "; not read")


def info_lines(info: dict[str, Any]) -> list[str]:
    """``launch_info``'s result as text lines."""
    scope, openvas = info["scope"], info["openvas"]
    lines = [f"engagement: {info['engagement']}", f"sha256: {info['sha256']}",
             f"window: {info['window']['start']} to {info['window']['end']}",
             f"window now: {info['window']['text']}"]
    for key in ("in_scope", "out_of_scope"):
        lines.append(f"{key}: {', '.join(scope[key]) or 'no literal address'}; "
                     f"{scope[key + '_names']} name(s), not resolved")
    if not openvas["enabled"]:
        lines.append("openvas: not enabled")
    else:
        lines.append("openvas: enabled")
        for key in (GMP_SOCKET_OPTION, GATEWAY_SOCKET_OPTION, PROBE_SOCKET_OPTION):
            lines.append(f"  {key}: {openvas[key]['path'] or '-'} ({openvas[key]['state']})")
        cred = openvas["credential"]
        if cred:
            lines.append(f"  credential: {cred['ref']} from {_source_text(cred)}")
    profile = info.get("planner_profile")
    if profile is not None:
        lines.append(f"planner profile: {profile['name']}: {profile['provider']}/{profile['model']} "
                     f"(endpoint {profile['endpoint']}, format {profile['format']})")
        lines.append(f"  provider: {profile['refusal'] or 'allowed by the engagement'}")
        lines.append("  key: " + (_source_text(profile["key"]) if profile["key"] else "none"))
    if "egress_status" in info:
        status = info["egress_status"]
        if status is None:
            lines.append("egress gateway: not asked (openvas is not enabled)")
        elif not status["answered"]:
            lines.append(f"egress gateway: no answer: {status['error']}")
        else:
            held = f"holds run {status['run_id']}'s list" if status["run_id"] or status["count"] else "holds no list"
            lines.append(f"egress gateway: {held} (count {status['count']})")
            counted = status.get("counters")
            lines.append("  packets counted: " + (", ".join(f"{k} {v}" for k, v in counted.items())
                                                  + f" (ruleset generation {status.get('generation')})" if counted
                                                  else f"unavailable: {status.get('counters_error') or 'not reported'}"))
    return lines
