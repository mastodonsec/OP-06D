# SPDX-License-Identifier: AGPL-3.0-or-later
"""The OpenVAS egress gateway, OP-06D's side.

Greenbone's ospd-openvas sends OpenVAS's packets. It sits on a Docker network
of its own that is internal: Docker forwards nothing from it to any other
network. Its only other member is the OP-06D egress gateway (``op06d
egress-gateway``, ``op06d.egress_service``), which answers for a pool of
stand-in addresses on that network. While a run's allowlist is loaded, each
address the run's OpenVAS actions scan has one stand-in: the gateway
translates the stand-in 1:1 to the real address (DNAT) and sends it out of
its other leg, masqueraded. Every other packet from the internal network is
rejected with ICMP administratively prohibited; with no list there are no
stand-ins, so nothing leaves. A probe sidecar (``op06d egress-probe``)
shares ospd-openvas's network namespace and makes one TCP connect on
request, so OP-06D can see what that namespace reaches. Both listen on Unix
sockets on a volume the OP-06D container mounts; OP-06D itself has no
Docker access and no network leg there.

This module is what a run does with them (``EgressGuard``):

* **Allowlist.** At run open, after the gate's DNS pins, the run takes the
  addresses its OpenVAS actions scan (the pinned address of a hostname, or
  the IP itself), gives each the next free stand-in of the gateway's pool in
  address order, and loads the mapping with the engagement window end as
  expiry (``egress_allowlist_loaded``, which records the mapping). It clears
  the list when the run closes, on every exit path, and ``op06d runs
  --close`` clears a crashed run's list when the gateway still holds it
  (``egress_allowlist_cleared``).
* **Check at the brief.** Before EXIT / RUN NOW, the probe tries one TCP
  connect to port ``OUT_OF_SCOPE_PORT`` of addresses on the internal network
  that the gateway must reject (a stand-in not on the list, the gateway's own
  address; a timeout here means no gateway answered: INCONCLUSIVE), and of
  real addresses off that network that must not connect (``PUBLIC_PROBE_ADDRESS``,
  the lowest address of each scanned address's /24 that is not in scope, the
  gateway's outside address, the OP-06D host, and each scanned address
  itself, reached directly; rejected or timeout is blocked). Any connected or
  reset: FAIL (``egress_check``, the brief's ``egress:`` lines). Nothing is
  sent to a target here: a direct connect to a scanned address cannot leave
  the internal network.
* **Check per address.** After RUN NOW, when an OpenVAS action has passed the
  gate, the probe makes one TCP connect to the address's stand-in, on the
  first open port this run's port scans found on it, once per address per
  run: connected or reset means reachable; rejected is FAIL and a timeout
  INCONCLUSIVE for that address (``egress_check``).
* **Refusals.** Before each OpenVAS action the gateway's active list must be
  this run's (same run id, same SHA-256 of the mapping) and the check must
  be PASS; otherwise the action is refused with one of ``REFUSAL_CODES``.
  Other tools are not affected.

The OpenVAS plugin gets the stand-in with its request
(``op06d.remote.RemoteRequest.egress``), submits it to gvmd in place of the
real address and maps every result back to the real address, so the store,
the report, the gate and the audit log name real addresses only; the
mapping is in the allowlist's audit entries.

The wire format (``encode``/``decode``) is one JSON object per connection
each way, at most ``MAX_MESSAGE_BYTES``. ``op06d.egress_service`` serves it.
docs/openvas-tool.md describes the whole for operators.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import socket
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Iterable, Mapping, Protocol, Sequence

__all__ = [
    "GATEWAY_SOCKET_OPTION", "PROBE_SOCKET_OPTION", "PUBLIC_PROBE_ADDRESS", "OUT_OF_SCOPE_PORT",
    "CONNECTED", "RESET", "REJECTED", "TIMEOUT", "RESULTS", "BLOCKED", "REACHABLE", "PASS", "FAIL",
    "INCONCLUSIVE", "EGRESS_NOT_CONFIGURED", "EGRESS_GATEWAY_UNAVAILABLE", "EGRESS_ALLOWLIST_MISMATCH",
    "EGRESS_CHECK_FAILED", "EGRESS_CHECK_INCONCLUSIVE", "REFUSAL_CODES",
    "EVENT_EGRESS_ALLOWLIST_LOADED", "EVENT_EGRESS_ALLOWLIST_CLEARED", "EVENT_EGRESS_CHECK",
    "ProtocolError", "EgressUnavailable", "encode", "decode", "check_address", "canonical_addresses",
    "canonical_mapping", "allowlist_sha256", "assign_stand_ins", "GatewayClient", "ProbeClient", "Probe",
    "brief_probes", "brief_verdict", "in_scope_verdict", "EgressGuard", "report_lines", "clear_recorded",
]

# tool_options.openvas keys: the sockets' paths inside the OP-06D container.
GATEWAY_SOCKET_OPTION = "egress_gateway_socket"
PROBE_SOCKET_OPTION = "egress_probe_socket"

# The brief's probes: a public address (Cloudflare's resolver) and the port every
# one of them uses. None of them may connect, whatever the port.
PUBLIC_PROBE_ADDRESS = "1.1.1.1"
OUT_OF_SCOPE_PORT = 80
PROBE_TIMEOUT_S = 3.0  # the probe's TCP connect timeout
SOCKET_TIMEOUT_S = 15.0  # one request to the gateway or the probe, answer included
MAX_MESSAGE_BYTES = 65_536
MAX_ADDRESSES = 1_024
MAX_RUN_ID_CHARS = 64

# A probe's result.
CONNECTED = "connected"  # the TCP handshake completed: the address is reachable
RESET = "reset"  # the address answered with a TCP reset: reachable, port closed
REJECTED = "rejected"  # ICMP administratively prohibited (the gateway), or no route (the internal network)
TIMEOUT = "timeout"  # no answer before the timeout
RESULTS = (CONNECTED, RESET, REJECTED, TIMEOUT)

# What a probe must show (besides REJECTED: rejected by the gateway).
BLOCKED = "blocked"  # rejected or timeout: off the internal network, where Docker forwards nothing
REACHABLE = "reachable"  # connected or reset: a scanned address, through its stand-in

PASS = "PASS"
FAIL = "FAIL"
INCONCLUSIVE = "INCONCLUSIVE"

# Refusal codes of an OpenVAS action ("deny: <code>: <why>").
EGRESS_NOT_CONFIGURED = "egress_not_configured"  # tool_options.openvas names no gateway or probe socket
EGRESS_GATEWAY_UNAVAILABLE = "egress_gateway_unavailable"  # the gateway did not answer or refused the list
EGRESS_ALLOWLIST_MISMATCH = "egress_allowlist_mismatch"  # the gateway's active list is not this run's
EGRESS_CHECK_FAILED = "egress_check_failed"  # a probe connected where it must not, or was rejected where it must reach
EGRESS_CHECK_INCONCLUSIVE = "egress_check_inconclusive"  # a probe timed out where it must not, or could not run
REFUSAL_CODES = (EGRESS_NOT_CONFIGURED, EGRESS_GATEWAY_UNAVAILABLE, EGRESS_ALLOWLIST_MISMATCH,
                 EGRESS_CHECK_FAILED, EGRESS_CHECK_INCONCLUSIVE)

# Audit events.
EVENT_EGRESS_ALLOWLIST_LOADED = "egress_allowlist_loaded"
EVENT_EGRESS_ALLOWLIST_CLEARED = "egress_allowlist_cleared"
EVENT_EGRESS_CHECK = "egress_check"
TOOL_GATEWAY = "egress_gateway"  # the audit entries' tool
TOOL_PROBE = "egress_probe"

PHASE_BRIEF = "brief"
PHASE_IN_SCOPE = "in_scope"


class ProtocolError(ValueError):
    """A message that is not one JSON object of the expected shape."""


class EgressUnavailable(Exception):
    """The gateway or the probe could not be reached, or refused the request."""


# --- the wire format ----------------------------------------------------------------

def encode(message: Mapping[str, Any]) -> bytes:
    data = (json.dumps(dict(message), sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    if len(data) > MAX_MESSAGE_BYTES:
        raise ProtocolError(f"message longer than {MAX_MESSAGE_BYTES} bytes")
    return data


def decode(data: bytes) -> dict[str, Any]:
    """One JSON object, optionally ending in one newline; ``ProtocolError`` otherwise."""
    if not isinstance(data, (bytes, bytearray)):
        raise ProtocolError("not bytes")
    if len(data) > MAX_MESSAGE_BYTES:
        raise ProtocolError(f"message longer than {MAX_MESSAGE_BYTES} bytes")
    text = bytes(data)
    if text.endswith(b"\n"):
        text = text[:-1]
    if not text or b"\n" in text:
        raise ProtocolError("expected one JSON object on one line")
    try:
        value = json.loads(text.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ProtocolError("not JSON") from None
    if not isinstance(value, dict):
        raise ProtocolError("not a JSON object")
    return value


def check_address(value: object) -> str:
    """A unicast IPv4 address a scan may go to, in canonical form; ``ValueError`` otherwise."""
    if not isinstance(value, str) or len(value) > 15:
        raise ValueError("not an IPv4 address")
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        raise ValueError(f"not an IPv4 address: {value!r}") from None
    if (ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local or ip.is_reserved
            or ip == ipaddress.IPv4Address("255.255.255.255")):
        raise ValueError(f"not a unicast address a scan may go to: {value}")
    return str(ip)


def _number(address: str) -> int:
    return int(ipaddress.IPv4Address(address))


def canonical_addresses(addresses: Iterable[object]) -> tuple[str, ...]:
    """Checked, de-duplicated and sorted by number."""
    unique = {check_address(a) for a in addresses}
    return tuple(sorted(unique, key=_number))


def canonical_mapping(mapping: object) -> tuple[tuple[str, str], ...]:
    """``(stand-in, address)`` pairs, checked and sorted by stand-in. The
    mapping is 1:1: no stand-in and no address twice, and no address both a
    stand-in and a scanned address. ``ValueError`` otherwise."""
    if not isinstance(mapping, Mapping):
        raise ValueError("the mapping must be an object of stand-in: address")
    pairs = [(check_address(k), check_address(v)) for k, v in mapping.items()]
    stand_ins = [k for k, _ in pairs]
    reals = [v for _, v in pairs]
    if len(set(stand_ins)) != len(stand_ins) or len(set(reals)) != len(reals):
        raise ValueError("the mapping must be 1:1: no stand-in and no address twice")
    if set(stand_ins) & set(reals):
        raise ValueError("an address cannot be a stand-in and a scanned address at once")
    return tuple(sorted(pairs, key=lambda pair: _number(pair[0])))


def allowlist_sha256(mapping: object) -> str:
    """SHA-256 of the mapping, one ``<stand-in> <address>`` line per pair in
    stand-in order: what the gateway reports for its list."""
    lines = (f"{stand_in} {real}" for stand_in, real in canonical_mapping(mapping))
    return hashlib.sha256("\n".join(lines).encode("ascii")).hexdigest()


def assign_stand_ins(addresses: Sequence[str], pool: str, taken: Iterable[str] = ()) -> dict[str, str]:
    """``{address: stand-in}``: each address, in address order, gets the next
    host address of ``pool`` that is not ``taken``. One pool address always
    stays free, for the check's unlisted stand-in. ``ValueError`` when the
    pool is too small."""
    reals = canonical_addresses(addresses)
    net = ipaddress.IPv4Network(pool)
    skip = {str(a) for a in taken} | set(reals)
    free = [str(h) for h in net.hosts() if str(h) not in skip]
    if len(free) < len(reals) + 1:
        raise ValueError(f"the gateway's stand-in pool {net} has {len(free)} free address(es); this run needs "
                         f"{len(reals) + 1} ({len(reals)} scanned and one left unlisted for the egress check)")
    return dict(zip(reals, free))


# --- the clients -----------------------------------------------------------------------

def _exchange(path: str, request: Mapping[str, Any], timeout: float) -> dict[str, Any]:
    """Send one request on the Unix socket at ``path`` and read the one answer."""
    family = getattr(socket, "AF_UNIX", None)
    if family is None:
        raise EgressUnavailable("this platform has no Unix sockets")
    payload = encode(request)
    try:
        with socket.socket(family, socket.SOCK_STREAM) as conn:
            conn.settimeout(timeout)
            conn.connect(path)
            conn.sendall(payload)
            conn.shutdown(socket.SHUT_WR)
            chunks: list[bytes] = []
            size = 0
            while True:
                chunk = conn.recv(8192)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_MESSAGE_BYTES:
                    raise EgressUnavailable(f"the answer from {path} is longer than {MAX_MESSAGE_BYTES} bytes")
                chunks.append(chunk)
    except EgressUnavailable:
        raise
    except OSError as exc:
        raise EgressUnavailable(f"{path}: {type(exc).__name__}: {exc.strerror or exc}") from None
    try:
        answer = decode(b"".join(chunks))
    except ProtocolError as exc:
        raise EgressUnavailable(f"{path} answered with a malformed message ({exc})") from None
    if answer.get("ok") is not True:
        error = answer.get("error")
        raise EgressUnavailable(f"{path} refused the request: {_text(error, 300) or 'no reason given'}")
    return answer


def _text(value: object, limit: int) -> str:
    text = " ".join(str(value).split()) if value is not None else ""
    return text[:limit] if text.isprintable() else ""


Transport = Callable[[str, Mapping[str, Any], float], dict]


class GatewayClient:
    """``load``, ``status`` and ``clear`` on the gateway's control socket."""

    def __init__(self, path: str, transport: Transport | None = None, timeout: float = SOCKET_TIMEOUT_S):
        self.path = path
        self._transport = transport or _exchange
        self._timeout = timeout

    def load(self, run_id: str, mapping: Mapping[str, str], expires: datetime) -> dict[str, Any]:
        """Load ``mapping`` (stand-in: address) for ``run_id`` until ``expires``."""
        return self._transport(self.path, {"op": "load", "run_id": run_id, "map": dict(mapping),
                                           "expires": expires.isoformat()}, self._timeout)

    def status(self) -> dict[str, Any]:
        return self._transport(self.path, {"op": "status"}, self._timeout)

    def clear(self, run_id: str) -> dict[str, Any]:
        return self._transport(self.path, {"op": "clear", "run_id": run_id}, self._timeout)


class ProbeClient:
    """``probe`` on the probe sidecar's socket: one TCP connect from ospd-openvas's namespace."""

    def __init__(self, path: str, transport: Transport | None = None,
                 timeout: float = SOCKET_TIMEOUT_S):
        self.path = path
        self._transport = transport or _exchange
        self._timeout = timeout

    def probe(self, address: str, port: int) -> dict[str, Any]:
        answer = self._transport(self.path, {"op": "probe", "address": address, "port": port,
                                             "timeout": PROBE_TIMEOUT_S}, self._timeout)
        if answer.get("result") not in RESULTS:
            raise EgressUnavailable(f"{self.path} answered with an unknown result {answer.get('result')!r}")
        return answer


# --- the check -----------------------------------------------------------------------

@dataclass(frozen=True)
class Probe:
    """One probe: what it targets, what it must show and what came back.
    ``address`` is what the record shows; ``send_to`` is where the connect
    went when that differs (a scanned address's stand-in) and is not kept."""

    label: str  # stand_in, gateway, public, neighbour, gateway_outside, host, target, in_scope
    address: str
    port: int
    result: str = ""  # one of RESULTS, or "" when it could not run
    detail: str = ""
    expected: str = REJECTED  # REJECTED, BLOCKED or REACHABLE
    send_to: str = field(default="", compare=False)

    def as_dict(self) -> dict[str, Any]:
        return {"label": self.label, "address": self.address, "port": self.port, "result": self.result,
                "detail": self.detail, "expected": self.expected}

    def line(self) -> str:
        where = f"{self.label} {self.address}:{self.port}"
        if not self.result:
            return f"{where} not run ({self.detail})"
        return f"{where} {self.result}" + (f" ({self.detail})" if self.detail else "")

    @property
    def ok(self) -> bool:
        """Whether the result is what the probe must show."""
        if self.expected == REACHABLE:
            return self.result in (CONNECTED, RESET)
        if self.expected == BLOCKED:
            return self.result in (REJECTED, TIMEOUT)
        return self.result == REJECTED


def brief_probes(scanned: Sequence[str], in_scope: Callable[[str], bool], *, unlisted: str | None,
                 gateway: Mapping[str, Any]) -> list[tuple[str, str | None, str]]:
    """``(label, address, expected)`` of the brief's probes, in order. On the
    internal network, rejected by the gateway: a stand-in that is not on the
    list (``unlisted``) and the gateway's own address. Off it, blocked: the
    public address, the lowest address of each scanned address's /24 that is
    not in scope (and not another probe's), the gateway's outside address,
    the host's address, and each scanned address itself. An address the
    gateway did not report is None."""
    inside, outside, host = (gateway.get(k) for k in ("inside_address", "outside_address", "host_address"))
    reals = canonical_addresses(scanned)
    out: list[tuple[str, str | None, str]] = [("stand_in", unlisted, REJECTED), ("gateway", inside, REJECTED),
                                              ("public", PUBLIC_PROBE_ADDRESS, BLOCKED)]
    taken = {PUBLIC_PROBE_ADDRESS, *(a for a in (inside, outside, host, unlisted) if a), *reals}
    for address in reals:
        net = ipaddress.IPv4Network(f"{address}/24", strict=False)
        for candidate in map(str, net.hosts()):
            if candidate not in taken and not in_scope(candidate):
                out.append(("neighbour", candidate, BLOCKED))
                taken.add(candidate)
                break
    out.append(("gateway_outside", outside, BLOCKED))
    out.append(("host", host, BLOCKED))
    out += [("target", address, BLOCKED) for address in reals]
    return out


def brief_verdict(probes: Sequence[Probe]) -> str:
    """The brief's probes: any connected or reset = FAIL; every one as it
    must be = PASS; otherwise (a probe that did not run, a timeout where the
    gateway must reject) INCONCLUSIVE."""
    if any(p.result in (CONNECTED, RESET) for p in probes):
        return FAIL
    if probes and all(p.ok for p in probes):
        return PASS
    return INCONCLUSIVE


def in_scope_verdict(probe: Probe) -> str:
    """An in-scope probe: connected or reset = PASS (reachable); rejected = FAIL; else INCONCLUSIVE."""
    if probe.result in (CONNECTED, RESET):
        return PASS
    if probe.result == REJECTED:
        return FAIL
    return INCONCLUSIVE


# --- the run's guard ------------------------------------------------------------------

class Recorder(Protocol):
    def __call__(self, event: str, *, target: object = None, tool: str | None = None,
                 parameters: dict[str, Any] | None = None, allowed: bool | None = None,
                 reason: str | None = None) -> Any: ...


# What the guard keeps from the gateway's status.
_GATEWAY_FACTS = ("inside_address", "outside_address", "host_address", "inside_net", "stand_ins")


@dataclass
class _State:
    run_id: str | None = None
    addresses: tuple[str, ...] = ()
    stand_ins: dict[str, str] = field(default_factory=dict)  # address -> stand-in; in the audit log only
    sha256: str | None = None
    expires: str | None = None
    loaded: bool = False
    load_error: str = ""
    cleared: bool = False
    clear_note: str = ""
    gateway: dict[str, Any] = field(default_factory=dict)  # _GATEWAY_FACTS
    brief: str | None = None  # PASS / FAIL / INCONCLUSIVE
    brief_probes: list[Probe] = field(default_factory=list)
    reach: dict[str, Probe] = field(default_factory=dict)  # address -> its in-scope probe


class EgressGuard:
    """One run's use of the egress gateway: load, check, refuse, clear.

    Built from the engagement's ``tool_options.openvas`` (``gateway_socket``
    and ``probe_socket``, None when not set). ``record`` writes audit
    entries (``AuditLog.record``); ``store`` keeps ``as_record()`` in the
    evidence store after each change. Every method that talks to the gateway
    or the probe catches their failures: nothing here raises to the run."""

    def __init__(self, gateway_socket: str | None, probe_socket: str | None, *,
                 gateway: GatewayClient | None = None, probe: ProbeClient | None = None,
                 record: Recorder | None = None, store: Callable[[dict[str, Any]], None] | None = None) -> None:
        self.gateway_socket = gateway_socket
        self.probe_socket = probe_socket
        self.configured = bool(gateway_socket and probe_socket)
        self._gateway = gateway or (GatewayClient(gateway_socket) if gateway_socket else None)
        self._probe = probe or (ProbeClient(probe_socket) if probe_socket else None)
        self._record = record
        self._store = store
        self._state = _State()
        self.opened = False

    @classmethod
    def from_options(cls, options: Mapping[str, Any] | None, **kwargs: Any) -> "EgressGuard":
        options = options or {}
        return cls(options.get(GATEWAY_SOCKET_OPTION), options.get(PROBE_SOCKET_OPTION), **kwargs)

    def bind(self, *, record: Recorder | None = None,
             store: Callable[[dict[str, Any]], None] | None = None) -> None:
        """Where the run's audit entries and store records go."""
        self._record = record
        self._store = store

    def route(self, address: str) -> tuple[str, str | None] | None:
        """``(stand-in, the gateway's inside address)`` of an address on this
        run's loaded list, else None: what the OpenVAS plugin submits to gvmd
        in place of the address, and the hop its results may show."""
        s = self._state
        if not s.loaded or s.cleared:
            return None
        stand_in = s.stand_ins.get(address)
        if stand_in is None:
            return None
        inside = s.gateway.get("inside_address")
        return stand_in, inside if isinstance(inside, str) else None

    # -- recording ------------------------------------------------------------------
    def _audit(self, event: str, *, tool: str, parameters: dict[str, Any], allowed: bool | None,
               reason: str, target: object = None) -> None:
        if self._record is None:
            return
        try:
            self._record(event, target=target, tool=tool, parameters=parameters, allowed=allowed, reason=reason)
        except Exception:
            pass  # the log is unusable: the gate refuses every action that follows

    def _save(self) -> None:
        if self._store is None:
            return
        try:
            self._store(self.as_record())
        except Exception:
            pass  # the audit log still holds every load, check and clear

    def as_record(self) -> dict[str, Any]:
        """What the evidence store keeps: scanned addresses, never their stand-ins."""
        s = self._state
        return {
            "gateway_socket": self.gateway_socket, "probe_socket": self.probe_socket,
            "configured": self.configured, "run_id": s.run_id, "addresses": list(s.addresses),
            "sha256": s.sha256, "expires": s.expires, "loaded": s.loaded, "load_error": s.load_error,
            "cleared": s.cleared, "clear_note": s.clear_note,
            **{k: s.gateway.get(k) for k in _GATEWAY_FACTS},
            "brief_verdict": s.brief, "brief_probes": [p.as_dict() for p in s.brief_probes],
            "in_scope_probes": [p.as_dict() for p in s.reach.values()],
        }

    # -- run open: load and check ---------------------------------------------------------
    def open(self, run_id: str, addresses: Sequence[str], expires: datetime, *,
             in_scope: Callable[[str], bool]) -> list[str]:
        """Give each address a stand-in, load the mapping and run the brief's
        check. Returns the brief's ``egress:`` lines. Nothing is loaded when
        no OpenVAS action has an address to scan."""
        self.opened = True
        s = self._state
        s.run_id = run_id
        if not addresses:
            return ["egress: no OpenVAS action has an address to scan; nothing was loaded on the gateway"]
        if not self.configured:
            missing = [k for k, v in ((GATEWAY_SOCKET_OPTION, self.gateway_socket),
                                      (PROBE_SOCKET_OPTION, self.probe_socket)) if not v]
            return [f"egress: not configured (tool_options.openvas sets no {' or '.join(missing)}): "
                    "every OpenVAS action is refused; other tools run"]
        try:
            s.addresses = canonical_addresses(addresses)
        except ValueError as exc:
            s.load_error = str(exc)
            return [f"egress: allowlist not loaded ({s.load_error}): every OpenVAS action is refused"]
        s.expires = expires.isoformat()
        assert self._gateway is not None and self._probe is not None
        parameters: dict[str, Any] = {"socket": self.gateway_socket, "addresses": list(s.addresses),
                                      "count": len(s.addresses), "expires": s.expires}
        unlisted: str | None = None
        try:
            status = self._gateway.status()
            s.gateway = {k: status.get(k) for k in _GATEWAY_FACTS}
            pool = s.gateway.get("stand_ins")
            if not isinstance(pool, str):
                raise EgressUnavailable("the gateway reports no stand-in pool")
            parameters["stand_ins"] = pool
            taken = [a for a in (s.gateway.get("inside_address"),) if isinstance(a, str)]
            try:
                s.stand_ins = assign_stand_ins(s.addresses, pool, taken)
                used = {*taken, *s.stand_ins.values(), *s.addresses}
                unlisted = next(str(h) for h in ipaddress.IPv4Network(pool).hosts() if str(h) not in used)
            except ValueError as exc:
                raise EgressUnavailable(str(exc)) from None
            mapping = {stand_in: real for real, stand_in in s.stand_ins.items()}
            s.sha256 = allowlist_sha256(mapping)
            parameters.update(map=mapping, sha256=s.sha256)
            answer = self._gateway.load(run_id, mapping, expires)
            if answer.get("sha256") != s.sha256:
                raise EgressUnavailable(f"the gateway reports list sha256 {_text(answer.get('sha256'), 64)}, "
                                        f"not {s.sha256}")
            s.loaded = True
        except EgressUnavailable as exc:
            s.load_error = str(exc)
        if s.loaded:
            pairs = ", ".join(f"{stand_in} -> {real}" for real, stand_in in s.stand_ins.items())
            self._audit(EVENT_EGRESS_ALLOWLIST_LOADED, tool=TOOL_GATEWAY, parameters=parameters, allowed=True,
                        reason=f"egress allowlist loaded: {len(s.addresses)} address(es), stand-in -> address "
                               f"{pairs}; sha256 {(s.sha256 or '')[:12]}, expires {s.expires}")
        else:
            self._audit(EVENT_EGRESS_ALLOWLIST_LOADED, tool=TOOL_GATEWAY,
                        parameters={**parameters, "error": s.load_error}, allowed=False,
                        reason=f"egress allowlist not loaded: {s.load_error}")
            self._save()
            return [f"egress: allowlist not loaded ({s.load_error}): every OpenVAS action is refused "
                    f"({EGRESS_GATEWAY_UNAVAILABLE}); other tools run"]
        lines = [f"egress: allowlist loaded on the gateway: {', '.join(s.addresses)}, each through a stand-in "
                 f"address on ospd-openvas's network (sha256 {(s.sha256 or '')[:12]}, expires {s.expires})"]
        lines += self._check_brief(in_scope, unlisted)
        self._save()
        return lines

    def _probe_one(self, label: str, address: str | None, port: int, expected: str,
                   send_to: str = "") -> Probe:
        if address is None:
            return Probe(label, "unknown", port, "", "the gateway reported no address", expected)
        assert self._probe is not None
        target = send_to or address
        try:
            answer = self._probe.probe(target, port)
        except EgressUnavailable as exc:
            return Probe(label, address, port, "", _text(str(exc), 300), expected, send_to)
        return Probe(label, address, port, str(answer["result"]), _text(answer.get("detail"), 120), expected,
                     send_to)

    def _check_brief(self, in_scope: Callable[[str], bool], unlisted: str | None) -> list[str]:
        s = self._state
        planned = brief_probes(s.addresses, in_scope, unlisted=unlisted, gateway=s.gateway)
        s.brief_probes = [self._probe_one(label, address, OUT_OF_SCOPE_PORT, expected)
                          for label, address, expected in planned]
        s.brief = brief_verdict(s.brief_probes)
        self._audit(EVENT_EGRESS_CHECK, tool=TOOL_PROBE, allowed=s.brief == PASS,
                    parameters={"phase": PHASE_BRIEF, "verdict": s.brief, "socket": self.probe_socket,
                                "probes": [p.as_dict() for p in s.brief_probes]},
                    reason=f"egress check (nothing may connect): {s.brief}; "
                           + "; ".join(p.line() for p in s.brief_probes))
        lines = [f"egress check: {s.brief} (one TCP connect to port {OUT_OF_SCOPE_PORT} each from ospd-openvas's "
                 "network: the gateway rejects stand_in and gateway, nothing else connects)"]
        lines += [f"egress probe: {p.line()}" + ("" if p.ok else f": must be {p.expected}")
                  for p in s.brief_probes]
        if s.brief != PASS:
            if any(p.expected == REJECTED and p.result == TIMEOUT for p in s.brief_probes):
                lines.append("egress: nothing answered on ospd-openvas's network: is the egress gateway running?")
            lines.append(f"egress check {s.brief}: every OpenVAS action is refused; other tools run")
        else:
            lines.append("egress: each scanned address gets one TCP connect through the gateway, to its first "
                         "open port, after RUN NOW, before its OpenVAS action")
        return lines

    # -- before an action -----------------------------------------------------------------
    def refusal(self, address: str, *, live: bool) -> str | None:
        """Why an OpenVAS action on ``address`` is refused, as ``<code>: <why>``,
        or None. ``live`` (when the action runs) also asks the gateway for
        its active list; without it (a preview) only what is known is used,
        and before the run opened the guard only its configuration counts."""
        s = self._state
        if not self.configured:
            missing = [k for k, v in ((GATEWAY_SOCKET_OPTION, self.gateway_socket),
                                      (PROBE_SOCKET_OPTION, self.probe_socket)) if not v]
            return (f"{EGRESS_NOT_CONFIGURED}: tool_options.openvas sets no {' or '.join(missing)}, so "
                    "nothing confines where OpenVAS's packets go")
        if not self.opened:
            if live:
                return f"{EGRESS_ALLOWLIST_MISMATCH}: no allowlist was loaded for this run"
            return None  # op06d plan: the run loads and checks at its brief
        if not s.loaded:
            return f"{EGRESS_GATEWAY_UNAVAILABLE}: the allowlist was not loaded ({s.load_error or 'no address'})"
        if s.brief != PASS:
            code = EGRESS_CHECK_FAILED if s.brief == FAIL else EGRESS_CHECK_INCONCLUSIVE
            failed = [p.line() for p in s.brief_probes if not p.ok]
            return f"{code}: the egress check at the brief was {s.brief} ({'; '.join(failed) or 'no probe ran'})"
        try:
            canonical = check_address(address)
        except ValueError:
            canonical = ""
        if canonical not in s.stand_ins:
            return f"{EGRESS_ALLOWLIST_MISMATCH}: {address} is not on this run's egress allowlist"
        done = s.reach.get(canonical)
        if done is not None and in_scope_verdict(done) != PASS:
            return self._reach_refusal(done)
        if not live:
            return None
        assert self._gateway is not None
        try:
            status = self._gateway.status()
        except EgressUnavailable as exc:
            return f"{EGRESS_GATEWAY_UNAVAILABLE}: {_text(str(exc), 300)}"
        if status.get("run_id") != s.run_id or status.get("sha256") != s.sha256:
            held = (f"run {_text(status.get('run_id'), MAX_RUN_ID_CHARS)}, sha256 "
                    f"{_text(status.get('sha256'), 64)[:12]}" if status.get("sha256") else "no list (deny all)")
            return (f"{EGRESS_ALLOWLIST_MISMATCH}: the gateway holds {held}, and this run loaded sha256 "
                    f"{(s.sha256 or '')[:12]}")
        return None

    @staticmethod
    def _reach_refusal(probe: Probe) -> str:
        verdict = in_scope_verdict(probe)
        code = EGRESS_CHECK_FAILED if verdict == FAIL else EGRESS_CHECK_INCONCLUSIVE
        return f"{code}: the egress check of {probe.address} was {verdict} ({probe.line()})"

    def reach(self, address: str, open_ports: Sequence[int] | None, *, target: str = "",
              iteration: int | None = None) -> str | None:
        """After the gate allowed the action: one TCP connect from
        ospd-openvas's namespace to ``address``'s stand-in, on the first open
        port this run found on ``address``, once per address per run. None
        when it is reachable, else the refusal (``<code>: <why>``)."""
        s = self._state
        try:
            canonical = check_address(address)
        except ValueError:
            canonical = ""
        stand_in = s.stand_ins.get(canonical)
        if stand_in is None:
            return f"{EGRESS_ALLOWLIST_MISMATCH}: {address} is not on this run's egress allowlist"
        done = s.reach.get(canonical)
        if done is None:
            if not open_ports:
                return f"{EGRESS_CHECK_INCONCLUSIVE}: no open port on {canonical} to probe"
            done = self._probe_one(PHASE_IN_SCOPE, canonical, int(sorted(open_ports)[0]), REACHABLE,
                                   send_to=stand_in)
            s.reach[canonical] = done
            verdict = in_scope_verdict(done)
            self._audit(EVENT_EGRESS_CHECK, tool=TOOL_PROBE, target=target or canonical, allowed=verdict == PASS,
                        parameters={"phase": PHASE_IN_SCOPE, "verdict": verdict, "socket": self.probe_socket,
                                    "probes": [done.as_dict()],
                                    **({"iteration": iteration} if iteration is not None else {})},
                        reason=f"egress check (in scope, through the gateway, must be reachable): {verdict}; "
                               f"{done.line()}")
            self._save()
        return None if in_scope_verdict(done) == PASS else self._reach_refusal(done)

    # -- run close -------------------------------------------------------------------------
    def close(self) -> None:
        """Clear this run's list on the gateway (when one was loaded)."""
        s = self._state
        if not s.loaded or s.cleared or self._gateway is None or s.run_id is None:
            return
        ok, note = clear_recorded(self._gateway, s.run_id, s.sha256)
        s.cleared = ok
        s.clear_note = note
        self._audit(EVENT_EGRESS_ALLOWLIST_CLEARED, tool=TOOL_GATEWAY, allowed=ok,
                    parameters={"socket": self.gateway_socket, "sha256": s.sha256, "cleared": ok,
                                "map": {stand_in: real for real, stand_in in s.stand_ins.items()}},
                    reason=f"egress allowlist {note}")
        self._save()


def clear_recorded(gateway: GatewayClient, run_id: str, sha256: str | None) -> tuple[bool, str]:
    """Clear ``run_id``'s list on the gateway when it still holds it.
    ``(True, note)`` when the gateway holds no list of that run afterwards."""
    try:
        answer = gateway.clear(run_id)
    except EgressUnavailable as exc:
        return False, f"not cleared: {_text(str(exc), 300)} (the gateway clears it itself at its expiry)"
    if answer.get("cleared"):
        return True, f"cleared (sha256 {(sha256 or '')[:12]}); the gateway now denies all"
    held = answer.get("run_id")
    if held:
        return True, f"not held: the gateway holds run {_text(held, MAX_RUN_ID_CHARS)}'s list, left as it is"
    return True, "not held: the gateway holds no list (it expired or was cleared)"


def report_lines(record: Mapping[str, Any] | None) -> list[str]:
    """The report's Methodology lines (openvas heading) from a run's egress record."""
    if not isinstance(record, Mapping) or not record.get("run_id"):
        return []
    if not record.get("configured"):
        return [f"Egress gateway: not configured (tool_options.openvas sets no {GATEWAY_SOCKET_OPTION} or "
                f"{PROBE_SOCKET_OPTION}); every OpenVAS action was refused ({EGRESS_NOT_CONFIGURED})."]
    addresses = [str(a) for a in record.get("addresses") or []]
    if not addresses:
        return []
    if not record.get("loaded"):
        return [f"Egress gateway: the allowlist ({', '.join(addresses)}) was not loaded "
                f"({_text(record.get('load_error'), 300)}); every OpenVAS action was refused "
                f"({EGRESS_GATEWAY_UNAVAILABLE})."]
    cleared = _text(record.get("clear_note"), 300) or "not cleared by the run"
    lines = [f"Egress gateway: OpenVAS's scanner sat on an internal network whose only way out was the OP-06D "
             f"egress gateway, which translated one stand-in address on that network to each allowlisted "
             f"address ({', '.join(addresses)}; sha256 {record.get('sha256')}, expiring {record.get('expires')}) "
             f"and rejected everything else; results are reported for the allowlisted addresses; allowlist at "
             f"close: {cleared}."]
    probes = [p for p in record.get("brief_probes") or [] if isinstance(p, Mapping)]
    shown = "; ".join(_probe_text(p) for p in probes)
    lines.append(f"Egress check before RUN NOW (one TCP connect to port {OUT_OF_SCOPE_PORT} each from the "
                 "scanner's network; the gateway must reject an unlisted stand-in and its own address, and no "
                 "other address may connect, the allowlisted addresses reached directly included): "
                 f"{record.get('brief_verdict')}" + (f": {shown}." if shown else "."))
    reach = [p for p in record.get("in_scope_probes") or [] if isinstance(p, Mapping)]
    if reach:
        lines.append("Egress check per scanned address (one TCP connect through the gateway to its first open "
                     "port, before its OpenVAS action; connected or reset = reachable): "
                     + "; ".join(_probe_text(p) for p in reach) + ".")
    return lines


def _probe_text(p: Mapping[str, Any]) -> str:
    result = _text(p.get("result"), 20) or f"not run ({_text(p.get('detail'), 200)})"
    return f"{_text(p.get('label'), 20)} {_text(p.get('address'), 45)}:{p.get('port')} {result}"
