# SPDX-License-Identifier: AGPL-3.0-or-later
"""The OpenVAS egress gateway and probe: ``op06d egress-gateway`` and ``op06d egress-probe``.

Both run from the OP-06D image in containers of their own, next to
Greenbone's ospd-openvas (docker/openvas-egress.yaml); OP-06D's run talks to
them over Unix sockets on a shared volume (``op06d.egress``). Neither is part
of a run: they hold no engagement, no credential and no audit log.

**Gateway** (``op06d egress-gateway``). Two legs: the internal network
ospd-openvas sits on (``--inside``), where Docker forwards nothing to any
other network, and the network scans start from. At start it routes its
stand-in pool (``--stand-ins``, a block of the inside network that Docker
does not hand out) to itself as local addresses (rtnetlink), so it answers
for every stand-in on the inside network. Its nftables ruleset (``ruleset``,
through ``nft -f -``) translates each stand-in on the loaded list 1:1 to its
real address (DNAT), forwards only that, to that address, and masquerades it
out of the outside leg. Everything else from the inside network, a stand-in
not on the list and the gateway's own address included, is rejected with
ICMP administratively prohibited (TCP included, so a TCP reset always comes
from a target); all IPv6 is dropped. A cleared list also stops connections
already open: forwarding needs the real address on the current list. At
start, after ``clear`` and when the list expires, the list is empty: deny
all. ``status`` reports the active list's SHA-256 (``op06d.egress.allowlist_sha256``
of the mapping), run id, expiry and size, the inside network, the stand-in
pool, the gateway's inside and outside addresses and the host's address
(the outside leg's default gateway, or ``--host-address``). A list is
replaced only by the run that loaded it, or after it expired.

Three named counters (``COUNTERS``) count packets and decide nothing, with and
without a list: ``control``, from the inside network to the gateway's inside
address or the stand-in pool; ``arrived``, from the inside network to a
documentation range (``DOCUMENTATION_NETS``); ``left``, to such a range out of
the outside leg. ``status`` reports them with the ruleset's ``generation``, a
number that changes each time a ruleset is applied, because that sets the
counters back to 0. Counters that cannot be read are ``null``, with
``counters_error``; the rest of the status stands.

**Probe** (``op06d egress-probe``). Shares ospd-openvas's network namespace,
with no capability. On ``probe`` it makes one TCP connect and answers
``connected``, ``reset``, ``rejected`` (ICMP prohibited or unreachable, no
route) or ``timeout``. It sends nothing else.

Network and process use here are deliberate exceptions to the chokepoint
rules (docs/plugin-boundary.md): the sockets, the probe's one connect, the
``nft`` command and the gateway's stand-in route (rtnetlink) run in the
gateway and probe containers, never in an OP-06D run.
"""

from __future__ import annotations

import errno
import ipaddress
import json
import os
import secrets
import socket
import struct
import subprocess
import threading
from datetime import datetime, timezone
from typing import Any, Callable, Mapping, Sequence

from op06d.egress import (
    CONNECTED,
    MAX_ADDRESSES,
    MAX_MESSAGE_BYTES,
    MAX_RUN_ID_CHARS,
    PROBE_TIMEOUT_S,
    REJECTED,
    RESET,
    TIMEOUT,
    ProtocolError,
    allowlist_sha256,
    canonical_mapping,
    decode,
    encode,
)

TABLE = "op06d_egress"
TABLE6 = "op06d_egress6"
SOCKET_MODE = 0o666  # the volume is mounted only by the gateway, the probe and the OP-06D container
COMMAND_TIMEOUT_S = 10.0
MAX_EXPIRY_DAYS = 31
COUNTER_TIMEOUT_S = 3.0  # well within a client's wait for the answer (egress.SOCKET_TIMEOUT_S)
NFT = "/usr/sbin/nft"
COUNTERS = ("control", "arrived", "left")
DOCUMENTATION_NETS = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")  # RFC 5737
PROC_NET_ROUTE = "/proc/net/route"
SIOCGIFADDR = 0x8915
RTF_GATEWAY = 0x2
# rtnetlink: one RTM_NEWROUTE, acknowledged: ``local <pool> dev lo`` in the local table.
AF_INET, RTM_NEWROUTE, NLMSG_ERROR, RTA_DST, RTA_OIF = 2, 24, 2, 1, 4
NLM_F_REQUEST, NLM_F_ACK, NLM_F_REPLACE, NLM_F_CREATE = 0x1, 0x4, 0x100, 0x400
RT_TABLE_LOCAL, RTPROT_BOOT, RT_SCOPE_HOST, RTN_LOCAL = 255, 3, 254, 2
_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}

# errno -> probe result: what the kernel said about the connect.
_REJECTED_ERRNOS = frozenset({errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EACCES, errno.EPERM})


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _error(text: str) -> dict[str, Any]:
    return {"ok": False, "error": text[:300]}


# --- the gateway's ruleset -------------------------------------------------------------

def _ifname(name: str) -> str:
    if not name or len(name) > 15 or not all(c.isalnum() or c in "-_." for c in name):
        raise ValueError(f"not an interface name: {name!r}")
    return name


def ruleset(inside_if: str, outside_if: str, inside_net: str, mapping: Mapping[str, str], *,
            inside_address: str, stand_ins: str) -> str:
    """The whole nftables ruleset for a mapping of stand-in: real address
    (empty: deny all), as ``nft -f`` input. It replaces the gateway's tables
    in one transaction. The ``count_in`` and ``count_out`` chains only count:
    ``count_in`` runs before the DNAT, and ``count_out`` is a filter chain
    because a nat chain sees only a flow's first packet."""
    inside_if, outside_if = _ifname(inside_if), _ifname(outside_if)
    net = str(ipaddress.IPv4Network(inside_net))
    own = f"{ipaddress.IPv4Address(inside_address)}, {ipaddress.IPv4Network(stand_ins)}"
    documentation = ", ".join(DOCUMENTATION_NETS)
    counters = "".join(f"\tcounter {name} {{\n\t}}\n" for name in COUNTERS)
    pairs = canonical_mapping(mapping)
    map_elements = (f"\n\t\telements = {{ {', '.join(f'{s} : {r}' for s, r in pairs)} }}" if pairs else "")
    reals = sorted((r for _, r in pairs), key=lambda a: int(ipaddress.IPv4Address(a)))
    set_elements = f"\n\t\telements = {{ {', '.join(reals)} }}" if reals else ""
    return f"""table ip {TABLE}
delete table ip {TABLE}
table ip6 {TABLE6}
delete table ip6 {TABLE6}
table ip {TABLE} {{
{counters}	map stand_ins {{
		type ipv4_addr : ipv4_addr{map_elements}
	}}
	set allowed {{
		type ipv4_addr{set_elements}
	}}
	chain count_in {{
		type filter hook prerouting priority raw; policy accept;
		iifname "{inside_if}" ip daddr {{ {own} }} counter name "control"
		iifname "{inside_if}" ip daddr {{ {documentation} }} counter name "arrived"
	}}
	chain count_out {{
		type filter hook postrouting priority filter; policy accept;
		oifname "{outside_if}" ip daddr {{ {documentation} }} counter name "left"
	}}
	chain prerouting {{
		type nat hook prerouting priority dstnat; policy accept;
		iifname "{inside_if}" ip saddr {net} dnat to ip daddr map @stand_ins
	}}
	chain input {{
		type filter hook input priority filter; policy drop;
		iif "lo" accept
		iifname "{inside_if}" reject with icmp type admin-prohibited
		ct state established,related accept
	}}
	chain forward {{
		type filter hook forward priority filter; policy drop;
		iifname "{inside_if}" oifname "{outside_if}" ip saddr {net} ct status dnat ip daddr @allowed accept
		iifname "{outside_if}" oifname "{inside_if}" ct state established,related accept
		iifname "{inside_if}" reject with icmp type admin-prohibited
	}}
	chain postrouting {{
		type nat hook postrouting priority srcnat; policy accept;
		oifname "{outside_if}" ip saddr {net} ct status dnat masquerade
	}}
}}
table ip6 {TABLE6} {{
	chain input {{
		type filter hook input priority filter; policy drop;
	}}
	chain forward {{
		type filter hook forward priority filter; policy drop;
	}}
	chain output {{
		type filter hook output priority filter; policy drop;
	}}
}}
"""


# --- the gateway's state -------------------------------------------------------------------

def _parse_expiry(value: object, now: datetime) -> datetime:
    if not isinstance(value, str) or len(value) > 40:
        raise ValueError("expires must be an ISO-8601 time")
    try:
        when = datetime.fromisoformat(value)
    except ValueError:
        raise ValueError("expires must be an ISO-8601 time") from None
    if when.tzinfo is None:
        raise ValueError("expires must carry a time zone")
    if when <= now:
        raise ValueError("expires is in the past")
    if (when - now).days > MAX_EXPIRY_DAYS:
        raise ValueError(f"expires is more than {MAX_EXPIRY_DAYS} days ahead")
    return when


def _run_id(value: object) -> str:
    if (not isinstance(value, str) or not value or len(value) > MAX_RUN_ID_CHARS
            or not all(c.isalnum() or c in "-_." for c in value)):
        raise ValueError(f"run_id must be 1-{MAX_RUN_ID_CHARS} characters of [A-Za-z0-9._-]")
    return value


def check_layout(inside_net: str, stand_ins: str, inside_address: str, outside_address: str) -> None:
    """``ValueError`` unless the stand-in pool is a block of the inside
    network that holds neither of the gateway's addresses."""
    net, pool = ipaddress.IPv4Network(inside_net), ipaddress.IPv4Network(stand_ins)
    if not pool.subnet_of(net) or pool == net:
        raise ValueError(f"the stand-in pool {pool} must be a block inside {net}, smaller than it")
    for address in (inside_address, outside_address):
        if ipaddress.IPv4Address(address) in pool:
            raise ValueError(f"the stand-in pool {pool} holds the gateway's own address {address}")


class Gateway:
    """The gateway's list and ruleset. ``apply(text)`` loads a ruleset and
    raises on failure; ``read_counters()`` returns the packets of each of
    ``COUNTERS`` or raises; ``handle`` answers one request. Not thread-safe on its
    own: ``serve`` handles one request at a time and ``expire`` takes the
    same lock."""

    def __init__(self, *, inside_if: str, outside_if: str, inside_net: str, stand_ins: str,
                 inside_address: str, outside_address: str, host_address: str | None,
                 apply: Callable[[str], None], read_counters: Callable[[], Mapping[str, int]],
                 clock: Callable[[], datetime] = _utcnow) -> None:
        check_layout(inside_net, stand_ins, inside_address, outside_address)
        self.inside_if, self.outside_if, self.inside_net = inside_if, outside_if, inside_net
        self.stand_ins = str(ipaddress.IPv4Network(stand_ins))
        self.inside_address, self.outside_address = inside_address, outside_address
        self.host_address = host_address
        self._apply, self._read_counters, self._clock = apply, read_counters, clock
        self.generation = 0
        self.lock = threading.Lock()
        self.run_id: str | None = None
        self.mapping: dict[str, str] = {}
        self.expires: datetime | None = None

    def _apply_ruleset(self, mapping: Mapping[str, str]) -> None:
        # Random, not a count: a restarted gateway must not repeat a number. Changed before the
        # ruleset is applied, so an apply that fails part way never leaves the old number.
        self.generation = secrets.randbits(48)
        self._apply(ruleset(self.inside_if, self.outside_if, self.inside_net, mapping,
                            inside_address=self.inside_address, stand_ins=self.stand_ins))

    def deny_all(self) -> None:
        """Empty the list and apply the deny-all ruleset."""
        self.run_id, self.mapping, self.expires = None, {}, None
        self._apply_ruleset({})

    def _counters(self) -> dict[str, Any]:
        """The counters for ``status``. A failure is reported, never raised:
        raising would make ``handle`` deny all."""
        try:
            read = self._read_counters()
            return {"counters": {name: int(read[name]) for name in COUNTERS}}
        except Exception as exc:
            return {"counters": None, "counters_error": f"{type(exc).__name__}: {exc}"[:300]}

    def status(self) -> dict[str, Any]:
        return {"ok": True, "run_id": self.run_id,
                "sha256": allowlist_sha256(self.mapping) if self.mapping else None,
                "expires": self.expires.isoformat() if self.expires else None, "count": len(self.mapping),
                "inside_net": self.inside_net, "stand_ins": self.stand_ins,
                "inside_address": self.inside_address, "outside_address": self.outside_address,
                "host_address": self.host_address, "generation": self.generation, **self._counters()}

    def expire(self) -> bool:
        """Clear the list once its expiry has passed. True when it did."""
        with self.lock:
            if self.expires is not None and self._clock() >= self.expires:
                self.deny_all()
                return True
        return False

    def handle(self, data: bytes) -> bytes:
        try:
            request = decode(data)
        except ProtocolError as exc:
            return encode(_error(f"malformed request: {exc}"))
        with self.lock:
            try:
                return encode(self._handle(request))
            except Exception as exc:  # fail closed: whatever went wrong, deny all
                try:
                    self.deny_all()
                except Exception:
                    pass
                return encode(_error(f"gateway error ({type(exc).__name__}); the gateway now denies all"))

    def _check_mapping(self, raw: object) -> dict[str, str]:
        if not isinstance(raw, dict) or not raw or len(raw) > MAX_ADDRESSES:
            raise ValueError(f"map must be an object of 1-{MAX_ADDRESSES} stand-in: address pairs")
        pairs = canonical_mapping(raw)
        pool, inside = ipaddress.IPv4Network(self.stand_ins), ipaddress.IPv4Network(self.inside_net)
        own = {self.inside_address, self.outside_address, self.host_address}
        outside_pool = [s for s, _ in pairs if ipaddress.IPv4Address(s) not in pool or s in own]
        if outside_pool:
            raise ValueError(f"not a stand-in of the pool {pool}: {', '.join(outside_pool)}")
        not_targets = [r for _, r in pairs if ipaddress.IPv4Address(r) in inside or r in own]
        if not_targets:
            raise ValueError(f"not a scan target: {', '.join(not_targets)} (the gateway's networks or the host)")
        return dict(pairs)

    def _handle(self, request: Mapping[str, Any]) -> dict[str, Any]:
        op = request.get("op")
        now = self._clock()
        if self.expires is not None and now >= self.expires:
            self.deny_all()
        if op == "status" and set(request) == {"op"}:
            return self.status()
        if op == "load" and set(request) == {"op", "run_id", "map", "expires"}:
            try:
                run_id = _run_id(request["run_id"])
                mapping = self._check_mapping(request["map"])
                expires = _parse_expiry(request["expires"], now)
            except ValueError as exc:
                return _error(str(exc))
            if self.run_id is not None and self.run_id != run_id:
                return _error(f"busy: run {self.run_id}'s list is active until {self.expires.isoformat()}"
                              if self.expires else f"busy: run {self.run_id}'s list is active")
            try:
                self._apply_ruleset(mapping)
            except Exception as exc:
                self.deny_all()
                return _error(f"the ruleset could not be applied ({exc}); the gateway denies all")
            self.run_id, self.mapping, self.expires = run_id, mapping, expires
            return self.status()
        if op == "clear" and set(request) == {"op", "run_id"}:
            try:
                run_id = _run_id(request["run_id"])
            except ValueError as exc:
                return _error(str(exc))
            if self.run_id is None or self.run_id != run_id:
                return {**self.status(), "cleared": False}
            self.deny_all()
            return {**self.status(), "cleared": True}
        return _error("unknown request: expected op status, load (run_id, map, expires) "
                      "or clear (run_id), with no other keys")


# --- the probe -----------------------------------------------------------------------------

def classify(error: BaseException | None) -> tuple[str, str]:
    """``(result, detail)`` of a TCP connect that raised ``error`` (None: it connected)."""
    if error is None:
        return CONNECTED, ""
    if isinstance(error, TimeoutError):
        return TIMEOUT, ""
    code = getattr(error, "errno", None)
    name = errno.errorcode.get(code, "") if isinstance(code, int) else ""
    if code == errno.ECONNREFUSED:
        return RESET, name
    if code in _REJECTED_ERRNOS:
        return REJECTED, name
    if code == errno.ETIMEDOUT:
        return TIMEOUT, name
    return REJECTED if isinstance(error, OSError) else TIMEOUT, name or type(error).__name__


def tcp_connect(address: str, port: int, timeout: float) -> tuple[str, str]:
    """One TCP connect; the socket is closed at once."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
            conn.settimeout(timeout)
            conn.connect((address, port))
    except OSError as exc:
        return classify(exc)
    return classify(None)


class Prober:
    """Answers ``probe`` requests; ``connect`` makes the connect."""

    def __init__(self, *, connect: Callable[[str, int, float], tuple[str, str]] = tcp_connect) -> None:
        self._connect = connect

    def handle(self, data: bytes) -> bytes:
        try:
            request = decode(data)
        except ProtocolError as exc:
            return encode(_error(f"malformed request: {exc}"))
        if request.get("op") != "probe" or set(request) - {"op", "address", "port", "timeout"} \
                or not {"op", "address", "port"} <= set(request):
            return encode(_error("unknown request: expected op probe with address, port and optional timeout"))
        address, port = request["address"], request["port"]
        timeout = request.get("timeout", PROBE_TIMEOUT_S)
        try:
            ip = ipaddress.IPv4Address(address) if isinstance(address, str) else None
        except ValueError:
            ip = None
        if ip is None:
            return encode(_error("address must be an IPv4 address"))
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            return encode(_error("port must be 1-65535"))
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not 0.5 <= timeout <= 10:
            return encode(_error("timeout must be 0.5-10 seconds"))
        result, detail = self._connect(str(ip), port, float(timeout))
        return encode({"ok": True, "address": str(ip), "port": port, "result": result, "detail": detail})


# --- the gateway container's own network ---------------------------------------------------

def _run_command(argv: list[str], stdin: str = "", timeout: float = COMMAND_TIMEOUT_S) -> str:
    """Run ``nft``; its stdout, or ``RuntimeError`` with its stderr."""
    try:
        done = subprocess.run(argv, input=stdin.encode("utf-8"), capture_output=True, timeout=timeout,
                              env=_ENV, shell=False, check=False)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"{argv[0]} timed out") from None
    if done.returncode != 0:
        raise RuntimeError(done.stderr.decode("utf-8", "replace").strip()[:300] or f"{argv[0]} failed")
    return done.stdout.decode("utf-8", "replace")


def nft_apply(text: str) -> None:
    _run_command([NFT, "-f", "-"], text)


def parse_counters(text: str) -> dict[str, int]:
    """The packets of each of ``COUNTERS``, from ``nft --json list counters``;
    ``ValueError`` or ``KeyError`` when one is missing."""
    found = {c["name"]: c["packets"] for c in (item.get("counter") for item in json.loads(text)["nftables"])
             if c and c.get("family") == "ip" and c.get("table") == TABLE}
    out = {name: found[name] for name in COUNTERS}
    if not all(type(n) is int and n >= 0 for n in out.values()):
        raise ValueError("a counter is not a number of packets")
    return out


def nft_counters() -> dict[str, int]:
    return parse_counters(_run_command([NFT, "--json", "list", "counters", "table", "ip", TABLE],
                                       timeout=COUNTER_TIMEOUT_S))


def interfaces() -> list[tuple[str, str]]:
    """``(name, IPv4 address)`` of each interface that has one (SIOCGIFADDR)."""
    import fcntl  # Linux only; the gateway container is Linux

    out = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        for _, name in socket.if_nameindex():
            try:
                answer = fcntl.ioctl(probe.fileno(), SIOCGIFADDR, struct.pack("256s", name.encode()[:15]))
            except OSError:
                continue  # no IPv4 address
            out.append((name, str(ipaddress.IPv4Address(answer[20:24]))))
    return out


def default_gateway(proc_net_route: str) -> str | None:
    """The IPv4 default route's gateway, from ``/proc/net/route``."""
    for line in (proc_net_route or "").splitlines()[1:]:
        fields = line.split()
        if len(fields) >= 8 and fields[1] == "00000000" and fields[7] == "00000000" \
                and int(fields[3], 16) & RTF_GATEWAY:
            return str(ipaddress.IPv4Address(struct.pack("<I", int(fields[2], 16))))
    return None


def local_route_message(pool: str, oif: int, seq: int = 1) -> bytes:
    """An rtnetlink RTM_NEWROUTE (create or replace) for ``local <pool> dev
    <oif>`` in the local table: the kernel takes every address of the pool
    as its own."""
    net = ipaddress.IPv4Network(pool)
    rtmsg = struct.pack("=BBBBBBBBI", AF_INET, net.prefixlen, 0, 0, RT_TABLE_LOCAL, RTPROT_BOOT, RT_SCOPE_HOST,
                        RTN_LOCAL, 0)
    dst = struct.pack("=HH", 8, RTA_DST) + net.network_address.packed
    out = struct.pack("=HHI", 8, RTA_OIF, oif)
    body = rtmsg + dst + out
    flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_REPLACE | NLM_F_CREATE
    return struct.pack("=IHHII", 16 + len(body), RTM_NEWROUTE, flags, seq, 0) + body


def route_ack(data: bytes, seq: int = 1) -> None:
    """Check the kernel's answer to a route message; ``RuntimeError`` unless it is a success."""
    if len(data) < 20:
        raise RuntimeError("short netlink answer")
    _length, kind, _flags, answered, _pid = struct.unpack_from("=IHHII", data, 0)
    if kind != NLMSG_ERROR or answered != seq:
        raise RuntimeError(f"unexpected netlink answer (type {kind}, seq {answered})")
    (error,) = struct.unpack_from("=i", data, 16)
    if error:
        raise RuntimeError(os.strerror(-error))


def add_local_route(pool: str) -> None:
    """``ip route replace local <pool> dev lo``, over rtnetlink."""
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as link:
        link.settimeout(5.0)
        link.bind((0, 0))
        link.send(local_route_message(pool, socket.if_nametoindex("lo")))
        route_ack(link.recv(65536))


def legs(found: Sequence[tuple[str, str]], inside_net: str) -> tuple[str, str, str, str]:
    """``(inside interface, its address, outside interface, its address)``:
    exactly one interface on the inside network and exactly one other,
    besides lo."""
    net = ipaddress.IPv4Network(inside_net)
    named = [(n, a) for n, a in found if n != "lo"]
    inside = [(n, a) for n, a in named if ipaddress.IPv4Address(a) in net]
    outside = [(n, a) for n, a in named if ipaddress.IPv4Address(a) not in net]
    if len(inside) != 1 or len(outside) != 1:
        raise RuntimeError(f"expected one interface on {net} and one other, found: "
                           + (", ".join(f"{n} {a}" for n, a in named) or "none"))
    return inside[0][0], inside[0][1], outside[0][0], outside[0][1]


def serve(path: str, handle: Callable[[bytes], bytes], *, tick: Callable[[], Any] = lambda: None,
          stop: threading.Event | None = None) -> None:
    """Answer requests on the Unix socket ``path``, one at a time, until ``stop`` is set."""
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    os.chmod(path, SOCKET_MODE)
    server.listen(8)
    server.settimeout(1.0)
    stop = stop or threading.Event()
    with server:
        while not stop.is_set():
            tick()
            try:
                conn, _ = server.accept()
            except TimeoutError:
                continue
            with conn:
                conn.settimeout(5.0)
                try:
                    data = _read_request(conn)
                    conn.sendall(handle(data))
                except (OSError, ProtocolError):
                    continue


def _read_request(conn: Any) -> bytes:
    chunks: list[bytes] = []
    size = 0
    while True:
        chunk = conn.recv(8192)
        if not chunk:
            break
        chunks.append(chunk)
        size += len(chunk)
        if size > MAX_MESSAGE_BYTES:
            raise ProtocolError("request too long")
        if chunk.endswith(b"\n"):
            break
    return b"".join(chunks)


def _say(line: str) -> None:
    print(f"{_utcnow().isoformat(timespec='seconds')} {line}", flush=True)


def run_gateway(*, socket_path: str, inside: str, stand_ins: str, host_address: str | None = None) -> int:
    """``op06d egress-gateway``: find the two legs, take the stand-in pool,
    deny all, then serve the control socket."""
    inside_if, inside_address, outside_if, outside_address = legs(interfaces(), inside)
    if host_address is None:
        with open(PROC_NET_ROUTE, encoding="ascii") as routes:
            host_address = default_gateway(routes.read())
    gateway = Gateway(inside_if=inside_if, outside_if=outside_if, inside_net=inside, stand_ins=stand_ins,
                      inside_address=inside_address, outside_address=outside_address,
                      host_address=host_address, apply=nft_apply, read_counters=nft_counters)
    gateway.deny_all()
    add_local_route(gateway.stand_ins)
    _say(f"egress gateway: inside {inside_if} {inside_address} ({inside}), stand-ins {gateway.stand_ins}, "
         f"outside {outside_if} {outside_address}, host {host_address or 'unknown'}; deny all until a list is "
         f"loaded; control socket {socket_path}")

    def tick() -> None:
        if gateway.expire():
            _say("egress gateway: the list expired; deny all")

    def handle(data: bytes) -> bytes:
        answer = gateway.handle(data)
        try:
            status = decode(answer)
            _say(f"egress gateway: run {status.get('run_id') or '-'} sha256 {(status.get('sha256') or '-')[:12]} "
                 f"count {status.get('count', '-')}" + (f" error {status['error']}" if status.get("error") else ""))
        except ProtocolError:
            pass
        return answer

    serve(socket_path, handle, tick=tick)
    return 0


def run_probe(*, socket_path: str) -> int:
    """``op06d egress-probe``: serve the probe socket."""
    _say(f"egress probe: probe socket {socket_path}")
    serve(socket_path, Prober().handle)
    return 0
