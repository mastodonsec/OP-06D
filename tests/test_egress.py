# SPDX-License-Identifier: AGPL-3.0-or-later
"""The OpenVAS egress gateway, without Docker: the allowlist (load, hash,
expiry, clear, deny all by default), the nftables ruleset as text, the
stand-ins, the control and probe protocols with malformed messages, the
check's outcomes, the plugin's mapping of results back to real addresses,
the gate's refusals, a whole run's audit entries, brief and report, and
``op06d runs --close``. The real ``Gateway`` and ``Prober`` run behind the
in-memory transports of ``tests/fake_egress.py``; one test uses real Unix
sockets where the platform has them."""

from __future__ import annotations

import argparse
import dataclasses
import errno
import json
import socket
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

import fake_egress
import fake_gmp
import op06d.cli as cli
import op06d.registry
from op06d import egress
from op06d.activity import ActivityStream
from op06d.audit import AuditEntry, AuditLog, read_log
from op06d.egress import (
    CONNECTED,
    EGRESS_ALLOWLIST_MISMATCH,
    EGRESS_CHECK_FAILED,
    EGRESS_CHECK_INCONCLUSIVE,
    EGRESS_GATEWAY_UNAVAILABLE,
    EGRESS_NOT_CONFIGURED,
    BLOCKED,
    FAIL,
    INCONCLUSIVE,
    PASS,
    REJECTED,
    RESET,
    TIMEOUT,
    EgressGuard,
    EgressUnavailable,
    GatewayClient,
    Probe,
    allowlist_sha256,
    assign_stand_ins,
    brief_probes,
    brief_verdict,
    canonical_addresses,
    canonical_mapping,
    check_address,
    decode,
    encode,
    in_scope_verdict,
)
from op06d.egress_service import (
    Gateway,
    Prober,
    check_layout,
    classify,
    default_gateway,
    legs,
    local_route_message,
    route_ack,
    parse_counters,
    ruleset,
    serve,
)
from op06d.engagement import load_engagement, parse_engagement
from op06d.evidence import EvidenceStore
from op06d.gate import Gate
from op06d.plugins import openvas
from op06d.registry import SHIPPED_PLUGINS, build_tools
from op06d.toolchain import TOOLCHAIN_ENV
from op06d.toolplugin import Registry
from op06d.tools import GatedToolbox, Outcome, ToolAction

IP = "172.31.77.11"
SI = "172.31.78.129"  # IP's stand-in: the first address of the pool
UNLISTED = "172.31.78.130"  # the next one, left unlisted for the check
POOL = fake_egress.STAND_INS
ENV = "OP06D_TEST_GMP_PASSWORD"
NOW = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.delenv(TOOLCHAIN_ENV, raising=False)
    monkeypatch.setenv(ENV, fake_gmp.SECRET)
    monkeypatch.setattr(openvas, "CLEANUP_POLL_S", 0.001)
    monkeypatch.setattr(openvas, "CLEANUP_WAIT_S", 0.01)
    openvas.family_list.cache_clear()
    yield
    openvas.family_list.cache_clear()


class Clock:
    def __init__(self, now: datetime = NOW) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now


COUNTED = {"control": 4, "arrived": 0, "left": 0}
LAYOUT = {"inside_address": "172.31.78.2", "stand_ins": POOL}


def _gateway(clock=None, **kw) -> tuple[Gateway, list[str]]:
    applied: list[str] = []
    g = Gateway(inside_if="eth0", outside_if="eth1", inside_net="172.31.78.0/24", stand_ins=POOL,
                inside_address="172.31.78.2", outside_address="172.31.77.30", host_address="172.31.77.1",
                apply=applied.append, clock=clock or Clock(), **{"read_counters": lambda: COUNTED, **kw})
    g.deny_all()
    return g, applied


def _ask(g, request) -> dict:
    return decode(g.handle(encode(request)))


def _load(g, mapping=None, run_id="run-1", expires=NOW + timedelta(hours=2)) -> dict:
    return _ask(g, {"op": "load", "run_id": run_id, "map": dict(mapping or {SI: IP}),
                    "expires": expires.isoformat()})


# --- the allowlist --------------------------------------------------------------------------

def test_addresses_are_checked_deduplicated_and_sorted_by_number():
    assert canonical_addresses(["10.0.0.10", "10.0.0.9", "10.0.0.10"]) == ("10.0.0.9", "10.0.0.10")


def test_the_hash_covers_the_mapping_in_stand_in_order():
    two = {"172.31.78.130": "10.0.0.9", SI: "10.0.0.10"}
    assert allowlist_sha256(two) == allowlist_sha256(dict(reversed(list(two.items()))))
    assert allowlist_sha256({SI: IP}) == __import__("hashlib").sha256(f"{SI} {IP}".encode()).hexdigest()
    assert allowlist_sha256({SI: IP}) != allowlist_sha256({UNLISTED: IP})  # the stand-in counts
    assert canonical_mapping(two) == ((SI, "10.0.0.10"), ("172.31.78.130", "10.0.0.9"))


@pytest.mark.parametrize("mapping, error", [
    ({SI: IP, UNLISTED: IP}, "1:1"),
    ({SI: IP, IP: "172.31.77.12"}, "a stand-in and a scanned address"),
    ({SI: "dvwa.lab"}, "not an IPv4 address"),
    ([SI, IP], "must be an object"),
])
def test_a_mapping_is_one_to_one(mapping, error):
    with pytest.raises(ValueError, match=error):
        canonical_mapping(mapping)


def test_stand_ins_are_assigned_in_address_order_from_the_pool():
    assert assign_stand_ins(["172.31.77.12", IP], POOL, ["172.31.78.2"]) == {IP: SI, "172.31.77.12": UNLISTED}
    assert assign_stand_ins([IP], "172.31.78.128/29", ["172.31.78.129"]) == {IP: UNLISTED}
    # one pool address always stays free, for the check's unlisted stand-in
    with pytest.raises(ValueError, match="has 2 free address"):
        assign_stand_ins([IP, "172.31.77.12"], "172.31.78.128/30")


@pytest.mark.parametrize("bad", ["127.0.0.1", "224.0.0.1", "0.0.0.0", "169.254.1.1", "255.255.255.255",
                                 "240.0.0.1", "10.0.0.0/24", "2001:db8::1", "dvwa.lab", "", 7, None])
def test_only_unicast_ipv4_addresses_go_on_a_list(bad):
    with pytest.raises(ValueError):
        check_address(bad)


def test_the_gateway_denies_all_at_start():
    g, applied = _gateway()
    assert g.status() == {"ok": True, "run_id": None, "sha256": None, "expires": None, "count": 0,
                          "inside_net": "172.31.78.0/24", "stand_ins": POOL, "inside_address": "172.31.78.2",
                          "outside_address": "172.31.77.30", "host_address": "172.31.77.1",
                          "generation": g.generation, "counters": COUNTED}
    assert len(applied) == 1 and "elements" not in applied[0]


def test_load_status_and_clear():
    g, applied = _gateway()
    mapping = {UNLISTED: "172.31.77.12", SI: IP}
    answer = _load(g, mapping)
    assert answer["ok"] and answer["run_id"] == "run-1" and answer["count"] == 2
    assert answer["sha256"] == allowlist_sha256(mapping)
    assert answer["expires"] == (NOW + timedelta(hours=2)).isoformat()
    assert f"elements = {{ {SI} : 172.31.77.11, {UNLISTED} : 172.31.77.12 }}" in applied[-1]
    assert "elements = { 172.31.77.11, 172.31.77.12 }" in applied[-1]
    assert _ask(g, {"op": "status"}) == answer
    other = _ask(g, {"op": "clear", "run_id": "run-2"})
    assert other["cleared"] is False and other["run_id"] == "run-1"
    cleared = _ask(g, {"op": "clear", "run_id": "run-1"})
    assert cleared["cleared"] is True and cleared["sha256"] is None and cleared["count"] == 0
    assert "elements" not in applied[-1]
    assert _ask(g, {"op": "clear", "run_id": "run-1"})["cleared"] is False


def test_the_list_expires_by_itself():
    clock = Clock()
    g, applied = _gateway(clock)
    _load(g, expires=NOW + timedelta(minutes=5))
    assert g.expire() is False
    clock.now = NOW + timedelta(minutes=5)
    assert g.expire() is True and g.status()["sha256"] is None and "elements" not in applied[-1]
    # also when a request comes first
    _load(g, expires=NOW + timedelta(minutes=10))
    clock.now = NOW + timedelta(minutes=11)
    assert _ask(g, {"op": "status"})["run_id"] is None


def test_another_runs_list_is_not_replaced_until_it_expires():
    clock = Clock()
    g, _ = _gateway(clock)
    _load(g, run_id="run-1", expires=NOW + timedelta(minutes=5))
    busy = _load(g, run_id="run-2", expires=NOW + timedelta(hours=1))
    assert busy["ok"] is False and busy["error"].startswith("busy: run run-1's list is active")
    assert _load(g, {SI: "172.31.77.12"}, run_id="run-1", expires=NOW + timedelta(minutes=5))["count"] == 1  # reload
    clock.now = NOW + timedelta(hours=1)
    assert _load(g, run_id="run-2", expires=NOW + timedelta(hours=2))["run_id"] == "run-2"


def test_a_ruleset_that_cannot_be_applied_leaves_deny_all():
    applied: list[str] = []

    def apply(text):
        if "elements" in text:
            raise RuntimeError("nft: Operation not permitted")
        applied.append(text)

    g = Gateway(inside_if="eth0", outside_if="eth1", inside_net="172.31.78.0/24", stand_ins=POOL,
                inside_address="172.31.78.2", outside_address="172.31.77.30", host_address=None, apply=apply,
                read_counters=lambda: COUNTED, clock=Clock())
    answer = _load(g)
    assert answer["ok"] is False and "could not be applied" in answer["error"] and "denies all" in answer["error"]
    assert g.status()["sha256"] is None and "elements" not in applied[-1]


_LATER = (NOW + timedelta(hours=1)).isoformat()


@pytest.mark.parametrize("data, error", [
    (b"", "malformed request"),
    (b"not json\n", "malformed request: not JSON"),
    (b"[1, 2]\n", "malformed request: not a JSON object"),
    (b'{"op": "status"}\n{"op": "status"}\n', "malformed request: expected one JSON object"),
    (b"\xff\xfe\n", "malformed request: not JSON"),
    (b"{" + b" " * 70_000 + b"}", "longer than"),
    (encode({"op": "status", "extra": 1}), "unknown request"),
    (encode({"op": "reboot"}), "unknown request"),
    (encode({"op": "load", "run_id": "r", "map": {SI: IP}}), "unknown request"),
    (encode({"op": "load", "run_id": "r", "addresses": [IP], "expires": _LATER}), "unknown request"),
    (encode({"op": "load", "run_id": "bad id!", "map": {SI: IP}, "expires": "x"}), "run_id must be"),
    (encode({"op": "load", "run_id": "r", "map": {}, "expires": _LATER}), "map must be an object"),
    (encode({"op": "load", "run_id": "r", "map": [SI, IP], "expires": _LATER}), "map must be an object"),
    (encode({"op": "load", "run_id": "r", "map": {SI: "dvwa.lab"}, "expires": _LATER}), "not an IPv4 address"),
    (encode({"op": "load", "run_id": "r", "map": {SI: IP, UNLISTED: IP}, "expires": _LATER}), "1:1"),
    (encode({"op": "load", "run_id": "r", "map": {"172.31.78.3": IP}, "expires": _LATER}),
     "not a stand-in of the pool 172.31.78.128/25: 172.31.78.3"),
    (encode({"op": "load", "run_id": "r", "map": {"10.9.9.9": IP}, "expires": _LATER}), "not a stand-in"),
    (encode({"op": "load", "run_id": "r", "map": {SI: "172.31.78.3"}, "expires": _LATER}),
     "not a scan target: 172.31.78.3"),
    (encode({"op": "load", "run_id": "r", "map": {SI: "172.31.77.1"}, "expires": _LATER}),
     "not a scan target: 172.31.77.1"),
    (encode({"op": "load", "run_id": "r", "map": {SI: "172.31.77.30"}, "expires": _LATER}),
     "not a scan target: 172.31.77.30"),
    (encode({"op": "load", "run_id": "r", "map": {SI: IP}, "expires": "tomorrow"}), "ISO-8601"),
    (encode({"op": "load", "run_id": "r", "map": {SI: IP}, "expires": "2026-12-16T12:00:00"}), "time zone"),
    (encode({"op": "load", "run_id": "r", "map": {SI: IP}, "expires": (NOW - timedelta(seconds=1)).isoformat()}),
     "in the past"),
    (encode({"op": "load", "run_id": "r", "map": {SI: IP}, "expires": (NOW + timedelta(days=40)).isoformat()}),
     "more than 31 days"),
    (encode({"op": "clear"}), "unknown request"),
])
def test_malformed_control_messages_are_refused_and_change_nothing(data, error):
    g, applied = _gateway()
    _load(g)
    before = (g.status(), len(applied))
    answer = decode(g.handle(data))
    assert answer["ok"] is False and error in answer["error"]
    assert (g.status(), len(applied)) == before


def test_any_error_inside_the_gateway_denies_all():
    g, applied = _gateway()
    _load(g)
    g.outside_if = "bad name!"  # no ruleset can be built from here on
    answer = _load(g, {SI: "172.31.77.12"})
    assert answer["ok"] is False and "denies all" in answer["error"]
    assert g.status()["sha256"] is None


# --- the ruleset ------------------------------------------------------------------------------

def test_the_ruleset_translates_only_the_listed_stand_ins_and_rejects_everything_else():
    text = ruleset("eth0", "eth1", "172.31.78.0/24", {SI: IP}, **LAYOUT)
    # one transaction: the tables are created if missing, deleted, and defined again
    assert text.startswith("table ip op06d_egress\ndelete table ip op06d_egress\n"
                           "table ip6 op06d_egress6\ndelete table ip6 op06d_egress6\n")
    assert f"type ipv4_addr : ipv4_addr\n\t\telements = {{ {SI} : {IP} }}" in text
    assert f"type ipv4_addr\n\t\telements = {{ {IP} }}" in text
    assert 'iifname "eth0" ip saddr 172.31.78.0/24 dnat to ip daddr map @stand_ins' in text
    # forwarded only once translated, and only to an address on the current list
    assert ('iifname "eth0" oifname "eth1" ip saddr 172.31.78.0/24 ct status dnat ip daddr @allowed accept'
            in text)
    assert 'iifname "eth1" oifname "eth0" ct state established,related accept' in text
    assert text.count('iifname "eth0" reject with icmp type admin-prohibited') == 2  # input and forward
    assert 'oifname "eth1" ip saddr 172.31.78.0/24 ct status dnat masquerade' in text
    assert "type filter hook forward priority filter; policy drop;" in text
    assert "type filter hook input priority filter; policy drop;" in text
    # IPv6: nothing in, through or out
    six = text[text.index("table ip6 op06d_egress6 {"):]
    assert six.count("policy drop;") == 3 and "accept" not in six
    # no DNS or any other port opened on its own
    assert "dport" not in text and " 53" not in text and "tcp reset" not in text


def test_the_deny_all_ruleset_has_no_stand_in():
    text = ruleset("eth0", "eth1", "172.31.78.0/24", {}, **LAYOUT)
    assert "elements" not in text and "type ipv4_addr : ipv4_addr\n" in text and "type ipv4_addr\n" in text


@pytest.mark.parametrize("name", ["", "eth0; flush ruleset", 'eth"0', "a" * 16])
def test_interface_names_are_checked(name):
    with pytest.raises(ValueError):
        ruleset(name, "eth1", "172.31.78.0/24", {}, **LAYOUT)


# The rules that decide, chain by chain and in order, for a list of one address (None: no list).
DECISIONS = {
    "prerouting": ["type nat hook prerouting priority dstnat; policy accept;",
                   'iifname "eth0" ip saddr 172.31.78.0/24 dnat to ip daddr map @stand_ins'],
    "input": ["type filter hook input priority filter; policy drop;", 'iif "lo" accept',
              'iifname "eth0" reject with icmp type admin-prohibited', "ct state established,related accept"],
    "forward": ["type filter hook forward priority filter; policy drop;",
                'iifname "eth0" oifname "eth1" ip saddr 172.31.78.0/24 ct status dnat ip daddr @allowed accept',
                'iifname "eth1" oifname "eth0" ct state established,related accept',
                'iifname "eth0" reject with icmp type admin-prohibited'],
    "postrouting": ["type nat hook postrouting priority srcnat; policy accept;",
                    'oifname "eth1" ip saddr 172.31.78.0/24 ct status dnat masquerade'],
}
COUNTING = {
    "count_in": ["type filter hook prerouting priority raw; policy accept;",
                 'iifname "eth0" ip daddr { 172.31.78.2, 172.31.78.128/25 } counter name "control"',
                 'iifname "eth0" ip daddr { 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 } counter name "arrived"'],
    "count_out": ["type filter hook postrouting priority filter; policy accept;",
                  'oifname "eth1" ip daddr { 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 } counter name "left"'],
}


@pytest.mark.parametrize("mapping", [{}, {SI: IP}])
def test_the_counters_only_count_and_every_deciding_rule_is_as_it_was(mapping):
    text = ruleset("eth0", "eth1", "172.31.78.0/24", mapping, **LAYOUT)
    four = text[text.index("table ip op06d_egress {"):text.index("table ip6 op06d_egress6 {")]
    chains = {}
    for part in four.split("\tchain ")[1:]:
        name, _, body = part.partition(" {\n")
        chains[name] = [ln.strip() for ln in body.split("\t}")[0].splitlines()]
    assert chains == {**COUNTING, **DECISIONS}
    for name in ("control", "arrived", "left"):
        assert four.count(f"\tcounter {name} {{") == 1


def test_the_generation_changes_whenever_a_ruleset_is_applied():
    clock = Clock()
    g, applied = _gateway(clock)
    seen = [_ask(g, {"op": "status"})["generation"]]
    assert _ask(g, {"op": "status"})["generation"] == seen[0]  # reading changes nothing
    seen.append(_load(g)["generation"])
    seen.append(_ask(g, {"op": "clear", "run_id": "run-1"})["generation"])
    seen.append(_load(g, expires=NOW + timedelta(minutes=5))["generation"])
    clock.now = NOW + timedelta(minutes=5)
    assert g.expire() is True
    seen.append(_ask(g, {"op": "status"})["generation"])
    seen.append(_gateway()[0].generation)  # another start of the gateway
    assert len(set(seen)) == len(seen) and all(type(n) is int for n in seen)
    assert len(applied) == 5


@pytest.mark.parametrize("boom", [RuntimeError("nft timed out"), {"control": 1}, None])
def test_counters_that_cannot_be_read_leave_the_status_and_the_list_alone(boom):
    def read():
        if isinstance(boom, Exception):
            raise boom
        return boom

    g, applied = _gateway(read_counters=read)
    assert _load(g)["ok"] is True
    before = len(applied)
    status = _ask(g, {"op": "status"})
    assert status["ok"] is True and status["counters"] is None and status["counters_error"]
    assert (status["run_id"], status["count"], len(applied)) == ("run-1", 1, before)


def _listed(**packets):
    return json.dumps({"nftables": [{"metainfo": {"version": "1.0.6"}}, *(
        {"counter": {"family": "ip", "name": k, "table": "op06d_egress", "handle": 1, "packets": v, "bytes": 9}}
        for k, v in packets.items())]})


def test_the_counters_are_read_from_nfts_json():
    assert parse_counters(_listed(control=8, arrived=2, left=0, other=5)) == {"control": 8, "arrived": 2, "left": 0}
    for bad in ("", "{}", _listed(control=8, arrived=2), _listed(control=8, arrived=2, left="0")):
        with pytest.raises((ValueError, KeyError)):
            parse_counters(bad)


ROUTES = ("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
          "eth1\t00000000\t010012AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
          "eth1\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n")


def test_the_legs_and_the_host_address():
    found = [("lo", "127.0.0.1"), ("eth0", "172.31.78.2"), ("eth1", "172.31.77.30")]
    assert legs(found, "172.31.78.0/24") == ("eth0", "172.31.78.2", "eth1", "172.31.77.30")
    assert default_gateway(ROUTES) == "172.18.0.1"
    assert default_gateway(ROUTES.splitlines()[0] + "\n" + ROUTES.splitlines()[2]) is None
    with pytest.raises(RuntimeError, match="expected one interface"):
        legs(found[:2], "172.31.78.0/24")


@pytest.mark.parametrize("pool, error", [
    ("172.31.79.128/25", "must be a block inside"),
    ("172.31.78.0/24", "must be a block inside"),
    ("172.31.78.0/25", "holds the gateway's own address 172.31.78.2"),
])
def test_the_stand_in_pool_is_a_block_of_the_inside_network_without_the_gateway(pool, error):
    with pytest.raises(ValueError, match=error):
        check_layout("172.31.78.0/24", pool, "172.31.78.2", "172.31.77.30")
    check_layout("172.31.78.0/24", POOL, "172.31.78.2", "172.31.77.30")


def test_the_stand_in_route_message():
    message = local_route_message(POOL, oif=1, seq=7)
    # nlmsghdr: length 44, RTM_NEWROUTE, REQUEST|ACK|REPLACE|CREATE, seq 7, pid 0
    assert message[:16] == bytes.fromhex("2c000000" "1800" "0505" "07000000" "00000000")
    # rtmsg: AF_INET, /25, local table, boot protocol, host scope, local
    assert message[16:28] == bytes.fromhex("02190000" "ff03fe02" "00000000")
    # RTA_DST 172.31.78.128, RTA_OIF 1 (lo)
    assert message[28:] == bytes.fromhex("08000100" "ac1f4e80" "08000400" "01000000")
    ok = bytes.fromhex("24000000" "0200" "0000" "07000000" "00000000") + (0).to_bytes(4, "little", signed=True)
    route_ack(ok, seq=7)
    with pytest.raises(RuntimeError):
        route_ack(ok[:16] + (-1).to_bytes(4, "little", signed=True), seq=7)
    with pytest.raises(RuntimeError, match="unexpected"):
        route_ack(ok, seq=8)


# --- the probe --------------------------------------------------------------------------------

@pytest.mark.parametrize("error, result", [
    (None, CONNECTED),
    (ConnectionRefusedError(errno.ECONNREFUSED, "refused"), RESET),
    (OSError(errno.EHOSTUNREACH, "No route to host"), REJECTED),
    (OSError(errno.ENETUNREACH, "Network is unreachable"), REJECTED),
    (PermissionError(errno.EACCES, "denied"), REJECTED),
    (TimeoutError("timed out"), TIMEOUT),
    (OSError(errno.ETIMEDOUT, "timed out"), TIMEOUT),
])
def test_a_connect_is_classified(error, result):
    assert classify(error)[0] == result


@pytest.mark.parametrize("request_, error", [
    ({"op": "probe", "address": "dvwa.lab", "port": 80}, "address must be"),
    ({"op": "probe", "address": IP, "port": 0}, "port must be"),
    ({"op": "probe", "address": IP, "port": True}, "port must be"),
    ({"op": "probe", "address": IP, "port": 80, "timeout": 60}, "timeout must be"),
    ({"op": "probe", "address": IP}, "unknown request"),
    ({"op": "probe", "address": IP, "port": 80, "via": "x"}, "unknown request"),
    ({"op": "load"}, "unknown request"),
])
def test_malformed_probe_requests_are_refused_without_a_connect(request_, error):
    calls = []
    prober = Prober(connect=lambda *a: calls.append(a) or (CONNECTED, ""))
    answer = decode(prober.handle(encode(request_)))
    assert answer["ok"] is False and error in answer["error"] and calls == []
    assert decode(prober.handle(b"{"))["ok"] is False


def test_the_probe_makes_one_connect_per_request():
    calls = []
    prober = Prober(connect=lambda a, p, t: calls.append((a, p, t)) or (RESET, "ECONNREFUSED"))
    answer = decode(prober.handle(encode({"op": "probe", "address": IP, "port": 80})))
    assert answer == {"ok": True, "address": IP, "port": 80, "result": RESET, "detail": "ECONNREFUSED"}
    assert calls == [(IP, 80, egress.PROBE_TIMEOUT_S)]


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="no Unix sockets on this platform")
def test_the_clients_talk_to_the_service_over_a_unix_socket(tmp_path):
    import tempfile
    path = str(Path(tempfile.mkdtemp(prefix="egress-")) / "gateway.sock")  # short enough for sun_path
    g, _ = _gateway(clock=lambda: datetime.now(timezone.utc))
    stop = threading.Event()
    server = threading.Thread(target=serve, args=(path, g.handle), kwargs={"stop": stop}, daemon=True)
    server.start()
    try:
        client = GatewayClient(path, timeout=5)
        for _ in range(50):
            try:
                status = client.status()
                break
            except EgressUnavailable:
                stop.wait(0.05)
        assert status["sha256"] is None
        loaded = client.load("run-1", {SI: IP}, datetime.now(timezone.utc) + timedelta(hours=1))
        assert loaded["sha256"] == allowlist_sha256({SI: IP})
        with pytest.raises(EgressUnavailable, match="busy"):
            client.load("run-2", {SI: IP}, datetime.now(timezone.utc) + timedelta(hours=1))
        assert client.clear("run-1")["cleared"] is True
        assert oct(Path(path).stat().st_mode & 0o777) == oct(0o666)
    finally:
        stop.set()
        server.join(5)
    with pytest.raises(EgressUnavailable):
        GatewayClient(str(tmp_path / "missing.sock"), timeout=1).status()


# --- the check ----------------------------------------------------------------------------------

GATEWAY = {"inside_address": "172.31.78.2", "outside_address": "172.31.77.30", "host_address": "172.31.77.1"}


def test_the_brief_probes():
    in_scope = {IP, "172.31.77.2"}.__contains__
    assert brief_probes([IP], in_scope, unlisted=UNLISTED, gateway=GATEWAY) == [
        ("stand_in", UNLISTED, REJECTED), ("gateway", "172.31.78.2", REJECTED),
        ("public", egress.PUBLIC_PROBE_ADDRESS, BLOCKED), ("neighbour", "172.31.77.3", BLOCKED),
        ("gateway_outside", "172.31.77.30", BLOCKED), ("host", "172.31.77.1", BLOCKED), ("target", IP, BLOCKED)]
    # one neighbour per /24, never a probe address twice; an address the gateway did not report is None
    assert brief_probes([IP, "172.31.77.12", "10.1.2.3"], lambda a: False, unlisted=None, gateway={}) == [
        ("stand_in", None, REJECTED), ("gateway", None, REJECTED), ("public", "1.1.1.1", BLOCKED),
        ("neighbour", "10.1.2.1", BLOCKED), ("neighbour", "172.31.77.1", BLOCKED),
        ("neighbour", "172.31.77.2", BLOCKED), ("gateway_outside", None, BLOCKED), ("host", None, BLOCKED),
        ("target", "10.1.2.3", BLOCKED), ("target", IP, BLOCKED), ("target", "172.31.77.12", BLOCKED)]


@pytest.mark.parametrize("results, verdict", [
    ([(REJECTED, REJECTED), (REJECTED, BLOCKED)], PASS),
    ([(REJECTED, REJECTED), (TIMEOUT, BLOCKED)], PASS),  # off the internal network a drop is blocked
    ([(TIMEOUT, REJECTED), (REJECTED, BLOCKED)], INCONCLUSIVE),  # no gateway answered
    ([(REJECTED, REJECTED), (CONNECTED, BLOCKED)], FAIL),
    ([(RESET, REJECTED), (TIMEOUT, BLOCKED)], FAIL),
    ([(REJECTED, REJECTED), ("", BLOCKED)], INCONCLUSIVE),
    ([], INCONCLUSIVE),
])
def test_the_brief_verdict(results, verdict):
    assert brief_verdict([Probe("x", "1.1.1.1", 80, r, expected=e) for r, e in results]) == verdict


@pytest.mark.parametrize("result, verdict", [(CONNECTED, PASS), (RESET, PASS), (REJECTED, FAIL), (TIMEOUT, INCONCLUSIVE),
                                             ("", INCONCLUSIVE)])
def test_the_in_scope_verdict(result, verdict):
    assert in_scope_verdict(Probe("in_scope", IP, 80, result, expected="reachable")) == verdict


def test_open_loads_checks_and_returns_the_brief_lines():
    entries = []
    stored = []
    g, gateway, probe, lines = fake_egress.opened(
        [IP], record=lambda event, **kw: entries.append((event, kw)), store=stored.append,
        in_scope={IP}.__contains__)
    assert lines[0] == (f"egress: allowlist loaded on the gateway: {IP}, each through a stand-in address on "
                        f"ospd-openvas's network (sha256 {allowlist_sha256({SI: IP})[:12]}, "
                        f"expires {gateway.gateway.expires.isoformat()})")
    assert lines[1].startswith("egress check: PASS (one TCP connect to port 80 each from ospd-openvas's network")
    assert lines[2:9] == [f"egress probe: stand_in {UNLISTED}:80 rejected (EHOSTUNREACH)",
                          "egress probe: gateway 172.31.78.2:80 rejected (EHOSTUNREACH)",
                          "egress probe: public 1.1.1.1:80 rejected (ENETUNREACH)",
                          "egress probe: neighbour 172.31.77.2:80 rejected (ENETUNREACH)",
                          "egress probe: gateway_outside 172.31.77.30:80 rejected (ENETUNREACH)",
                          "egress probe: host 172.31.77.1:80 rejected (ENETUNREACH)",
                          f"egress probe: target {IP}:80 rejected (ENETUNREACH)"]
    assert "after RUN NOW" in lines[9]
    # nothing went through the gateway at the brief: the target only directly, which cannot leave
    assert SI not in [a for a, _ in probe.probes]
    assert gateway.gateway.mapping == {SI: IP}
    assert [e for e, _ in entries] == ["egress_allowlist_loaded", "egress_check"]
    loaded = entries[0][1]
    assert loaded["allowed"] is True and loaded["parameters"]["sha256"] == allowlist_sha256({SI: IP})
    assert loaded["parameters"]["addresses"] == [IP] and loaded["tool"] == "egress_gateway"
    assert loaded["parameters"]["map"] == {SI: IP} and loaded["parameters"]["stand_ins"] == POOL
    assert f"{SI} -> {IP}" in loaded["reason"]
    check = entries[1][1]
    assert check["allowed"] is True and check["parameters"]["phase"] == "brief"
    assert check["parameters"]["verdict"] == PASS and len(check["parameters"]["probes"]) == 7
    assert stored[-1]["loaded"] is True and stored[-1]["brief_verdict"] == PASS
    assert SI not in json.dumps(stored[-1])  # the store has real addresses only
    assert g.refusal(IP, live=True) is None
    assert g.route(IP) == (SI, "172.31.78.2") and g.route("172.31.77.12") is None


@pytest.mark.parametrize("results, verdict, code", [
    ({"1.1.1.1": CONNECTED}, FAIL, EGRESS_CHECK_FAILED),
    ({IP: RESET}, FAIL, EGRESS_CHECK_FAILED),  # the target reached directly, not through the gateway
    ({"172.31.77.30": CONNECTED}, FAIL, EGRESS_CHECK_FAILED),
    ({UNLISTED: CONNECTED}, FAIL, EGRESS_CHECK_FAILED),
    ({"172.31.78.2": RESET}, FAIL, EGRESS_CHECK_FAILED),
    ({UNLISTED: TIMEOUT}, INCONCLUSIVE, EGRESS_CHECK_INCONCLUSIVE),
    ({"172.31.78.2": TIMEOUT}, INCONCLUSIVE, EGRESS_CHECK_INCONCLUSIVE),
])
def test_a_check_that_is_not_pass_refuses_every_openvas_action(results, verdict, code):
    gateway = fake_egress.FakeGateway()
    g, _, _, lines = fake_egress.opened([IP], gateway=gateway, probe=fake_egress.FakeProbe(gateway, results))
    assert lines[1].startswith(f"egress check: {verdict}")
    assert lines[-1] == f"egress check {verdict}: every OpenVAS action is refused; other tools run"
    assert any(": must be " in line for line in lines)
    assert (verdict == INCONCLUSIVE) is any("is the egress gateway running?" in line for line in lines)
    for live in (True, False):
        assert g.refusal(IP, live=live).startswith(f"{code}: the egress check at the brief was {verdict}")


def test_a_timeout_off_the_internal_network_is_blocked():
    gateway = fake_egress.FakeGateway()
    probe = fake_egress.FakeProbe(gateway, {"1.1.1.1": TIMEOUT, IP: TIMEOUT, "172.31.77.1": TIMEOUT})
    g, _, _, lines = fake_egress.opened([IP], gateway=gateway, probe=probe)
    assert lines[1].startswith("egress check: PASS") and g.refusal(IP, live=False) is None


def test_a_probe_that_cannot_run_or_an_unknown_host_address_is_inconclusive():
    gateway = fake_egress.FakeGateway()
    probe = fake_egress.FakeProbe(gateway)
    probe.down = True
    g, _, _, lines = fake_egress.opened([IP], gateway=gateway, probe=probe)
    assert lines[1].startswith("egress check: INCONCLUSIVE") and "not run (" in lines[2]
    gateway = fake_egress.FakeGateway(host_address=None)
    g, _, _, lines = fake_egress.opened([IP], gateway=gateway)
    assert "egress probe: host unknown:80 not run (the gateway reported no address): must be blocked" in lines
    assert g.refusal(IP, live=False).startswith(EGRESS_CHECK_INCONCLUSIVE)


def test_without_sockets_openvas_is_refused():
    g = EgressGuard(None, fake_egress.PROBE_SOCKET)
    assert g.refusal(IP, live=False).startswith(
        f"{EGRESS_NOT_CONFIGURED}: tool_options.openvas sets no egress_gateway_socket")
    lines = g.open("run-1", [IP], NOW, in_scope=lambda a: False)
    assert lines == ["egress: not configured (tool_options.openvas sets no egress_gateway_socket): every OpenVAS "
                     "action is refused; other tools run"]


def test_an_unreachable_gateway_refuses_openvas_and_the_audit_says_so():
    entries = []
    gateway = fake_egress.FakeGateway()
    gateway.down = True
    g, _, probe, lines = fake_egress.opened([IP], gateway=gateway, record=lambda e, **kw: entries.append((e, kw)))
    assert lines[0].startswith("egress: allowlist not loaded (/run/op06d-egress/gateway.sock: ConnectionRefusedError")
    assert probe.probes == []  # nothing checked without a list
    [(event, kw)] = entries
    assert event == "egress_allowlist_loaded" and kw["allowed"] is False and "ConnectionRefusedError" in kw["reason"]
    assert g.refusal(IP, live=True).startswith(f"{EGRESS_GATEWAY_UNAVAILABLE}: the allowlist was not loaded")


def test_the_gateway_must_still_hold_this_runs_list():
    g, gateway, _, _ = fake_egress.opened([IP])
    assert g.refusal(IP, live=True) is None
    gateway.gateway.deny_all()  # e.g. the gateway restarted
    why = g.refusal(IP, live=True)
    assert why.startswith(f"{EGRESS_ALLOWLIST_MISMATCH}: the gateway holds no list (deny all)")
    assert g.refusal(IP, live=False) is None  # a preview does not ask the gateway
    _load_other = gateway.gateway.handle(encode({"op": "load", "run_id": "run-9", "map": {SI: "172.31.77.12"},
                                                 "expires": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()}))
    assert g.refusal(IP, live=True).startswith(f"{EGRESS_ALLOWLIST_MISMATCH}: the gateway holds run run-9, sha256 ")
    gateway.down = True
    assert g.refusal(IP, live=True).startswith(EGRESS_GATEWAY_UNAVAILABLE)
    assert g.refusal("172.31.77.12", live=False).startswith(
        f"{EGRESS_ALLOWLIST_MISMATCH}: 172.31.77.12 is not on this run's egress allowlist")


@pytest.mark.parametrize("result, refusal", [
    (CONNECTED, None), (RESET, None),
    (REJECTED, f"{EGRESS_CHECK_FAILED}: the egress check of {IP} was FAIL (in_scope {IP}:22 rejected)"),
    (TIMEOUT, f"{EGRESS_CHECK_INCONCLUSIVE}: the egress check of {IP} was INCONCLUSIVE (in_scope {IP}:22 timeout)"),
])
def test_the_in_scope_probe_runs_once_per_address_on_the_first_open_port(result, refusal):
    entries = []
    gateway = fake_egress.FakeGateway()
    probe = fake_egress.FakeProbe(gateway)
    g, _, _, _ = fake_egress.opened([IP], gateway=gateway, probe=probe,
                                    record=lambda e, **kw: entries.append((e, kw)))
    probe.results[SI] = result
    assert g.reach(IP, (80, 22, 443), target="dvwa.lab", iteration=5) == refusal
    assert g.reach(IP, (80, 22, 443)) == refusal
    # one TCP connect, through the gateway (the stand-in), to the first open port
    assert [p for p in probe.probes if p[0] == SI] == [(SI, 22)]
    event, kw = entries[-1]
    assert event == "egress_check" and kw["target"] == "dvwa.lab" and kw["parameters"]["phase"] == "in_scope"
    assert kw["parameters"]["iteration"] == 5 and kw["allowed"] is (refusal is None)
    assert kw["parameters"]["probes"][0]["address"] == IP and SI not in json.dumps(kw)
    if refusal:
        assert g.refusal(IP, live=False) == refusal  # later actions on it are refused before the gate


def test_close_clears_the_list_once_and_records_it():
    entries = []
    g, gateway, _, _ = fake_egress.opened([IP], record=lambda e, **kw: entries.append((e, kw)))
    g.close()
    g.close()
    assert gateway.gateway.run_id is None and gateway.ops().count("clear") == 1
    event, kw = entries[-1]
    assert event == "egress_allowlist_cleared" and kw["allowed"] is True
    assert kw["reason"].startswith("egress allowlist cleared (sha256 ")
    assert kw["parameters"]["map"] == {SI: IP}
    assert g.as_record()["cleared"] is True and g.route(IP) is None


def test_report_lines():
    g, _, _, _ = fake_egress.opened([IP])
    g.reach(IP, (80,))
    g.close()
    lines = egress.report_lines(g.as_record())
    sha = allowlist_sha256({SI: IP})
    assert lines[0].startswith("Egress gateway: OpenVAS's scanner sat on an internal network whose only way out was "
                               "the OP-06D egress gateway, which translated one stand-in address on that network to "
                               f"each allowlisted address ({IP}; sha256 {sha}")
    assert lines[0].endswith(f"allowlist at close: cleared (sha256 {sha[:12]}); the gateway now denies all.")
    assert lines[1].startswith("Egress check before RUN NOW (one TCP connect to port 80 each from the scanner's "
                               "network; the gateway must reject an unlisted stand-in and its own address")
    assert lines[1].endswith(f"PASS: stand_in {UNLISTED}:80 rejected; gateway 172.31.78.2:80 rejected; public "
                             "1.1.1.1:80 rejected; neighbour 172.31.77.2:80 rejected; gateway_outside 172.31.77.30:80 "
                             f"rejected; host 172.31.77.1:80 rejected; target {IP}:80 rejected.")
    assert lines[2].endswith(f"in_scope {IP}:80 connected.")
    assert SI not in "\n".join(lines)  # the report names real addresses only
    assert egress.report_lines(None) == []
    assert egress.report_lines(EgressGuard(None, None).as_record()) == []


# --- the plugin's results ----------------------------------------------------------------------

def test_results_are_mapped_back_to_the_real_address():
    row = {"host": SI, "port": 22, "name": f"SSH on {SI}", "severity": 5.0, "urls": [f"http://{SI}/"],
           "detection": f"Host {SI} answered; {SI}0 and 1{SI} are other addresses"}
    mapped = openvas.map_back(row, SI, IP, "172.31.78.2")
    assert mapped["host"] == IP and mapped["name"] == f"SSH on {IP}" and mapped["severity"] == 5.0
    assert mapped["detection"] == f"Host {IP} answered; {SI}0 and 1{SI} are other addresses"
    assert "egress gateway" not in mapped["detection"]
    assert mapped["urls"] == [f"http://{SI}/"]  # lists are left as they are


def test_a_traceroute_through_the_gateway_is_labelled():
    row = {"host": SI, "port": None, "name": "Traceroute", "severity": 0.0,
           "detection": f"Network route from scanner (172.31.78.3) to target ({SI}): 172.31.78.3 172.31.78.2 {SI}"}
    mapped = openvas.map_back(row, SI, IP, "172.31.78.2")
    assert mapped["detection"] == (
        f"{openvas.GATEWAY_LABEL} (172.31.78.2). Network route from scanner (172.31.78.3) to target ({IP}): "
        f"172.31.78.3 172.31.78.2 (the OP-06D egress gateway) {IP}")
    assert mapped["host"] == IP


def test_the_plugin_creates_nothing_without_a_stand_in(monkeypatch):
    from op06d.remote import RemoteRequest
    monkeypatch.setattr(openvas.OpenvasHandle, "_gvm_connect", staticmethod(NoGmp.connect))
    tool = openvas.OpenvasTool(fake_gmp.SOCKET, "admin", None)
    request = RemoteRequest(target=IP, hostname=None, parameters={}, limits={}, deadline=NOW, open_ports=(22,))
    with pytest.raises(ValueError, match="no stand-in address on the egress gateway"):
        openvas.OpenvasHandle(tool, request).create((IP,))


# --- the toolbox --------------------------------------------------------------------------------

def _data(now, **kw):
    options = {"gmp_socket": fake_gmp.SOCKET, "credential": "openvas", **fake_egress.OPTIONS}
    options.update(kw.pop("options", {}))
    return {
        "engagement": "egress-test",
        "authorization": {"client": "Test", "signed_scope_ref": "SOW-1", "authorized_by": "ops@example.com",
                          "window": [(now - timedelta(hours=1)).isoformat(), (now + timedelta(hours=2)).isoformat()]},
        "scope": {"in_scope": ["dvwa.lab", IP], "out_of_scope": ["172.31.77.20"]},
        "intensity": {"max_rps": 25, "destructive": False, "allow_uncapped": ["openvas"]},
        "objective": "recon",
        "tool_credentials": {"openvas": {"ref": "gvmd-admin", "source": f"env:{ENV}"}},
        "tool_options": {"openvas": {k: v for k, v in options.items() if v is not None}},
        **kw,
    }


def test_the_engagement_accepts_and_checks_the_socket_options():
    now = datetime.now(timezone.utc)
    eng = parse_engagement(yaml.safe_dump(_data(now)))
    assert eng.tool_options_for("openvas")["egress_gateway_socket"] == fake_egress.GATEWAY_SOCKET
    assert eng.tool_options_for("openvas")["egress_probe_socket"] == fake_egress.PROBE_SOCKET
    for options, message in (({"egress_gateway_socket": "run/x.sock"}, "egress_gateway_socket must be"),
                             ({"egress_probe_socket": "@abstract"}, "egress_probe_socket must be"),
                             ({"egress_probe_socket": fake_egress.GATEWAY_SOCKET}, "must be different sockets")):
        with pytest.raises(Exception, match=message):
            parse_engagement(yaml.safe_dump(_data(now, options=options)))


class FakeNmap:
    name, description, destructive = "nmap", "fake nmap", False
    allowed_parameters = frozenset({"profile"})

    def __init__(self):
        from op06d.nmap_tool import NmapTool
        from op06d.tools import Risk
        self.risk = Risk.ACTIVE_RECON
        self.open_tcp_ports = NmapTool.open_tcp_ports

    def run(self, target, parameters, *, hostname=None, deadline=None):
        from op06d.tools import ToolOutput
        return ToolOutput({"scanner": "nmap", "hosts": [{
            "status": "up", "addresses": [{"address": target, "type": "ipv4"}], "hostnames": [],
            "ports": [{"port": p, "protocol": "tcp", "state": "open", "service": {"name": "http"}}
                      for p in (80, 22)]}], "summary": {}}, raw="<x/>", status="ok")


class NoGmp:
    @staticmethod
    def connect(socket_path):
        raise AssertionError("gvmd must not be reached")


def _box(tmp_path, monkeypatch, guard):
    monkeypatch.setattr(openvas.OpenvasHandle, "_gvm_connect", staticmethod(NoGmp.connect))
    now = datetime.now(timezone.utc)
    eng = parse_engagement(yaml.safe_dump(_data(now)))
    [tool] = [t for t in build_tools(eng) if t.name == "openvas"]
    log = AuditLog.for_engagement(eng, tmp_path / "audit")
    gate = Gate(eng, resolver=lambda h: [IP], audit_pin=log.record_dns_pin)

    class Yes:
        def approve(self, request):
            return True

    box = GatedToolbox(eng, gate, log, [FakeNmap(), tool], approver=Yes(), egress=guard)
    assert box.execute(ToolAction("nmap", IP, {"profile": "service"}), iteration=1).executed
    return box, log


def test_the_toolbox_refuses_openvas_without_an_egress_guard(tmp_path, monkeypatch):
    box, log = _box(tmp_path, monkeypatch, None)
    result = box.execute(ToolAction("openvas", IP, {}), iteration=2)
    assert result.outcome is Outcome.DENIED and not result.executed
    assert result.decision.reason.startswith(f"deny: {EGRESS_NOT_CONFIGURED}: this run has no egress gateway")
    # an out-of-scope target is the gate's to deny, not the egress check's
    out = box.execute(ToolAction("openvas", "172.31.77.20", {}), iteration=3)
    assert "egress" not in out.decision.reason and out.outcome is Outcome.DENIED


def test_the_toolbox_refuses_on_a_hash_mismatch_before_the_gate(tmp_path, monkeypatch):
    guard, gateway, probe, _ = fake_egress.opened([IP])
    box, log = _box(tmp_path, monkeypatch, guard)
    gateway.gateway.deny_all()
    result = box.execute(ToolAction("openvas", IP, {}), iteration=2)
    assert result.decision.reason.startswith(f"deny: {EGRESS_ALLOWLIST_MISMATCH}: the gateway holds no list")
    assert result.decision.stage == "tool" and SI not in [a for a, _ in probe.probes]
    gates = [e for e in read_log(log.path) if e.event == "gate_decision" and e.tool == "openvas"]
    assert [e.allowed for e in gates] == [False]  # refused before the gate: no rate slot taken
    preview = box.preview(ToolAction("openvas", IP, {}))
    assert preview.decision == "allowed"  # the preview does not ask the gateway


def test_the_toolbox_refuses_after_the_gate_when_the_target_is_not_reachable(tmp_path, monkeypatch):
    gateway = fake_egress.FakeGateway()
    probe = fake_egress.FakeProbe(gateway, {SI: TIMEOUT})
    guard, _, _, _ = fake_egress.opened([IP], gateway=gateway, probe=probe)
    box, log = _box(tmp_path, monkeypatch, guard)
    guard.bind(record=log.record)
    result = box.execute(ToolAction("openvas", IP, {}), iteration=2)
    assert result.outcome is Outcome.DENIED
    assert result.decision.reason.startswith(f"deny: {EGRESS_CHECK_INCONCLUSIVE}: the egress check of {IP}")
    events = [(e.event, e.allowed) for e in read_log(log.path) if e.tool in ("openvas", "egress_probe")]
    assert events == [("gate_decision", True), ("pre_approved", True), ("egress_check", False),
                      ("gate_decision", False)]
    assert probe.probes[-1] == (SI, 22)
    again = box.execute(ToolAction("openvas", IP, {}), iteration=3)
    assert again.decision.reason.startswith(f"deny: {EGRESS_CHECK_INCONCLUSIVE}") and again.decision.stage == "tool"
    assert box.preview(ToolAction("openvas", IP, {})).decision == "refused"


# --- a whole run ----------------------------------------------------------------------------

@pytest.fixture
def fast_openvas(monkeypatch):
    plugin = dataclasses.replace(openvas.PLUGIN, long_running=dataclasses.replace(
        openvas.LONG_RUNNING, poll_interval_s=0.01, stop_lead_seconds=6))
    monkeypatch.setattr(op06d.registry, "REGISTRY",
                        Registry(tuple(plugin if p.name == openvas.NAME else p for p in SHIPPED_PLUGINS)))


def _run(tmp_path, guard, **kw):
    now = datetime.now(timezone.utc)
    path = tmp_path / "engagement.yaml"
    path.write_text(yaml.safe_dump(_data(now)), encoding="utf-8")
    [tool] = [t for t in build_tools(load_engagement(path)) if t.name == openvas.NAME]
    lines = []

    class Yes:
        def approve(self, request):
            return True

    summary = cli.run_engagement(
        path, tmp_path / "out", tools=[FakeNmap(), tool], resolver=lambda h: [IP], non_interactive=True,
        approver=Yes(), notice=lines.append, egress=guard,
        planner=lambda e: [ToolAction("nmap", IP, {"profile": "service"}), ToolAction(openvas.NAME, IP, {})],
        **{"run_now": True, **kw})
    return summary, lines


def test_a_whole_run_loads_checks_probes_and_clears(tmp_path, monkeypatch, fast_openvas):
    gvmd = fake_gmp.FakeGvmd()
    monkeypatch.setattr(openvas.OpenvasHandle, "_gvm_connect", staticmethod(gvmd.connect))
    gateway = fake_egress.FakeGateway()
    probe = fake_egress.FakeProbe(gateway)
    summary, lines = _run(tmp_path, fake_egress.guard(gateway, probe))
    assert summary.status == "completed" and summary.executed == 2
    events = read_log(summary.audit_log_path)
    kinds = [e.event for e in events]
    # loaded and checked before the brief; the in-scope probe after the gate, before the scan; cleared at close
    assert kinds.index("egress_allowlist_loaded") < kinds.index("egress_check") < kinds.index("run_brief")
    in_scope = [e for e in events if e.event == "egress_check" and e.parameters["phase"] == "in_scope"]
    assert len(in_scope) == 1 and in_scope[0].allowed is True
    assert kinds.index("run_brief") < events.index(in_scope[0]) < kinds.index("scan_started")
    assert kinds.index("egress_allowlist_cleared") > kinds.index("action_executed")
    assert all(e.parameters.get("run_id") == summary.run_id for e in events if e.event.startswith("egress"))
    assert gateway.gateway.run_id is None
    assert probe.probes[-1] == (SI, 22) and [a for a, _ in probe.probes].count(SI) == 1
    # gvmd scanned the stand-in; every result came back as the real address
    [target] = gvmd.args("create_target")
    assert target["hosts"] == [SI]
    executed = [e for e in events if e.event == "action_executed" and e.tool == openvas.NAME]
    assert executed and SI not in json.dumps([e.parameters for e in executed])
    # the brief
    assert any(line.startswith(f"egress: allowlist loaded on the gateway: {IP}, each through a stand-in ")
               for line in lines)
    assert any(line.startswith("egress check: PASS (one TCP connect to port 80 each from ospd-openvas's network")
               for line in lines)
    # the store and the report
    with EvidenceStore.read_snapshot(tmp_path / "out" / "evidence.db") as store:
        record = store.get_egress(summary.run_id)
    assert record["loaded"] and record["cleared"] and record["brief_verdict"] == PASS
    assert SI not in json.dumps(record)
    [html] = list((tmp_path / "out").glob("*.html"))
    text = html.read_text(encoding="utf-8")
    assert "<h3>openvas</h3>" in text and "Egress gateway: OpenVAS&#x27;s scanner sat on an internal network" in text
    assert "Egress check before RUN NOW" in text and f"in_scope {IP}:22 connected" in text
    assert SI not in text  # findings, coverage and methodology name the real address


def test_a_run_with_the_gateway_down_refuses_openvas_and_runs_the_rest(tmp_path, monkeypatch):
    monkeypatch.setattr(openvas.OpenvasHandle, "_gvm_connect", staticmethod(NoGmp.connect))
    gateway = fake_egress.FakeGateway()
    gateway.down = True
    summary, lines = _run(tmp_path, fake_egress.guard(gateway))
    assert summary.status == "completed" and summary.executed == 1 and summary.denied == 1
    assert any(line.startswith("egress: allowlist not loaded (") for line in lines)
    assert any("[2/2] openvas 172.31.77.11" in line and f"refused: {EGRESS_GATEWAY_UNAVAILABLE}" in line
               for line in lines)
    [html] = list((tmp_path / "out").glob("*.html"))
    text = html.read_text(encoding="utf-8")
    assert "openvas_not_run" in text and f"openvas on {IP} did not run: the allowlist was not loaded" in text
    assert "Egress gateway: the allowlist (172.31.77.11) was not loaded" in text


def test_exit_at_the_brief_still_clears_the_list(tmp_path, monkeypatch):
    monkeypatch.setattr(openvas.OpenvasHandle, "_gvm_connect", staticmethod(NoGmp.connect))
    gateway = fake_egress.FakeGateway()
    summary, _ = _run(tmp_path, fake_egress.guard(gateway), run_now=False)
    assert summary.status == "exited"
    assert gateway.ops() == ["status", "load", "clear"] and gateway.gateway.run_id is None
    kinds = [e.event for e in read_log(summary.audit_log_path)]
    assert kinds.index("run_brief") < kinds.index("egress_allowlist_cleared")


def test_op06d_plan_refuses_openvas_without_the_socket_options(tmp_path):
    now = datetime.now(timezone.utc)
    path = tmp_path / "engagement.yaml"
    path.write_text(yaml.safe_dump(_data(now, options={"egress_gateway_socket": None, "egress_probe_socket": None})),
                    encoding="utf-8")
    preview = cli.preflight_engagement(path, resolver=lambda h: [IP])
    [scan] = [a for a in preview.actions if a.tool == "openvas"]
    assert scan.decision == "refused" and scan.reason.startswith(f"deny: {EGRESS_NOT_CONFIGURED}")
    path.write_text(yaml.safe_dump(_data(now)), encoding="utf-8")
    [scan] = [a for a in cli.preflight_engagement(path, resolver=lambda h: [IP]).actions if a.tool == "openvas"]
    assert scan.decision == "needs approval" or scan.decision == "allowed"


# --- op06d runs --close ---------------------------------------------------------------------

def _crashed(tmp_path, gateway, *, run_on_gateway: str | None = None):
    now = datetime.now(timezone.utc)
    eng = parse_engagement(yaml.safe_dump(_data(now)))
    out = tmp_path / "out"
    out.mkdir()
    log = AuditLog.for_engagement(eng, out / "audit")
    store = EvidenceStore(out / "evidence.db")
    run_id = store.start_run(eng, audit_log_path=str(log.path))
    guard = fake_egress.guard(gateway, record=log.record, store=lambda r: store.record_egress(run_id, r))
    log.set_run(run_id)
    guard.open(run_id, [IP], now + timedelta(hours=2), in_scope=lambda a: False)
    log.clear_run()
    if run_on_gateway:
        gateway.gateway.deny_all()
        gateway.gateway.handle(encode({"op": "load", "run_id": run_on_gateway, "map": {SI: "172.31.77.12"},
                                       "expires": (now + timedelta(hours=1)).isoformat()}))
    return out / "evidence.db", run_id, log.path


def test_runs_close_clears_a_crashed_runs_list(tmp_path, monkeypatch, capsys):
    gateway = fake_egress.FakeGateway()
    db, run_id, log_path = _crashed(tmp_path, gateway)
    monkeypatch.setattr(cli, "GatewayClient", lambda path: GatewayClient(path, gateway.transport))
    rc = cli._cmd_close(argparse.Namespace(db=str(db), close=run_id, yes=True, out=None))
    out = capsys.readouterr().out
    assert rc == 0, out
    assert f"egress allowlist loaded on the gateway at {fake_egress.GATEWAY_SOCKET}: {IP}" in out
    assert "clears the run's egress allowlist if the gateway still holds it" in out
    assert "egress allowlist: cleared (sha256 " in out
    assert gateway.gateway.run_id is None
    [cleared] = [e for e in read_log(log_path) if e.event == "egress_allowlist_cleared"]
    assert cleared.allowed is True and cleared.parameters["by"] == "runs --close"
    assert cleared.parameters["run_id"] == run_id
    with EvidenceStore.read_snapshot(db) as store:
        assert store.get_egress(run_id)["cleared"] is True


def test_runs_close_leaves_another_runs_list_alone(tmp_path, monkeypatch, capsys):
    gateway = fake_egress.FakeGateway()
    db, run_id, log_path = _crashed(tmp_path, gateway, run_on_gateway="run-other")
    monkeypatch.setattr(cli, "GatewayClient", lambda path: GatewayClient(path, gateway.transport))
    assert cli._cmd_close(argparse.Namespace(db=str(db), close=run_id, yes=True, out=None)) == 0
    assert "egress allowlist: not held: the gateway holds run run-other's list, left as it is" in \
        capsys.readouterr().out
    assert gateway.gateway.run_id == "run-other"


# --- the activity stream ----------------------------------------------------------------------

def test_egress_entries_are_egress_lines_in_the_stream():
    import io
    out = io.StringIO()
    stream = ActivityStream(out, mode="jsonl")
    entry = AuditEntry(v=1, seq=3, ts="2026-12-15T12:00:00+00:00", engagement="e", event="egress_check",
                       target=None, tool="egress_probe", allowed=False,
                       parameters={"phase": "brief", "verdict": "FAIL", "run_id": "r"},
                       reason="egress check (out of scope, must be rejected): FAIL; public 1.1.1.1:80 connected",
                       prev_hash="0" * 64, hash="1" * 64)
    stream.on_audit(entry)
    [event] = [json.loads(line) for line in out.getvalue().splitlines()]
    assert event["kind"] == "egress" and event["outcome"] == "FAIL" and event["phase"] == "brief"
    assert event["text"].startswith("egress check (out of scope, must be rejected): FAIL")
