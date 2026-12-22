# SPDX-License-Identifier: AGPL-3.0-or-later
"""The OpenVAS egress gateway and probe without sockets, nft or Docker.

``FakeGateway`` runs the real ``op06d.egress_service.Gateway`` (its rulesets
are kept as text instead of applied) behind an in-memory transport;
``FakeProbe`` runs the real ``Prober`` and answers a connect the way the
internal network and the gateway would: a stand-in on the active list is
reachable (``connected``), any other address on the inside network is
rejected by the gateway (``EHOSTUNREACH``) and any address off it is
dropped by Docker (``ENETUNREACH``); ``results`` overrides that per address.
``guard()`` builds an ``EgressGuard`` on both."""

from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping

from op06d.egress import (
    CONNECTED,
    REJECTED,
    EgressGuard,
    EgressUnavailable,
    GatewayClient,
    ProbeClient,
    decode,
    encode,
)
from op06d.egress_service import Gateway, Prober

GATEWAY_SOCKET = "/run/op06d-egress/gateway.sock"
PROBE_SOCKET = "/run/op06d-egress/probe.sock"
INSIDE_NET = "172.31.78.0/24"
STAND_INS = "172.31.78.128/25"
STAND_IN = "172.31.78.129"  # the first scanned address's stand-in
INSIDE_ADDRESS = "172.31.78.2"
OUTSIDE_ADDRESS = "172.31.77.30"
HOST_ADDRESS = "172.31.77.1"
OPTIONS = {"egress_gateway_socket": GATEWAY_SOCKET, "egress_probe_socket": PROBE_SOCKET}


def _answer(path: str, data: bytes) -> dict[str, Any]:
    answer = decode(data)
    if answer.get("ok") is not True:
        raise EgressUnavailable(f"{path} refused the request: {answer.get('error')}")
    return answer


class FakeGateway:
    def __init__(self, *, clock: Callable[[], datetime] | None = None, host_address: str | None = HOST_ADDRESS,
                 fail_apply: bool = False) -> None:
        self.rulesets: list[str] = []
        self.requests: list[dict] = []
        self.down = False
        self.fail_apply = fail_apply
        self.gateway = Gateway(inside_if="eth0", outside_if="eth1", inside_net=INSIDE_NET, stand_ins=STAND_INS,
                               inside_address=INSIDE_ADDRESS, outside_address=OUTSIDE_ADDRESS,
                               host_address=host_address, apply=self._apply,
                               read_counters=lambda: {"control": 0, "arrived": 0, "left": 0}, **({"clock": clock} if clock else {}))
        self.gateway.deny_all()

    def _apply(self, text: str) -> None:
        if self.fail_apply and "elements" in text:
            raise RuntimeError("nft: Operation not permitted")
        self.rulesets.append(text)

    def transport(self, path: str, request: Mapping[str, Any], timeout: float) -> dict[str, Any]:
        self.requests.append(dict(request))
        if self.down:
            raise EgressUnavailable(f"{path}: ConnectionRefusedError: Connection refused")
        return _answer(path, self.gateway.handle(encode(request)))

    def ops(self) -> list[str]:
        return [r.get("op") for r in self.requests]


class FakeProbe:
    def __init__(self, gateway: FakeGateway, results: Mapping[str, str] | None = None) -> None:
        self.gateway = gateway
        self.results = dict(results or {})
        self.down = False
        self.probes: list[tuple[str, int]] = []
        self.prober = Prober(connect=self._connect)

    def _connect(self, address: str, port: int, timeout: float) -> tuple[str, str]:
        self.probes.append((address, port))
        if address in self.results:
            return self.results[address], ""
        if address in self.gateway.gateway.mapping:
            return CONNECTED, ""
        if ipaddress.IPv4Address(address) in ipaddress.IPv4Network(INSIDE_NET):
            return REJECTED, "EHOSTUNREACH"
        return REJECTED, "ENETUNREACH"

    def transport(self, path: str, request: Mapping[str, Any], timeout: float) -> dict[str, Any]:
        if self.down:
            raise EgressUnavailable(f"{path}: FileNotFoundError: No such file or directory")
        return _answer(path, self.prober.handle(encode(request)))


def guard(gateway: FakeGateway | None = None, probe: FakeProbe | None = None, **kwargs: Any) -> EgressGuard:
    gateway = gateway or FakeGateway()
    probe = probe or FakeProbe(gateway)
    return EgressGuard(GATEWAY_SOCKET, PROBE_SOCKET, gateway=GatewayClient(GATEWAY_SOCKET, gateway.transport),
                       probe=ProbeClient(PROBE_SOCKET, probe.transport), **kwargs)


def opened(addresses, *, run_id: str = "run-1", gateway: FakeGateway | None = None,
           probe: FakeProbe | None = None, in_scope=lambda address: False, **kwargs: Any):
    """A guard that loaded ``addresses`` and ran the check at the brief: ``(guard, gateway, probe, lines)``."""
    gateway = gateway or FakeGateway()
    probe = probe or FakeProbe(gateway)
    g = guard(gateway, probe, **kwargs)
    lines = g.open(run_id, list(addresses), datetime.now(timezone.utc) + timedelta(days=1), in_scope=in_scope)
    return g, gateway, probe, lines
