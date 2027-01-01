# SPDX-License-Identifier: AGPL-3.0-or-later
"""The Greenbone (OpenVAS) lab: lab/check_isolation.py --greenbone with docker
mocked, the Python-only probe that runs inside ospd-openvas, the compose
overlays, the pinned compose download, the per-host feed freeze and the
OpenVAS lab engagement."""

from __future__ import annotations

import copy
import hashlib
import json
import pathlib
import subprocess
import sys
from datetime import datetime, timezone

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
GREENBONE = ROOT / "lab" / "greenbone"
sys.path.insert(0, str(ROOT / "lab"))
sys.path.insert(0, str(GREENBONE))

import check_isolation as ci  # noqa: E402
import fetch_compose  # noqa: E402
import freeze_feed  # noqa: E402
import isolation_probe as probe  # noqa: E402
from test_lab_check_isolation import FakeDocker, _healthy  # noqa: E402

NET = "rc-lab_labnet"
INSIDE = "op06d-egress-inside"
OSPD = "greenbone-community-edition-ospd-openvas-1"
GVMD = "greenbone-community-edition-gvmd-1"
GATEWAY = "greenbone-community-edition-op06d-egress-gateway-1"
EPROBE = "greenbone-community-edition-op06d-egress-probe-1"
IPV6_OFF = {"net.ipv6.conf.all.disable_ipv6": "1", "net.ipv6.conf.default.disable_ipv6": "1"}


# --- check_isolation.py --greenbone ---------------------------------------------------------

def _with_greenbone() -> dict:
    state = _healthy()
    state["network"]["members"].append(GATEWAY)
    state["inside"] = {"internal": "true", "ipv6": "false", "members": [OSPD, GATEWAY],
                       "options": {"com.docker.network.bridge.inhibit_ipv4": "true"}}
    state["greenbone"] = {
        OSPD: {"service": "ospd-openvas", "networks": [INSIDE], "ports": {}, "mode": INSIDE, "privileged": False,
               "ips": {INSIDE: "172.31.78.3"}, "sysctls": dict(IPV6_OFF), "caps": None, "id": "0123ospd"},
        GATEWAY: {"service": "op06d-egress-gateway", "networks": [INSIDE, NET], "ports": {}, "mode": NET,
                  "privileged": False, "ips": {NET: "172.31.77.30", INSIDE: "172.31.78.2"},
                  "sysctls": {"net.ipv4.ip_forward": "1", **IPV6_OFF}, "caps": ["CAP_NET_ADMIN"], "id": "0123gw"},
        EPROBE: {"service": "op06d-egress-probe", "networks": [], "ports": {}, "mode": "container:0123ospd",
                 "privileged": False, "ips": {}, "sysctls": None, "caps": None, "id": "0123probe"},
        GVMD: {"service": "gvmd", "networks": ["none"], "ports": {}, "mode": "none", "privileged": False},
    }
    state["probe_rc"] = 0
    return state


class GreenboneDocker(FakeDocker):
    def __call__(self, argv, **kwargs):
        argv = list(argv)
        args = argv[1:]
        s = self.state
        gb = s.get("greenbone", {})

        def cp(code, out="", err=""):
            self.calls.append(args)
            return subprocess.CompletedProcess(argv, code, out, err)

        if args[0] == "ps" and any("greenbone-community-edition" in a for a in args):
            return cp(0, "".join(f"{c['service']} {name}\n" for name, c in gb.items() if c.get("running", True)))
        if args[:3] == ["network", "inspect", INSIDE]:
            n = s["inside"]
            fmt = args[args.index("--format") + 1]
            if fmt == "{{.Internal}} {{.EnableIPv6}}":
                return cp(0, f"{n['internal']} {n['ipv6']}\n")
            if fmt == "{{json .Options}}":
                return cp(0, json.dumps(n["options"]) + "\n")
            return cp(0, "".join(f"{m} " for m in n["members"]) + "\n")
        if args[0] == "inspect" and args[1] in gb:
            c = gb[args[1]]
            fmt = args[args.index("--format") + 1]
            if "IPAddress" in fmt:
                return cp(0, "".join(f"{n}={ip} " for n, ip in c.get("ips", {}).items()) + "\n")
            if "Sysctls" in fmt:
                return cp(0, json.dumps(c.get("sysctls")) + "\n")
            if "CapAdd" in fmt:
                return cp(0, json.dumps(c.get("caps")) + "\n")
            if fmt == "{{.Id}}":
                return cp(0, c["id"] + "\n")
            if fmt == "{{.HostConfig.NetworkMode}}":
                return cp(0, c["mode"] + "\n")
            if fmt.startswith("{{.HostConfig.NetworkMode}} {{range"):
                return cp(0, f"{c['mode']} " + "".join(f"{n} " for n in c["networks"]) + "\n")
            if "Networks" in fmt:
                return cp(0, "".join(f"{n} " for n in c["networks"]) + "\n")
            if "Ports" in fmt:
                return cp(0, json.dumps(c["ports"]) + "\n")
            return cp(0, f"{c['mode']} privileged={str(c['privileged']).lower()}\n")
        if args[0] == "exec":
            assert args[1:4] == ["-u", "0", OSPD] and args[4:6] == ["python3", "-c"] and args[-1] == "172.31.78.3"
            assert "class Probe" in args[6]  # the probe's source, not a path inside the container
            return cp(s["probe_rc"], "probe says RESULT\n")
        return super().__call__(argv, **kwargs)


def _check(monkeypatch, state: dict, **kw):
    fake = GreenboneDocker(state)
    monkeypatch.setattr(ci.shutil, "which", lambda name: f"/fake/bin/{name}")
    monkeypatch.setattr(ci.subprocess, "run", fake)
    return ci.run_checks("lab/docker-compose.yml", "rc-lab", greenbone=True, **kw), fake


def _mutated(mutate) -> dict:
    state = copy.deepcopy(_with_greenbone())
    mutate(state)
    return state


def _fails(report) -> list[str]:
    return [ln for ln in report.lines if ln.startswith("FAIL  ")]


def test_greenbone_mode_passes_with_the_egress_gateway_as_the_one_known_extra_member(monkeypatch):
    report, fake = _check(monkeypatch, _with_greenbone())
    assert report.exit_code == ci.EXIT_PASS, report.text
    assert report.lines[-1] == ("RESULT: PASS - lab isolation confirmed (host-side, from inside the scanner and "
                                "from inside ospd-openvas). You may proceed.")
    assert f"PASS  7 containers on {NET}" in report.text and f"{GATEWAY} is the known egress gateway" in report.text
    assert f"PASS  {GATEWAY} is attached only to {NET} and {INSIDE}" in report.text
    assert f"PASS  network {INSIDE} is internal and has no IPv6" in report.text
    assert f"PASS  2 containers on {INSIDE}: {OSPD} and the egress gateway {GATEWAY}" in report.text
    assert f"PASS  {OSPD} is at 172.31.78.3 on {INSIDE} only" in report.text
    assert f"PASS  {GATEWAY} is at 172.31.77.30 on {NET} and 172.31.78.2 on {INSIDE}" in report.text
    assert f"PASS  {GATEWAY} adds NET_ADMIN only" in report.text
    assert f"PASS  {EPROBE} shares {OSPD}'s network namespace" in report.text
    assert f"PASS  {EPROBE} adds no capability" in report.text
    assert f"PASS  {GVMD} is on no network" in report.text
    assert OSPD not in [ln.split()[1] for ln in report.lines if ln.startswith("PASS  ") and "attached only" in ln]
    assert any(c[0] == "exec" for c in fake.calls)


def test_without_greenbone_mode_the_gateway_on_the_lab_network_fails(monkeypatch):
    state = _with_greenbone()
    fake = GreenboneDocker(state)
    monkeypatch.setattr(ci.shutil, "which", lambda name: f"/fake/bin/{name}")
    monkeypatch.setattr(ci.subprocess, "run", fake)
    report = ci.run_checks("lab/docker-compose.yml", "rc-lab")
    assert report.exit_code == ci.EXIT_FAIL
    assert any("expected 6 containers" in ln for ln in _fails(report))


def _set(container, **values):
    return lambda s: s["greenbone"][container].update(**values)


@pytest.mark.parametrize("mutate, expected", [
    (lambda s: s["network"]["members"].append("greenbone-community-edition-gsad-1"), "expected 7 containers"),
    (lambda s: s["network"]["members"].append(OSPD), "expected 7 containers"),
    (_set(OSPD, ips={INSIDE: "172.31.78.3", NET: "172.31.77.31"}), "must be at 172.31.78.3 on op06d-egress-inside only"),
    (_set(OSPD, ips={INSIDE: "172.31.78.9"}), "must be at 172.31.78.3"),
    (_set(OSPD, sysctls={}), f"{OSPD} does not disable IPv6"),
    (_set(OSPD, ports={"9390/tcp": [{"HostPort": "9390"}]}), "publishes ports"),
    (_set(OSPD, privileged=True), "uses unsafe settings"),
    (lambda s: s["inside"].update(internal="false"), "must be internal without IPv6"),
    (lambda s: s["inside"].update(ipv6="true"), "must be internal without IPv6"),
    (lambda s: s["inside"].update(options={}), f"network {INSIDE} does not set"),
    (lambda s: s["inside"]["members"].append("greenbone-community-edition-redis-server-1"), "expected exactly"),
    (_set(GATEWAY, networks=[INSIDE, NET, "bridge"]), f"{GATEWAY} is attached to"),
    (_set(GATEWAY, ips={NET: "172.31.77.30", INSIDE: "172.31.78.5"}), f"{GATEWAY} must be at"),
    (_set(GATEWAY, caps=["CAP_NET_ADMIN", "CAP_SYS_ADMIN"]), "must add NET_ADMIN only"),
    (_set(GATEWAY, sysctls={"net.ipv4.ip_forward": "1"}), f"{GATEWAY} does not disable IPv6"),
    (_set(EPROBE, mode="bridge"), "must share"),
    (_set(EPROBE, caps=["NET_ADMIN"]), "must add no capability"),
    (_set(EPROBE, privileged=True), "uses unsafe settings"),
    (_set(GVMD, mode="greenbone-community-edition_default", networks=["greenbone-community-edition_default"]),
     "must have network mode none"),
    (lambda s: s.update(probe_rc=1), "ospd-openvas probe failed (exit 1)"),
])
def test_greenbone_mode_fails(monkeypatch, mutate, expected):
    report, _ = _check(monkeypatch, _mutated(mutate))
    assert report.exit_code == ci.EXIT_FAIL, report.text
    assert any(expected in ln for ln in _fails(report)), _fails(report)
    assert "Tear down Greenbone first:  docker compose -p greenbone-community-edition down" in report.text


def test_an_inconclusive_probe_is_not_a_pass(monkeypatch):
    report, _ = _check(monkeypatch, _mutated(lambda s: s.update(probe_rc=2)))
    assert report.exit_code == ci.EXIT_INCONCLUSIVE


@pytest.mark.parametrize("service", ["ospd-openvas", "gvmd", "op06d-egress-gateway", "op06d-egress-probe"])
def test_greenbone_not_up_is_not_run(monkeypatch, service):
    def stop(s):
        for c in s["greenbone"].values():
            if c["service"] == service:
                c["running"] = False
    report, fake = _check(monkeypatch, _mutated(stop))
    assert report.exit_code == ci.EXIT_NOT_RUN
    assert f"the Greenbone stack is not up (not running: {service})" in report.text
    assert not any(c[0] == "exec" for c in fake.calls)


def test_the_powershell_wrapper_passes_greenbone_through():
    text = (ROOT / "lab" / "check_isolation.ps1").read_text(encoding="utf-8")
    assert "[switch]$Greenbone" in text and 'if ($Greenbone) { $checkArgs += "--greenbone" }' in text


# --- the probe inside ospd-openvas ------------------------------------------------------------

PROC_DEV = ("Inter-|   Receive\n face |bytes\n    lo: 0 0\n  eth0: 1 2\n")
PROC_ROUTE = "Iface\tDestination\tGateway\neth0\t004E1FAC\t00000000\n"


def _files(**over):
    files = {"/proc/net/dev": PROC_DEV, "/proc/net/route": PROC_ROUTE,
             "/proc/sys/net/ipv6/conf/all/disable_ipv6": "1\n", "/proc/net/if_inet6": ""}
    files.update(over)
    return files


DEFAULT_VIA_GATEWAY = "eth0\t00000000\t024E1FAC\n"


class FakeRoutes:
    """Adds and removes the default route in a fake /proc/net/route, as the kernel would."""

    def __init__(self, files, *, add_error=None, del_error=None, shows=True):
        self.files, self.add_error, self.del_error, self.shows = files, add_error, del_error, shows
        self.calls: list[tuple[int, str, str]] = []

    @property
    def present(self) -> bool:
        return DEFAULT_VIA_GATEWAY in self.files["/proc/net/route"]

    def __call__(self, kind, gateway, ifname):
        self.calls.append((kind, gateway, ifname))
        if kind == probe.RTM_NEWROUTE:
            if self.add_error:
                raise self.add_error
            if self.shows:
                self.files["/proc/net/route"] += DEFAULT_VIA_GATEWAY
        else:
            if self.del_error:
                raise self.del_error
            self.files["/proc/net/route"] = self.files["/proc/net/route"].replace(DEFAULT_VIA_GATEWAY, "")


def _probe(*, tcp=None, resolves=lambda n: False, udp=lambda: False, own="172.31.78.3", files=None, routes=None):
    lines: list[str] = []
    files = _files() if files is None else files
    routes = routes or FakeRoutes(files)
    p = probe.Probe("172.31.78.3", tcp=tcp or (lambda h, port: "rejected"),
                    resolves=resolves, udp_dns_answered=udp, own_address=lambda: own, read=files.get,
                    change_route=routes, say=lines.append)
    return p.run(), lines


def _except(answers):
    """A tcp() that answers ``answers[host]`` and rejects everything else."""
    return lambda h, port: answers.get(h, "rejected")


def test_the_probe_passes_when_the_gateway_rejects_everything():
    code, lines = _probe()
    assert code == 0, lines
    assert lines[-1].startswith("RESULT: PASS - no egress from ospd-openvas with no allowlist loaded, also with a "
                                "default route forced via the egress gateway")
    attempts = len(probe.BLOCKED_TCP) + len(probe.FORCED_TCP) + 2 * (len(probe.BLOCKED_NAMES) + 1)
    assert sum(ln.startswith("PASS  blocked") for ln in lines) == attempts
    # the lab targets, the scanner and the gateway's lab address are probed directly, and must not answer
    blocked = {h for h, _ in probe.BLOCKED_TCP}
    assert {"172.31.77.10", "172.31.77.11", "172.31.77.12", "172.31.77.13", "172.31.77.14", "172.31.77.15",
            "172.31.77.16", "172.31.77.20", "172.31.77.30", "172.31.77.1"} <= blocked
    assert {"172.31.78.129", "172.31.78.254"} <= blocked and "dvwa.lab" in probe.BLOCKED_NAMES


def test_a_timeout_outside_the_inside_network_is_blocked():
    code, lines = _probe(tcp=lambda h, p: "rejected" if h.startswith("172.31.78.") else "timeout")
    assert code == 0, lines


def test_a_control_without_an_answer_is_inconclusive_before_any_blocked_test():
    code, lines = _probe(tcp=lambda h, p: "timeout")
    assert code == 2 and lines[-1].startswith("RESULT: INCONCLUSIVE")
    assert "Is the egress gateway running?" in lines[-1]
    assert not any("blocked, as expected" in ln for ln in lines)


def test_a_control_that_connects_fails():
    code, lines = _probe(tcp=_except({"172.31.78.200": "open"}))
    assert code == 1
    assert any(ln.startswith("FAIL  control open") and "allowlist loaded" in ln for ln in lines)


@pytest.mark.parametrize("kw, expected", [
    ({"tcp": _except({"1.1.1.1": "open"})}, "REACHABLE (this must be blocked): TCP 1.1.1.1:443"),
    ({"tcp": _except({"172.31.77.11": "refused"})}, "TCP 172.31.77.11:80"),
    ({"tcp": _except({"172.31.77.30": "refused"})}, "TCP 172.31.77.30:80"),
    ({"tcp": _except({"172.31.78.129": "open"})}, "TCP 172.31.78.129:80"),
    ({"tcp": _except({"172.31.77.1": "refused"})}, "TCP 172.31.77.1:22"),
    ({"resolves": lambda n: n == "example.com"}, "name lookup example.com"),
    ({"resolves": lambda n: n == "dvwa.lab"}, "name lookup dvwa.lab"),
    ({"udp": lambda: True}, "UDP DNS query to 8.8.8.8:53"),
    ({"own": "172.31.77.30"}, "expected 172.31.78.3"),
    ({"files": _files(**{"/proc/net/dev": PROC_DEV + "  eth1: 3 4\n"})}, "exactly one network interface"),
    ({"files": _files(**{"/proc/net/route": PROC_ROUTE + "eth0\t00000000\t024E1FAC\n"})}, "default route"),
    ({"files": _files(**{"/proc/sys/net/ipv6/conf/all/disable_ipv6": "0\n"})}, "IPv6 is not off"),
    ({"files": _files(**{"/proc/net/if_inet6": "fe80000000000000 02 40 20 80 eth0\n"})}, "IPv6 is not off"),
])
def test_the_probe_fails(kw, expected):
    code, lines = _probe(**kw)
    assert code == 1, lines
    assert any(ln.startswith("FAIL  ") and expected in ln for ln in lines), lines
    assert lines[-1].startswith("RESULT: FAIL")


# --- the forced-route phase -------------------------------------------------------------------

def test_the_forced_route_phase_repeats_the_outbound_attempts_and_removes_the_route():
    files = _files()
    routes = FakeRoutes(files)
    tried: list[tuple[str, int, bool]] = []

    def tcp(h, port):
        tried.append((h, port, routes.present))
        return "rejected"

    code, lines = _probe(tcp=tcp, files=files, routes=routes)
    assert code == 0, lines
    assert routes.calls == [(probe.RTM_NEWROUTE, "172.31.78.2", "eth0"), (probe.RTM_DELROUTE, "172.31.78.2", "eth0")]
    assert not routes.present
    forced = [(h, p) for h, p, present in tried if present]
    assert forced == probe.FORCED_TCP
    # public addresses, the lab targets (DVWA's real address too), the scanner, the gateway's lab leg,
    # the Docker host and IPv6; the stand-ins are on-link and not part of it
    assert {("1.1.1.1", 443), ("172.31.77.11", 80), ("172.31.77.10", 3000), ("172.31.77.20", 22),
            ("172.31.77.30", 80), ("172.31.77.1", 22), ("172.17.0.1", 80),
            ("2606:4700:4700::1111", 443)} <= set(forced)
    assert not any(h.startswith("172.31.78.") for h, _ in forced)
    assert "ok    default route via 172.31.78.2 dev eth0 added" in lines
    assert lines[-2] == "ok    forced default route removed"


@pytest.mark.parametrize("answer", ["open", "refused"])
def test_a_connection_through_the_forced_route_fails_and_the_route_is_still_removed(answer):
    files = _files()
    routes = FakeRoutes(files)
    code, lines = _probe(tcp=lambda h, p: answer if (routes.present and h == "172.31.77.11") else "rejected",
                         files=files, routes=routes)
    assert code == 1
    assert any(ln.startswith("FAIL  REACHABLE") and "TCP 172.31.77.11:80, default route via the gateway" in ln
               for ln in lines)
    assert not routes.present and routes.calls[-1][0] == probe.RTM_DELROUTE


def test_a_timeout_through_the_forced_route_is_blocked():
    files = _files()
    routes = FakeRoutes(files)
    code, lines = _probe(tcp=lambda h, p: "timeout" if routes.present else "rejected", files=files, routes=routes)
    assert code == 0, lines


def test_an_error_during_the_forced_route_phase_still_removes_the_route():
    files = _files()
    routes = FakeRoutes(files)

    def tcp(h, p):
        if routes.present:
            raise RuntimeError("probe crashed")
        return "rejected"

    with pytest.raises(RuntimeError):
        _probe(tcp=tcp, files=files, routes=routes)
    assert not routes.present and routes.calls[-1][0] == probe.RTM_DELROUTE


def test_a_route_that_cannot_be_added_is_inconclusive():
    files = _files()
    routes = FakeRoutes(files, add_error=PermissionError(1, "Operation not permitted"))
    code, lines = _probe(files=files, routes=routes)
    assert code == 2
    assert lines[-1].startswith("RESULT: INCONCLUSIVE - the forced-route phase did not run (cannot add")
    assert routes.calls == [(probe.RTM_NEWROUTE, "172.31.78.2", "eth0")]


def test_a_route_that_does_not_show_up_is_inconclusive_and_removed():
    files = _files()
    routes = FakeRoutes(files, shows=False)
    code, lines = _probe(files=files, routes=routes)
    assert code == 2 and "not in place" in lines[-1]
    assert routes.calls[-1][0] == probe.RTM_DELROUTE
    assert not any("default route via the gateway" in ln for ln in lines)


def test_a_route_that_cannot_be_removed_fails():
    files = _files()
    routes = FakeRoutes(files, del_error=OSError(16, "busy"))
    code, lines = _probe(files=files, routes=routes)
    assert code == 1
    assert any(ln.startswith("FAIL  cannot remove the forced default route") and "restart ospd-openvas" in ln
               for ln in lines)


def test_the_forced_route_phase_does_not_run_over_a_failed_structure_check():
    files = _files(**{"/proc/net/route": PROC_ROUTE + DEFAULT_VIA_GATEWAY})
    routes = FakeRoutes(files)
    code, lines = _probe(files=files, routes=routes)
    assert code == 1 and routes.calls == []
    assert "NOT RUN  the structure checks above failed" in lines


def test_the_route_messages():
    import struct
    add = probe.default_route_message(probe.RTM_NEWROUTE, "172.31.78.2", 7, seq=3)
    # nlmsghdr: length 44, RTM_NEWROUTE, REQUEST|ACK|EXCL|CREATE, seq 3, pid 0
    assert struct.unpack_from("=IHHII", add) == (44, 24, 0x605, 3, 0)
    # rtmsg: AF_INET, default (/0), main table, boot protocol, universe scope, unicast
    assert struct.unpack_from("=BBBBBBBBI", add, 16) == (2, 0, 0, 0, 254, 3, 0, 1, 0)
    # RTA_GATEWAY 172.31.78.2, RTA_OIF 7
    assert add[28:] == struct.pack("=HH", 8, 5) + bytes([172, 31, 78, 2]) + struct.pack("=HHI", 8, 4, 7)
    delete = probe.default_route_message(probe.RTM_DELROUTE, "172.31.78.2", 7, seq=4)
    assert struct.unpack_from("=IHHII", delete) == (44, 25, 0x5, 4, 0)
    assert struct.unpack_from("=BBBBBBBBI", delete, 16) == (2, 0, 0, 0, 254, 0, 255, 0, 0)
    assert delete[28:] == add[28:]
    with pytest.raises(ValueError):
        probe.default_route_message(26, "172.31.78.2", 7)


def test_the_route_ack_matches_the_egress_gateway():
    import struct

    from op06d import egress_service

    ok = struct.pack("=IHHII", 36, 2, 0, 1, 0) + struct.pack("=i", 0) + bytes(16)
    probe.route_ack(ok)
    egress_service.route_ack(ok)
    for bad in (struct.pack("=IHHII", 36, 2, 0, 1, 0) + struct.pack("=i", -1) + bytes(16),
                struct.pack("=IHHII", 36, 3, 0, 1, 0) + bytes(20), b"\x00" * 8):
        with pytest.raises(OSError):
            probe.route_ack(bad)
        with pytest.raises(RuntimeError):
            egress_service.route_ack(bad)
    eperm = struct.pack("=IHHII", 36, 2, 0, 1, 0) + struct.pack("=i", -1) + bytes(16)
    with pytest.raises(OSError) as raised:
        probe.route_ack(eperm)
    assert raised.value.errno == 1
    assert probe.default_via(PROC_ROUTE + DEFAULT_VIA_GATEWAY, "172.31.78.2") == [DEFAULT_VIA_GATEWAY.strip()]


def test_the_probe_uses_the_standard_library_only():
    import ast
    tree = ast.parse((GREENBONE / "isolation_probe.py").read_text(encoding="utf-8"))
    imported = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    imported |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
    assert imported <= {"errno", "socket", "struct", "sys"}


def test_the_probe_refuses_an_address_off_the_inside_network():
    assert probe.main(["172.31.77.30"]) == 2


# --- the overlays -----------------------------------------------------------------------------

def _yaml(name: str) -> dict:
    return yaml.safe_load((GREENBONE / name).read_text(encoding="utf-8"))


ENGAGEMENT_OVERLAY = ROOT / "docker" / "openvas-egress.yaml"
IPV6_OFF_SYSCTLS = {"net.ipv6.conf.all.disable_ipv6": 1, "net.ipv6.conf.default.disable_ipv6": 1}


def _overlays() -> dict[str, dict]:
    return {"engagement": yaml.safe_load(ENGAGEMENT_OVERLAY.read_text(encoding="utf-8")),
            "lab": _yaml("openvas-egress-lab.yaml")}


@pytest.mark.parametrize("which", ["engagement", "lab"])
def test_the_egress_overlay_confines_ospd_openvas_to_the_internal_network(which):
    data = _overlays()[which]
    services = data["services"]
    assert set(services) == {"ospd-openvas", "gvmd", "op06d-egress-gateway", "op06d-egress-probe"}
    ospd = services["ospd-openvas"]
    assert ospd == {"networks": {"op06d-egress-inside": {"ipv4_address": "172.31.78.3"}}, "sysctls": IPV6_OFF_SYSCTLS}
    assert services["gvmd"] == {"network_mode": "none"}
    inside = data["networks"]["op06d-egress-inside"]
    assert inside == {"name": "op06d-egress-inside", "driver": "bridge", "internal": True, "enable_ipv6": False,
                      "driver_opts": {"com.docker.network.bridge.inhibit_ipv4": "true"},
                      "ipam": {"config": [{"subnet": "172.31.78.0/24", "ip_range": "172.31.78.0/28"}]}}
    assert data["volumes"] == {"op06d-egress-socket": {"name": "op06d-egress-socket"}}
    for name in ("op06d-egress-gateway", "op06d-egress-probe"):
        svc = services[name]
        assert svc["entrypoint"] == ["/usr/bin/tini", "--", "op06d"]
        assert svc["user"] == "0:0" and svc["cap_drop"] == ["ALL"]
        assert svc["security_opt"] == ["no-new-privileges:true"] and svc["read_only"] is True
        assert "privileged" not in svc and "ports" not in svc
        assert "op06d-egress-socket:/run/op06d-egress" in svc["volumes"]
    gateway = services["op06d-egress-gateway"]
    assert gateway["cap_add"] == ["NET_ADMIN"]
    # the stand-in pool is the inside network's upper half; Docker hands out addresses only from the /28
    assert gateway["command"][:7] == ["egress-gateway", "--socket", "/run/op06d-egress/gateway.sock",
                                      "--inside", "172.31.78.0/24", "--stand-ins", "172.31.78.128/25"]
    # every rejection is answered: no ICMP rate limit
    assert gateway["sysctls"] == {"net.ipv4.ip_forward": 1, "net.ipv4.icmp_ratelimit": 0, **IPV6_OFF_SYSCTLS}
    assert gateway["networks"]["op06d-egress-inside"] == {"ipv4_address": "172.31.78.2"}
    assert len(gateway["networks"]) == 2  # the inside network and one outside leg
    probe_svc = services["op06d-egress-probe"]
    assert probe_svc["network_mode"] == "service:ospd-openvas" and "networks" not in probe_svc
    assert "cap_add" not in probe_svc  # no capability: it only connects
    assert probe_svc["command"] == ["egress-probe", "--socket", "/run/op06d-egress/probe.sock"]


def test_the_outside_leg_is_a_normal_bridge_for_engagements_and_the_lab_network_in_the_lab():
    engagement, lab = _overlays()["engagement"], _overlays()["lab"]
    eng_gw, lab_gw = engagement["services"]["op06d-egress-gateway"], lab["services"]["op06d-egress-gateway"]
    assert eng_gw["networks"]["op06d-egress-outside"] == {}
    assert engagement["networks"]["op06d-egress-outside"] == {"name": "op06d-egress-outside", "driver": "bridge",
                                                              "enable_ipv6": False}
    assert lab_gw["networks"][NET] == {"ipv4_address": "172.31.77.30"}
    assert lab["networks"][NET] == {"external": True}
    assert eng_gw["command"] == lab_gw["command"][:7] and lab_gw["command"][7:] == ["--host-address", "172.31.77.1"]
    assert eng_gw["image"].startswith("${OP06D_IMAGE:?")
    lab_compose = yaml.safe_load((ROOT / "lab" / "docker-compose.yml").read_text(encoding="utf-8"))
    assert lab_gw["image"] == lab_compose["services"]["scanner"]["image"]
    # beyond the outside leg, the image and the lab's code mount, the two overlays are the same
    for data in (engagement, lab):
        for svc in data["services"].values():
            svc.pop("image", None)
            svc.pop("networks", None) if "op06d-egress-inside" not in svc.get("networks", {}) else \
                svc["networks"].pop(NET, svc["networks"].pop("op06d-egress-outside", None))
            if isinstance(svc.get("volumes"), list):
                svc["volumes"] = [v for v in svc["volumes"] if v != "../..:/op06d:ro"]
            if isinstance(svc.get("command"), list):
                svc["command"] = [c for c in svc["command"] if c not in ("--host-address", "172.31.77.1")]
        data["networks"].pop(NET, None)
        data["networks"].pop("op06d-egress-outside", None)
    assert engagement == lab


def test_the_lab_attach_overlay_is_gone():
    assert not (GREENBONE / "lab-attach.yaml").exists()


def test_vt_metadata_enables_it_on_gvmd():
    assert _yaml("vt-metadata.yaml") == {"services": {"gvmd": {"environment": {"GVMD_ENABLE_VT_METADATA": "true"}}}}


FEED_IMAGES = {"vulnerability-tests", "notus-data", "scap-data", "cert-bund-data", "dfn-cert-data", "data-objects",
               "report-formats", "gpg-data"}


class FeedDocker:
    """The docker commands the feed freeze uses, with no docker: images (id ->
    repo digests), tags (feed name -> image id), compose containers (service
    -> container ids) and the image each container runs."""

    def __init__(self, *, tagged: dict[str, str] | None = None, running: dict[str, str] | None = None,
                 upstream: dict[str, str] | None = None) -> None:
        # each value is a digest; its image id is derived from it
        self.images: dict[str, list[str]] = {}
        self.tags: dict[str, str] = {}
        self.containers: dict[str, list[str]] = {}
        self.container_image: dict[str, str] = {}
        self.upstream = dict(upstream or {})
        self.calls: list[list[str]] = []
        for name, digest in (tagged or {}).items():
            self.tags[name] = self._image(name, digest)
        for name, digest in (running or {}).items():
            container = f"c-{name}"
            self.containers[name] = [container]
            self.container_image[container] = self._image(name, digest)

    def _image(self, name: str, digest: str) -> str:
        image_id = "sha256:" + hashlib.sha256(digest.encode()).hexdigest()
        self.images[image_id] = [f"{freeze_feed.repo(name)}@{digest}", f"mirror.example/{name}@sha256:{'0' * 64}"]
        return image_id

    def __call__(self, args):
        args = list(args)
        self.calls.append(args)
        ok = lambda out="": subprocess.CompletedProcess(args, 0, out, "")  # noqa: E731
        fail = lambda err: subprocess.CompletedProcess(args, 1, "", err)  # noqa: E731
        if args[0] == "pull":
            name = args[1].rsplit("/", 1)[1]
            if name not in self.upstream:
                return fail("manifest unknown")
            self.tags[name] = self._image(name, self.upstream[name])
            return ok()
        if args[0] == "compose":
            assert args[1] == "-f" and args[3:7] == ["ps", "--all", "--quiet", args[6]]
            return ok("\n".join(self.containers.get(args[6], [])) + "\n")
        if args[:2] == ["container", "inspect"]:
            return ok(self.container_image[args[-1]] + "\n")
        if args[:2] == ["image", "inspect"]:
            ref = args[-1]
            image_id = self.tags.get(ref.rsplit("/", 1)[1]) if ref.startswith(freeze_feed.REGISTRY) else ref
            if image_id not in self.images:
                return fail(f"Error: No such image: {ref}")
            return ok(f"{image_id} {json.dumps(self.images[image_id])}\n")
        raise AssertionError(f"unexpected docker call {args}")


def _digest(name: str, salt: str = "") -> str:
    return "sha256:" + hashlib.sha256((name + salt).encode()).hexdigest()


def _freeze(tmp_path, docker, argv=()):
    compose = tmp_path / "compose.yaml"
    compose.write_text("services: {}\n", encoding="utf-8")
    out = tmp_path / "feed-pin.local.yaml"
    code = freeze_feed.main(list(argv), run=docker, out=out, compose=compose)
    pinned = ({n: s["image"].rsplit("@", 1)[1] for n, s in yaml.safe_load(out.read_text(encoding="utf-8"))
               ["services"].items()} if out.exists() else None)
    return code, pinned


def test_freeze_pins_the_images_the_running_feed_containers_use(tmp_path, capsys):
    running = {n: _digest(n) for n in FEED_IMAGES}
    docker = FeedDocker(tagged=running, running=running)
    code, pinned = _freeze(tmp_path, docker)
    assert code == 0 and pinned == running and set(pinned) == set(freeze_feed.FEED_IMAGES)
    compose_calls = [c for c in docker.calls if c[0] == "compose"]
    assert [c[-1] for c in compose_calls] == list(freeze_feed.FEED_IMAGES)
    assert all(c[2].endswith("compose.yaml") for c in compose_calls)
    assert "(running container)" in capsys.readouterr().out
    assert not [c for c in docker.calls if c[0] == "pull"]


def test_freeze_with_no_containers_pins_the_tagged_images(tmp_path, capsys):
    tagged = {n: _digest(n) for n in FEED_IMAGES}
    code, pinned = _freeze(tmp_path, FeedDocker(tagged=tagged))
    assert code == 0 and pinned == tagged
    assert capsys.readouterr().out.count("(tagged image (no container yet))") == len(FEED_IMAGES)


def test_freeze_pins_the_running_image_when_the_tag_has_moved_and_says_so(tmp_path, capsys):
    running = {n: _digest(n) for n in FEED_IMAGES}
    tagged = {**running, "dfn-cert-data": _digest("dfn-cert-data", "newer")}
    code, pinned = _freeze(tmp_path, FeedDocker(tagged=tagged, running=running))
    assert code == 0 and pinned == running
    lines = [ln for ln in capsys.readouterr().out.splitlines() if "NOTE" in ln]
    assert len(lines) == 1 and lines[0].strip().startswith("dfn-cert-data ")
    assert "the tagged image differs from the one the container runs; the running one is pinned" in lines[0]


def test_freeze_mixes_running_and_tagged_per_service(tmp_path):
    running = {n: _digest(n) for n in FEED_IMAGES if n != "gpg-data"}
    tagged = {n: _digest(n, "tag") for n in FEED_IMAGES}
    code, pinned = _freeze(tmp_path, FeedDocker(tagged=tagged, running=running))
    assert code == 0 and pinned == {**running, "gpg-data": tagged["gpg-data"]}


def test_freeze_with_pull_pins_the_current_upstream_images_and_says_up_recreates(tmp_path, capsys):
    running = {n: _digest(n) for n in FEED_IMAGES}
    upstream = {n: _digest(n, "new") for n in FEED_IMAGES}
    docker = FeedDocker(tagged=running, running=running, upstream=upstream)
    code, pinned = _freeze(tmp_path, docker, ["--pull"])
    assert code == 0 and pinned == upstream
    assert [c for c in docker.calls if c[0] == "pull"] == [["pull", freeze_feed.repo(n)] for n in freeze_feed.FEED_IMAGES]
    assert "recreates the feed containers and gvmd reloads the feed" in capsys.readouterr().out


def test_freeze_writes_nothing_when_an_image_is_missing_or_a_pull_fails(tmp_path, capsys):
    tagged = {n: _digest(n) for n in FEED_IMAGES if n != "gpg-data"}
    code, pinned = _freeze(tmp_path, FeedDocker(tagged=tagged))
    assert code == 1 and pinned is None and "gpg-data" in capsys.readouterr().out
    code, pinned = _freeze(tmp_path, FeedDocker(tagged=tagged, upstream={}), ["--pull"])
    assert code == 1 and pinned is None


def test_freeze_needs_the_compose_file(tmp_path, capsys):
    out = tmp_path / "feed-pin.local.yaml"
    assert freeze_feed.main([], run=FeedDocker(), out=out, compose=tmp_path / "missing.yaml") == 1
    assert not out.exists() and "fetch_compose.py" in capsys.readouterr().out


def test_the_repository_carries_no_feed_image_digests():
    assert not (GREENBONE / "feed-pin.yaml").exists()
    tracked = subprocess.run(["git", "ls-files", "lab", "docs", "README.md", "examples"], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout.split()
    for rel in tracked:
        text = (ROOT / rel).read_text(encoding="utf-8", errors="replace")
        for name in FEED_IMAGES:
            assert f"community/{name}@sha256:" not in text, rel


def test_the_local_feed_pin_is_git_ignored():
    lines = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "lab/greenbone/feed-pin.local.yaml" in lines
    assert freeze_feed.OUT == GREENBONE / "feed-pin.local.yaml"


def test_the_scanner_overlay_mounts_both_sockets_read_only_and_adds_no_network():
    data = _yaml("scanner-sockets.yaml")
    assert data["services"] == {"scanner": {"volumes": ["gvmd_socket:/run/gvmd:ro",
                                                        "egress_socket:/run/op06d-egress:ro"]}}
    assert data["volumes"] == {"gvmd_socket": {"external": True,
                                               "name": "greenbone-community-edition_gvmd_socket_vol"},
                               "egress_socket": {"external": True, "name": "op06d-egress-socket"}}


def test_the_fetched_compose_file_is_git_ignored():
    assert "lab/greenbone/compose.yaml" in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()


# --- the pinned compose download --------------------------------------------------------------

def test_fetch_writes_only_a_file_with_the_pinned_hash(tmp_path, monkeypatch):
    out = tmp_path / "compose.yaml"
    good = b"services: {}\n"
    monkeypatch.setattr(fetch_compose, "SHA256", hashlib.sha256(good).hexdigest())
    assert fetch_compose.main([], fetch=lambda: b"tampered\n", out=out) == 1 and not out.exists()
    assert fetch_compose.main([], fetch=lambda: good, out=out) == 0 and out.read_bytes() == good
    assert fetch_compose.main(["--check"], out=out) == 0
    out.write_bytes(b"edited\n")
    assert fetch_compose.main(["--check"], out=out) == 1


def test_fetch_pins_a_commit_not_a_branch():
    assert len(fetch_compose.COMMIT) == 40 and fetch_compose.COMMIT in fetch_compose.URL
    assert fetch_compose.URL.startswith("https://raw.githubusercontent.com/greenbone/docs/")
    assert len(fetch_compose.SHA256) == 64


# --- the OpenVAS lab engagement ---------------------------------------------------------------

def test_the_openvas_lab_engagement_scans_dvwa_only_with_openvas_enabled(monkeypatch, tmp_path):
    from make_lab_engagement import make_engagement
    from op06d.engagement import parse_engagement
    from op06d.targets import plan_targets

    template = yaml.safe_load((ROOT / "lab" / "engagement-openvas.yaml").read_text(encoding="utf-8"))
    assert template["scope"]["in_scope"] == ["dvwa.lab", "172.31.77.11"]
    assert {"172.31.77.10", "172.31.77.14", "172.31.77.15", "172.31.77.16", "172.31.77.20",
            "172.31.77.30"} <= set(template["scope"]["out_of_scope"])
    assert template["tool_options"] == {"openvas": {
        "gmp_socket": "/run/gvmd/gvmd.sock", "credential": "openvas",
        "egress_gateway_socket": "/run/op06d-egress/gateway.sock",
        "egress_probe_socket": "/run/op06d-egress/probe.sock"}}
    assert template["tool_credentials"]["openvas"]["source"] == "file:/captures/gmp-password"
    password = tmp_path / "gmp-password"
    password.write_text("a-long-enough-lab-password\n", encoding="utf-8")
    password.chmod(0o600)
    template["tool_credentials"]["openvas"]["source"] = f"file:{password}"
    assert template["intensity"]["allow_uncapped"] == ["openvas"]  # OpenVAS has no packets-per-second cap
    data = make_engagement(template, datetime.now(timezone.utc), hours=4)
    eng = parse_engagement(yaml.safe_dump(data))
    assert eng.intensity.allow_uncapped == ["openvas"]
    plan = plan_targets(eng, preview=lambda t: ["172.31.77.11"])
    assert plan.plan_line() == "plan: 1 nmap + 1 httpx + 1 ffuf + 1 nuclei + 1 openvas"
    assert [a.tool for a in plan.actions] == ["nmap", "httpx", "ffuf", "nuclei", "openvas"]



# --- lab/steps/openvas_scope.py ---------------------------------------------------------------

def test_the_scope_step_refuses_every_out_of_scope_target_before_gvmd(tmp_path, monkeypatch):
    sys.path.insert(0, str(ROOT / "lab" / "steps"))
    import openvas_scope
    from make_lab_engagement import make_engagement
    from op06d.plugins import openvas

    monkeypatch.setattr(openvas.OpenvasHandle, "_gvm_connect", openvas.OpenvasHandle._gvm_connect)
    monkeypatch.setattr(openvas_scope.NoGmp, "opened", 0)
    monkeypatch.setattr(openvas_scope.Refuse, "asked", 0)
    password = tmp_path / "gmp-password"
    password.write_text("a-long-enough-lab-password\n", encoding="utf-8")
    password.chmod(0o600)
    template = yaml.safe_load((ROOT / "lab" / "engagement-openvas.yaml").read_text(encoding="utf-8"))
    template["tool_credentials"]["openvas"]["source"] = f"file:{password}"
    path = tmp_path / "engagement.yaml"
    path.write_text(yaml.safe_dump(make_engagement(template, datetime.now(timezone.utc), hours=4)), encoding="utf-8")
    facts = openvas_scope.check(str(path), str(tmp_path / "audit"))
    assert facts["ok"], facts
    assert [r["target"] for r in facts["targets"]] == list(openvas_scope.OUT_OF_SCOPE)
    assert all(r["stage"] == "scope" and not r["executed"] for r in facts["targets"])
    # DVWA is in scope: refused only because the engagement copy leaves out allow_uncapped
    assert facts["not_listed"]["target"] == "172.31.77.11" and not facts["not_listed"]["executed"]
    assert facts["not_listed"]["reason"] == ("deny: uncapped_not_authorized: openvas has no packets-per-second cap "
                                             "and the engagement does not list it in intensity.allow_uncapped")
    assert facts["gmp_sessions"] == 0 and facts["approvals_asked"] == 0 and facts["denied_at_gate"] == 5


def test_the_openvas_lab_secrets_and_output_are_git_ignored():
    ignored = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    for line in ("lab/captures/gmp-password", "lab/captures/engagement-openvas.now.yaml", "lab/captures/openvas/",
                 "lab/captures/openvas-scope/"):
        assert line in ignored


# --- lab/steps/openvas_ready.py ---------------------------------------------------------------

def _ready_engagement(tmp_path):
    from make_lab_engagement import make_engagement

    password = tmp_path / "gmp-password"
    import fake_gmp
    password.write_text(fake_gmp.SECRET + "\n", encoding="utf-8")
    password.chmod(0o600)
    template = yaml.safe_load((ROOT / "lab" / "engagement-openvas.yaml").read_text(encoding="utf-8"))
    template["tool_credentials"]["openvas"]["source"] = f"file:{password}"
    path = tmp_path / "engagement.yaml"
    path.write_text(yaml.safe_dump(make_engagement(template, datetime.now(timezone.utc), hours=4)), encoding="utf-8")
    return path


def test_the_ready_step_says_ready_and_creates_nothing(tmp_path, monkeypatch, capsys):
    sys.path.insert(0, str(ROOT / "lab" / "steps"))
    import fake_gmp
    import openvas_ready
    from op06d.plugins import openvas

    gvmd = fake_gmp.FakeGvmd()
    monkeypatch.setattr(openvas.OpenvasHandle, "_gvm_connect", staticmethod(gvmd.connect))
    assert openvas_ready.main(["--engagement", str(_ready_engagement(tmp_path))]) == 0
    out = capsys.readouterr().out
    assert "READY - OpenVAS can scan" in out and "feeds: NVT 202612130605" in out
    assert not [n for n in gvmd.names() if n.startswith(("create_", "start_", "modify_", "delete_"))]
    assert fake_gmp.SECRET not in out


def test_the_ready_step_waits_while_a_feed_loads(tmp_path, monkeypatch, capsys):
    sys.path.insert(0, str(ROOT / "lab" / "steps"))
    import fake_gmp
    import openvas_ready
    from op06d.plugins import openvas

    gvmd = fake_gmp.FakeGvmd(syncing="NVT")
    monkeypatch.setattr(openvas.OpenvasHandle, "_gvm_connect", staticmethod(gvmd.connect))
    t = [0.0]

    def sleep(s):
        t[0] += s
        gvmd.syncing = None  # the load finishes

    code = openvas_ready.main(["--engagement", str(_ready_engagement(tmp_path)), "--wait", "300"],
                              sleep=sleep, clock=lambda: t[0])
    out = capsys.readouterr().out
    assert code == 0 and "NOT READY - OpenVAS not ready: the NVT feed is still loading" in out
    assert out.rstrip().endswith("READY - OpenVAS can scan")
    gvmd.syncing = "SCAP"
    assert openvas_ready.main(["--engagement", str(_ready_engagement(tmp_path))]) == 2
