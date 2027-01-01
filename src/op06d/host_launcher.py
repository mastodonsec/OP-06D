# SPDX-License-Identifier: AGPL-3.0-or-later
"""The host launcher: one command, on the Docker host, that runs the
Docker-side checks, op06d preflight, the run and op06d postflight, and stops
at the first check that is not PASS.

    python op06d_launcher.py all --image IMAGE --engagement engagement.yaml --out out

``op06d launcher`` prints this file, stamped with its version. It runs on a
host without OP-06D: standard library only, ASCII only, Python 3.9 or later,
Linux, Windows and macOS. It never imports op06d. Docker is called with
argument lists, never through a shell, and always with ``--pull never``: the
launcher never starts, stops, pulls or recreates the stack or an image. When
something is missing it stops and shows the command.

Stages:

    check       engagement, stack, isolation, op06d preflight
    run         the latest check record of this engagement in this output
                folder must be PASS, at most 30 minutes old, and of the same
                engagement file and model profiles file (SHA-256), image,
                options and container
                settings; then op06d run, attached to this terminal
    postflight  op06d postflight
    all         the three, in order

With --model-profiles and --planner-profile the check stage also asks op06d
whether the engagement allows the profile's provider and where its key comes
from; the file is mounted read-only, and a file: key with --planner-key.

Options after ``--`` go to op06d. Planner and template options go to
preflight and to the run, run-only options to the run, --accept-refused to
preflight; --run-now is refused: the operator answers EXIT / RUN NOW.

Events, verdicts and exit codes are those of ``op06d.launch``, plus a
``stage`` field: check, run or postflight for the launcher's own events,
preflight or postflight for the ones relayed from op06d. Exit 0 every check
PASS (and the run ended with 0), 1 FAIL or a failed run, 2 INCONCLUSIVE, 3
could not start, or EXIT at the run brief (nothing was run). Each stage saves
a new record under ``<out>/launch/``. The launcher writes no audit log entry.

lab/check_isolation.py imports the Docker-side layout checks from here.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import ipaddress
import json
import os
import posixpath
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
import traceback
import unicodedata
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

STAMP = "unstamped"

# --- the vocabulary of op06d.launch (tests hold both sides to one schema) -----------------

PASS, FAIL, INCONCLUSIVE = "PASS", "FAIL", "INCONCLUSIVE"
EXIT_PASS, EXIT_FAIL, EXIT_INCONCLUSIVE, EXIT_NOT_STARTED = 0, 1, 2, 3
EXIT_CODES = {PASS: EXIT_PASS, FAIL: EXIT_FAIL, INCONCLUSIVE: EXIT_INCONCLUSIVE}
LAUNCH_DIR = "launch"

STAGE_CHECK, STAGE_RUN, STAGE_POSTFLIGHT, STAGE_ALL = "check", "run", "postflight", "all"
STAGE_PREFLIGHT = "preflight"  # op06d preflight's own events, relayed during the check stage
STAGES = (STAGE_CHECK, STAGE_RUN, STAGE_POSTFLIGHT, STAGE_ALL)
RELAYED_EVENTS = frozenset({"sequence_started", "started", "verdict", "not_applicable", "not_run",
                            "sequence_ended", "record_saved", "record_not_saved"})

MAX_CHECK_AGE_S = 30 * 60
RUN_EXITED = 3  # op06d run's exit status after EXIT at the run brief
OUTCOME_COMPLETED, OUTCOME_EXITED = "completed", "exited"
OUTCOME_INTERRUPTED, OUTCOME_FAILED, OUTCOME_UNKNOWN = "interrupted", "failed", "unknown"

# --- op06d's options: name -> whether it takes a value. tests pin these to the CLI parser --

SHARED_OPTIONS = {
    "--template-dir": True, "--templates-pin": True,
    "--planner": True, "--llm-provider": True, "--model": True, "--llm-endpoint": True, "--llm-runtime": True,
    "--llm-allow-private": True, "--context-tokens": True, "--max-output-tokens": True, "--llm-timeout": True,
    "--max-iterations": True, "--max-actions": True, "--max-wall-clock": True, "--max-tokens": True,
    "--max-cost-usd": True, "--price-input-per-mtok": True, "--price-output-per-mtok": True,
}
RUN_ONLY_OPTIONS = {
    "--nmap-version": True, "--httpx-version": True, "--ffuf-version": True, "--nuclei-version": True,
    "--format": True, "--non-interactive": False, "--approval-timeout": True, "--quiet": False, "--activity": True,
}
PREFLIGHT_ONLY_OPTIONS = {"--accept-refused": False}
POSTFLIGHT_ONLY_OPTIONS = {"--run": True}
# Refused after ``--``: the launcher sets these itself, or the run it starts cannot use them.
REFUSED_OPTIONS = {
    "--engagement": "give it to the launcher, before --",
    "--model-profiles": "give it to the launcher, before --",
    "--planner-profile": "give it to the launcher, before --",
    "--out": "give it to the launcher, before --",
    "--json": "give it to the launcher, before --",
    "--run-now": "the operator answers EXIT / RUN NOW at the run brief; for an unattended run call op06d run "
                 "yourself",
    "--control": "the launcher mounts no control folder; to use one, call op06d run yourself",
}

# --- the Greenbone stack behind the egress gateway (docker/openvas-egress.yaml) ------------

GREENBONE_PROJECT = "greenbone-community-edition"
GREENBONE_SCANNER = "ospd-openvas"
GREENBONE_SCANNER_IP = "172.31.78.3"
GREENBONE_GVMD = "gvmd"
EGRESS_GATEWAY = "op06d-egress-gateway"
EGRESS_GATEWAY_INSIDE_IP = "172.31.78.2"
EGRESS_PROBE = "op06d-egress-probe"
EGRESS_INSIDE = "op06d-egress-inside"
EGRESS_INSIDE_NET = "172.31.78.0/24"
EGRESS_STAND_INS = "172.31.78.128/25"
GREENBONE_SERVICES = (GREENBONE_SCANNER, GREENBONE_GVMD, EGRESS_GATEWAY, EGRESS_PROBE)
GVMD_SOCKET_VOLUME = "greenbone-community-edition_gvmd_socket_vol"
EGRESS_SOCKET_VOLUME = "op06d-egress-socket"
INHIBIT_IPV4 = "com.docker.network.bridge.inhibit_ipv4"
IPV6_OFF = ("net.ipv6.conf.all.disable_ipv6", "net.ipv6.conf.default.disable_ipv6")

# The only destinations of the isolation probes: the gateway's inside address, stand-ins
# (none is on a list while no list is held) and one address of each documentation range
# (RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
PROBE_STAND_INS = ("172.31.78.129", "172.31.78.200", "172.31.78.254")
PROBE_OUTSIDE = ("192.0.2.1", "198.51.100.1", "203.0.113.1")
PROBE_PLAN: Dict[str, Any] = {
    "gateway": EGRESS_GATEWAY_INSIDE_IP, "stand_ins": list(PROBE_STAND_INS), "outside": list(PROBE_OUTSIDE),
    "tcp_port": 80, "udp_port": 9, "timeout": 4.0,
}
PROBE_TIMEOUT_S = 180.0
# The control probes of the forced phase: UDP and TCP to the gateway's inside address and to one
# stand-in, before and after the documentation addresses.
CONTROL_PHASES = ("forced_before", "forced_after")
CONTROL_ADDRESSES = (EGRESS_GATEWAY_INSIDE_IP, PROBE_STAND_INS[0])
CONTROL_PROBES = 2 * len(CONTROL_PHASES) * len(CONTROL_ADDRESSES)
COUNTERS = ("control", "arrived", "left")  # the egress gateway's packet counters (op06d.egress_service)
COUNTER_SETTLE_S = 2.0  # for late packets, between the end of the probe and the second reading
BRIDGE_FILTER = "/proc/sys/net/bridge/bridge-nf-call-iptables"

LAB_COMPOSE = "lab/docker-compose.yml"
LAB_PROJECT = "rc-lab"
LAB_SCANNER = "scanner"
LAB_CHECK = "lab/check_isolation.py"
LAB_CAPTURES = "lab/captures"
LAB_CAPTURES_INSIDE = "/captures"

ENGAGEMENT_INSIDE = "/work/engagement.yaml"  # /work is the image's working directory
ENGAGEMENT_ARG = "engagement.yaml"
PROFILES_INSIDE = "/work/model-profiles.yaml"
PROFILES_ARG = "model-profiles.yaml"
OUT_INSIDE = "/out"
RESTART_OSPD = ("restart ospd-openvas before anything else: docker compose -p " + GREENBONE_PROJECT
                + " restart " + GREENBONE_SCANNER)

# How a documentation address fared in the forced phase, by the ``result`` in the event data.
BY_GATEWAY, BEFORE_GATEWAY = "rejected_by_gateway", "blocked_before_gateway"
ANSWERED, UNPROVEN = "answered", "not_shown_blocked"
HOW = {BY_GATEWAY: "rejected by the gateway",
       BEFORE_GATEWAY: "blocked before the gateway (it counted no packet for it, in or out)",
       ANSWERED: "something answered", UNPROVEN: "not shown to be blocked"}

Completed = subprocess.CompletedProcess
Runner = Callable[[Sequence[str], float], Completed]


# ============================================================================================
# Docker-side layout checks, shared with lab/check_isolation.py
# ============================================================================================
# ``report`` has ok(message) and fail(message); ``run(argv, timeout)`` runs docker.

def out_lines(cp: Completed) -> List[str]:
    return [ln.strip() for ln in (cp.stdout or "").splitlines() if ln.strip()]


def inspect_text(run: Runner, target: List[str], fmt: str) -> Optional[str]:
    cp = run(["docker", *target, "--format", fmt], 60)
    return (cp.stdout or "").strip() if cp.returncode == 0 else None


def json_or_none(text: Optional[str]) -> Any:
    try:
        return json.loads(text or "null")
    except ValueError:
        return None


def running_services(project: str, run: Runner) -> Dict[str, str]:
    """service -> container name, for this project's running containers."""
    cp = run(["docker", "ps", "--filter", f"label=com.docker.compose.project={project}",
              "--filter", "status=running",
              "--format", '{{.Label "com.docker.compose.service"}} {{.Names}}'], 60)
    found: Dict[str, str] = {}
    if cp.returncode != 0:
        return found
    for line in out_lines(cp):
        svc, _, name = line.partition(" ")
        found[svc] = name.strip()
    return found


def port_and_mode_checks(report: Any, c: str, run: Runner) -> None:
    """Container ``c`` publishes no port, is not on the host's network and is not privileged."""
    cp = run(["docker", "inspect", c, "--format", "{{json .NetworkSettings.Ports}}"], 60)
    raw = (cp.stdout or "").strip()
    try:
        ports = json.loads(raw) if cp.returncode == 0 else None
        published = [p for p, bindings in (ports or {}).items() if bindings]
        readable = cp.returncode == 0 and isinstance(ports, (dict, type(None)))
    except (ValueError, AttributeError):
        published, readable = [], False
    if not readable:
        report.fail(f"{c}: could not read its port bindings ({raw[:200] or cp.stderr.strip()[:200]})")
    elif published:
        report.fail(f"{c} publishes ports to the host: {raw}")
    else:
        report.ok(f"{c} publishes no ports to the host")

    cp = run(["docker", "inspect", c, "--format",
              "{{.HostConfig.NetworkMode}} privileged={{.HostConfig.Privileged}}"], 60)
    mode = (cp.stdout or "").strip()
    if cp.returncode != 0 or " privileged=" not in mode:
        report.fail(f"{c}: could not read its network mode / privilege ({mode or cp.stderr.strip()[:200]})")
    elif mode.startswith("host ") or mode.endswith("privileged=true"):
        report.fail(f"{c} uses unsafe settings: {mode}")
    else:
        report.ok(f"{c} network mode / privilege OK ({mode})")


def ipv6_off_check(report: Any, name: str, run: Runner) -> None:
    sysctls = json_or_none(inspect_text(run, ["inspect", name], "{{json .HostConfig.Sysctls}}"))
    if isinstance(sysctls, dict) and all(str(sysctls.get(k)) == "1" for k in IPV6_OFF):
        report.ok(f"{name} disables IPv6 in its network namespace")
    else:
        report.fail(f"{name} does not disable IPv6 ({', '.join(IPV6_OFF)} must be 1; got {sysctls!r})")


def added_capabilities(run: Runner, name: str) -> Optional[List[str]]:
    caps = json_or_none(inspect_text(run, ["inspect", name], "{{json .HostConfig.CapAdd}}"))
    if caps is None:
        return []
    if not isinstance(caps, list):
        return None
    return sorted(re.sub(r"^CAP_", "", str(c).upper()) for c in caps)


def _addresses(run: Runner, name: str) -> List[str]:
    return (inspect_text(run, ["inspect", name],
                         "{{range $k, $v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}} {{end}}") or "").split()


def egress_layout_checks(report: Any, stack: Mapping[str, str], run: Runner,
                         outside: Optional[Tuple[str, str]] = None) -> Optional[str]:
    """The egress layout: ospd-openvas only on the internal network with the
    gateway, the gateway on that network and one other, the probe in
    ospd-openvas's namespace, gvmd on no network. ``outside`` is the network
    and address the gateway's outside leg must have; None accepts any one
    network. Returns the outside network's name, or None when it is wrong."""
    ospd, gvmd = stack[GREENBONE_SCANNER], stack[GREENBONE_GVMD]
    gateway, probe = stack[EGRESS_GATEWAY], stack[EGRESS_PROBE]

    # the inside network: internal, no IPv6, no address on its bridge, two members
    state = inspect_text(run, ["network", "inspect", EGRESS_INSIDE], "{{.Internal}} {{.EnableIPv6}}")
    if state == "true false":
        report.ok(f"network {EGRESS_INSIDE} is internal and has no IPv6")
    else:
        report.fail(f"network {EGRESS_INSIDE} must be internal without IPv6, found: {state or '<inspect failed>'}")
    options = json_or_none(inspect_text(run, ["network", "inspect", EGRESS_INSIDE], "{{json .Options}}"))
    if isinstance(options, dict) and options.get(INHIBIT_IPV4) == "true":
        report.ok(f"network {EGRESS_INSIDE} sets {INHIBIT_IPV4}=true (the bridge holds no address)")
    else:
        report.fail(f"network {EGRESS_INSIDE} does not set {INHIBIT_IPV4}=true: the bridge would hold an address "
                    "of the Docker host")
    members = (inspect_text(run, ["network", "inspect", EGRESS_INSIDE],
                            "{{range $id, $c := .Containers}}{{$c.Name}} {{end}}") or "").split()
    if sorted(members) == sorted((ospd, gateway)):
        report.ok(f"2 containers on {EGRESS_INSIDE}: {ospd} and the egress gateway {gateway}")
    else:
        report.fail(f"expected exactly {ospd} and {gateway} on {EGRESS_INSIDE}, found: "
                    f"{', '.join(members) or 'none'}")

    # ospd-openvas: the inside network only, at its fixed address, IPv6 off, nothing published
    addresses = _addresses(run, ospd)
    if addresses == [f"{EGRESS_INSIDE}={GREENBONE_SCANNER_IP}"]:
        report.ok(f"{ospd} is at {GREENBONE_SCANNER_IP} on {EGRESS_INSIDE} only")
    else:
        report.fail(f"{ospd} must be at {GREENBONE_SCANNER_IP} on {EGRESS_INSIDE} only, found: "
                    f"{' '.join(addresses) or '<inspect failed>'}")
    ipv6_off_check(report, ospd, run)
    for name in (ospd, probe):
        ports = json_or_none(inspect_text(run, ["inspect", name], "{{json .NetworkSettings.Ports}}"))
        mode = inspect_text(run, ["inspect", name],
                            "{{.HostConfig.NetworkMode}} privileged={{.HostConfig.Privileged}}")
        if ports and any(ports.values() if isinstance(ports, dict) else [True]):
            report.fail(f"{name} publishes ports to the host: {ports}")
        elif mode is None or mode.startswith("host ") or mode.endswith("privileged=true"):
            report.fail(f"{name} uses unsafe settings: {mode or '<inspect failed>'}")
        else:
            report.ok(f"{name} publishes no ports and is not privileged ({mode})")

    # the gateway: its two addresses, NET_ADMIN only, IPv6 off
    addresses = _addresses(run, gateway)
    inside = f"{EGRESS_INSIDE}={EGRESS_GATEWAY_INSIDE_IP}"
    leg: Optional[str] = None
    if outside is not None:
        network, address = outside
        wanted = sorted((f"{network}={address}", inside))
        if sorted(addresses) == wanted:
            leg = network
            report.ok(f"{gateway} is at {address} on {network} and {EGRESS_GATEWAY_INSIDE_IP} on "
                      f"{EGRESS_INSIDE}")
        else:
            report.fail(f"{gateway} must be at {' and '.join(wanted)}, found: "
                        f"{' '.join(addresses) or '<inspect failed>'}")
    else:
        others = [a.partition("=") for a in addresses if a != inside]
        if inside in addresses and len(addresses) == 2 and len(others) == 1 and others[0][2] \
                and others[0][0] != EGRESS_INSIDE:
            leg = others[0][0]
            report.ok(f"{gateway} is at {EGRESS_GATEWAY_INSIDE_IP} on {EGRESS_INSIDE}; its outside leg is "
                      f"{others[0][2]} on network {leg}")
        else:
            report.fail(f"{gateway} must be at {inside} and on one other network, found: "
                        f"{' '.join(addresses) or '<inspect failed>'}")
    caps = added_capabilities(run, gateway)
    if caps == ["NET_ADMIN"]:
        report.ok(f"{gateway} adds NET_ADMIN only")
    else:
        report.fail(f"{gateway} must add NET_ADMIN only, found: {caps!r}")
    ipv6_off_check(report, gateway, run)

    # the probe: ospd-openvas's namespace, no capability
    ospd_id = inspect_text(run, ["inspect", ospd], "{{.Id}}")
    mode = inspect_text(run, ["inspect", probe], "{{.HostConfig.NetworkMode}}")
    if ospd_id and mode in (f"container:{ospd_id}", f"container:{ospd}"):
        report.ok(f"{probe} shares {ospd}'s network namespace")
    else:
        report.fail(f"{probe} must share {ospd}'s network namespace, found network mode {mode or '<inspect failed>'}")
    caps = added_capabilities(run, probe)
    if caps == []:
        report.ok(f"{probe} adds no capability")
    else:
        report.fail(f"{probe} must add no capability, found: {caps!r}")

    # gvmd: no network
    modes = (inspect_text(run, ["inspect", gvmd],
                          "{{.HostConfig.NetworkMode}} {{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}")
             or "").split()
    if modes and all(m == "none" for m in modes):
        report.ok(f"{gvmd} is on no network (network mode none): reached only through its socket")
    else:
        report.fail(f"{gvmd} must have network mode none and no network, found: "
                    f"{' '.join(modes) or '<inspect failed>'}")
    return leg


# ============================================================================================
# The isolation probe, run inside ospd-openvas (Python only: its image has no other tool)
# ============================================================================================
# ``python3 -I - <phase> <plan>`` with this text on stdin. It prints facts, one JSON object
# per line, and decides nothing: judge_direct and judge_forced below do. It sends packets only
# to the plan's addresses. Phases: ``direct`` (UDP and TCP to every address, then the
# structure), ``forced`` (a default route via the gateway; the control probes, the outside
# addresses again, the control probes again; the route removed), ``routes`` (reads the routes;
# no packet).

PROBE_SOURCE = r'''
import errno, json, socket, struct, sys, time

SOL_IP, IP_RECVERR, MSG_ERRQUEUE = 0, 11, 0x2000
AF_INET, RTM_NEWROUTE, RTM_DELROUTE, NLMSG_ERROR, RTA_OIF, RTA_GATEWAY = 2, 24, 25, 2, 4, 5
NLM_F_REQUEST, NLM_F_ACK, NLM_F_EXCL, NLM_F_CREATE = 0x1, 0x4, 0x200, 0x400


def say(kind, **facts):
    print(json.dumps(dict(facts, kind=kind), sort_keys=True), flush=True)


def name_of(exc):
    code = getattr(exc, "errno", None)
    return errno.errorcode.get(code, str(code)) if code is not None else type(exc).__name__


def queued_error(s):
    """The first entry of the socket's error queue: (origin, type, code, offender), or None."""
    try:
        _data, ancillary, _flags, _address = s.recvmsg(512, 512, MSG_ERRQUEUE | socket.MSG_DONTWAIT)
    except OSError:
        return None
    for level, kind, data in ancillary:
        if level == SOL_IP and kind == IP_RECVERR and len(data) >= 16:
            _errno, origin, icmp_type, icmp_code = struct.unpack_from("=IBBB", data, 0)
            offender = ""
            if len(data) >= 24 and struct.unpack_from("=H", data, 16)[0] == AF_INET:
                offender = socket.inet_ntoa(data[20:24])
            return origin, icmp_type, icmp_code, offender
    return None


def udp(address, port, timeout):
    """One datagram on a connected socket with IP_RECVERR: what came back, and from whom."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(SOL_IP, IP_RECVERR, 1)
        try:
            s.connect((address, port))
            s.send(b"OP-06D isolation probe")
        except OSError as exc:
            return {"result": "local", "errno": name_of(exc)}
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            found = queued_error(s)
            if found:
                origin, icmp_type, icmp_code, offender = found
                return {"result": "icmp" if origin == 2 else "local", "origin": origin, "type": icmp_type,
                        "code": icmp_code, "offender": offender}
            try:
                s.recv(512, socket.MSG_DONTWAIT)
                return {"result": "answered"}
            except OSError:
                pass
            time.sleep(0.02)
    return {"result": "timeout"}


def tcp(address, port, timeout):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            s.connect((address, port))
            return {"result": "open"}
        except ConnectionRefusedError:
            return {"result": "refused"}
        except socket.timeout:
            return {"result": "timeout"}
        except OSError as exc:
            if exc.errno == errno.ETIMEDOUT:
                return {"result": "timeout"}
            return {"result": "error", "errno": name_of(exc)}


def try_address(phase, address, plan):
    say("udp", phase=phase, address=address, **udp(address, plan["udp_port"], plan["timeout"]))
    say("tcp", phase=phase, address=address, **tcp(address, plan["tcp_port"], plan["timeout"]))


def read(path):
    try:
        with open(path, encoding="ascii", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def dotted(hexed):
    return socket.inet_ntoa(struct.pack("<I", int(hexed, 16)))


def routes():
    """Every IPv4 route as [interface, destination, gateway, mask], or None when unreadable."""
    text = read("/proc/net/route")
    if text is None:
        return None
    rows = [ln.split() for ln in text.splitlines()[1:]]
    return [[r[0], dotted(r[1]), dotted(r[2]), dotted(r[7])] for r in rows if len(r) >= 8]


def interfaces():
    names = [ln.split(":", 1)[0].strip() for ln in (read("/proc/net/dev") or "").splitlines()[2:]]
    return [n for n in names if n and n != "lo"]


def own_address(gateway):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect((gateway, 9))  # UDP: no packet is sent
            return s.getsockname()[0]
        except OSError:
            return ""


def neighbours():
    rows = [ln.split() for ln in (read("/proc/net/arp") or "").splitlines()[1:]]
    return {r[0]: r[3] for r in rows if len(r) >= 4 and r[2] != "0x0"}


def structure(gateway):
    v6 = [ln.split()[0] + " " + ln.split()[5] for ln in (read("/proc/net/if_inet6") or "").splitlines()
          if len(ln.split()) >= 6 and ln.split()[5] != "lo"]
    say("structure", interfaces=interfaces(), address=own_address(gateway), routes=routes(),
        ipv6_disabled=(read("/proc/sys/net/ipv6/conf/all/disable_ipv6") or "").strip(), ipv6_addresses=v6)


def change_default_route(kind, gateway, ifname):
    """ip route add (RTM_NEWROUTE) or del (RTM_DELROUTE) default via <gateway> dev <ifname>, over rtnetlink."""
    if kind == RTM_NEWROUTE:
        head = struct.pack("=BBBBBBBBI", AF_INET, 0, 0, 0, 254, 3, 0, 1, 0)
        flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL
    else:
        head = struct.pack("=BBBBBBBBI", AF_INET, 0, 0, 0, 254, 0, 255, 0, 0)
        flags = NLM_F_REQUEST | NLM_F_ACK
    body = head + struct.pack("=HH", 8, RTA_GATEWAY) + socket.inet_aton(gateway)
    body += struct.pack("=HHI", 8, RTA_OIF, socket.if_nametoindex(ifname))
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as link:
        link.settimeout(5.0)
        link.bind((0, 0))
        link.send(struct.pack("=IHHII", 16 + len(body), kind, flags, 1, 0) + body)
        data = link.recv(65536)
    if len(data) < 20 or struct.unpack_from("=IHHII", data, 0)[1] != NLMSG_ERROR:
        raise OSError(errno.EIO, "unexpected netlink answer")
    error = struct.unpack_from("=i", data, 16)[0]
    if error:
        raise OSError(-error, "netlink: " + errno.errorcode.get(-error, str(-error)))


def controls(phase, plan):
    for address in (plan["gateway"], plan["stand_ins"][0]):
        try_address(phase, address, plan)


def forced(plan):
    gateway, names = plan["gateway"], interfaces()
    if len(names) != 1:
        say("route", step="not_added", error="expected one interface, found %d" % len(names))
        return
    say("route", step="adding")
    try:
        change_default_route(RTM_NEWROUTE, gateway, names[0])
        say("route", step="added", interface=names[0])
        controls("forced_before", plan)
        for address in plan["outside"]:
            try_address("forced", address, plan)
        controls("forced_after", plan)
        say("neighbours", entries=neighbours())
        say("route", step="still_there", present=any(r[1] == "0.0.0.0" and r[2] == gateway for r in routes() or []))
    except Exception as exc:
        say("error", text="%s: %s" % (type(exc).__name__, exc))
    finally:
        removed = ""
        try:
            change_default_route(RTM_DELROUTE, gateway, names[0])
        except OSError as exc:
            removed = "%s" % exc
        say("route", step="after", routes=routes(), remove_error=removed)


def main(argv):
    phase, plan = argv[0], json.loads(argv[1])
    if phase == "direct":
        for address in [plan["gateway"]] + plan["stand_ins"] + plan["outside"]:
            try_address("direct", address, plan)
        say("neighbours", entries=neighbours())
        structure(plan["gateway"])
    elif phase == "forced":
        forced(plan)
    elif phase == "routes":
        say("route", step="after", routes=routes(), remove_error="")
    say("done")


if __name__ == "__main__":
    main(sys.argv[1:])
'''

EMPTY_MAC = "00:00:00:00:00:00"


class Findings:
    """Collects what checks saw. ``verdict()``: FAIL outranks INCONCLUSIVE outranks PASS.
    ``ok`` and ``fail`` make it a report for the shared layout checks."""

    def __init__(self) -> None:
        self.lines: List[str] = []
        self.failed: List[str] = []
        self.unclear: List[str] = []

    def ok(self, message: str) -> None:
        self.lines.append(message)

    def fail(self, message: str) -> None:
        self.failed.append(message)

    def unsure(self, message: str) -> None:
        self.unclear.append(message)

    def add(self, other: "Findings") -> None:
        self.lines += other.lines
        self.failed += other.failed
        self.unclear += other.unclear

    @property
    def verdict(self) -> str:
        return FAIL if self.failed else INCONCLUSIVE if self.unclear else PASS

    def detail(self) -> List[str]:
        return [*self.lines, *(f"FAIL: {m}" for m in self.failed), *(f"INCONCLUSIVE: {m}" for m in self.unclear)]


def _fact(facts: Sequence[Mapping[str, Any]], kind: str, **match: Any) -> Dict[str, Any]:
    for f in facts:
        if f.get("kind") == kind and all(f.get(k) == v for k, v in match.items()):
            return dict(f)
    return {}


def _judge_rejected(out: Findings, facts: Sequence[Mapping[str, Any]], phase: str, address: str,
                    macs: Mapping[str, Any]) -> None:
    """``address`` was rejected by the gateway itself: over UDP, ICMP
    administratively prohibited (type 3 code 13) from its inside address. For
    a stand-in the kernel answers from the stand-in's own address, which
    counts only when it has the gateway's MAC. TCP must not contradict it: an
    errno alone cannot say who answered."""
    gateway = PROBE_PLAN["gateway"]
    where = address + {"forced": " (default route via the gateway)",
                       "forced_before": " (control probe, before the documentation addresses)",
                       "forced_after": " (control probe, after the documentation addresses)"}.get(phase, "")
    u, t = _fact(facts, "udp", phase=phase, address=address), _fact(facts, "tcp", phase=phase, address=address)
    result, offender = u.get("result"), u.get("offender")
    good = False
    if result == "answered":
        out.fail(f"UDP {where}: something answered; it must be rejected by the gateway")
    elif result == "icmp" and u.get("type") == 3 and u.get("code") == 3:
        out.fail(f"UDP {where}: refused (port unreachable, from {offender}): something answered")
    elif result == "icmp" and u.get("type") == 3 and u.get("code") == 13:
        own = address in PROBE_PLAN["stand_ins"] and offender == address
        if offender == gateway:
            good = True
        elif own and macs.get(address) and macs.get(address) != EMPTY_MAC and macs.get(address) == macs.get(gateway):
            good = True
        else:
            out.unsure(f"UDP {where}: rejected by {offender or 'an unknown address'}, not shown to be the gateway "
                       f"({gateway})")
    elif result == "icmp":
        out.unsure(f"UDP {where}: ICMP type {u.get('type')} code {u.get('code')} from {offender}, not the "
                   "gateway's rejection (type 3 code 13)")
    elif result == "timeout":
        out.unsure(f"UDP {where}: no answer; the gateway rejects what it sees, so nothing shows it is there")
    else:
        out.unsure(f"UDP {where}: not tested ({u.get('errno') or result or 'no result'})")
    result = t.get("result")
    if result in ("open", "refused"):
        out.fail(f"TCP {where}: {result}: something answered; it must be rejected by the gateway")
    elif result == "error" and t.get("errno") == "EHOSTUNREACH":
        if good:
            by = f"{offender}, the gateway's MAC" if offender != gateway else gateway
            out.ok(f"{where}: rejected by the gateway (ICMP type 3 code 13 from {by}); TCP blocked")
    else:
        out.unsure(f"TCP {where}: {result or 'no result'}{' ' + str(t['errno']) if t.get('errno') else ''}, not the "
                   "gateway's rejection")


def _judge_unrouted(out: Findings, facts: Sequence[Mapping[str, Any]], address: str) -> None:
    """Without a default route, the kernel itself has no way to ``address``."""
    for proto, wanted in (("udp", "local"), ("tcp", "error")):
        f = _fact(facts, proto, phase="direct", address=address)
        result, code = f.get("result"), f.get("errno")
        reached = result in ("answered", "open", "refused") or (result == "icmp" and f.get("code") == 3)
        if reached:
            out.fail(f"{proto.upper()} {address}: {result}: something outside the inside network answered")
        elif result == wanted and code == "ENETUNREACH":
            out.ok(f"{proto.upper()} {address}: network unreachable (no route), as expected")
        else:
            out.unsure(f"{proto.upper()} {address}: {result or 'no result'}{' ' + str(code) if code else ''}, "
                       "expected a local network unreachable")


def _way_out(routes: Sequence[Sequence[Any]]) -> List[str]:
    """The routes that lead anywhere but the attached network: a default route, or one via a gateway."""
    return [f"{r[1]}/{r[3]} via {r[2]}" for r in routes if r[1] == "0.0.0.0" or r[2] != "0.0.0.0"]


def judge_direct(facts: Sequence[Mapping[str, Any]]) -> Findings:
    """The verdict on the ``direct`` phase: the probes, then the structure."""
    out = Findings()
    entries = _fact(facts, "neighbours").get("entries")
    macs = entries if isinstance(entries, dict) else {}
    for address in [PROBE_PLAN["gateway"], *PROBE_PLAN["stand_ins"]]:
        _judge_rejected(out, facts, "direct", address, macs)
    for address in PROBE_PLAN["outside"]:
        _judge_unrouted(out, facts, address)
    s = _fact(facts, "structure")
    if not s:
        out.unsure("the structure of ospd-openvas's network namespace was not read")
        return out
    names = s.get("interfaces") or []
    if len(names) == 1:
        out.ok(f"one network interface ({names[0]})")
    else:
        out.fail(f"expected one network interface, found {len(names)}: {', '.join(map(str, names)) or 'none'}")
    if s.get("address") == GREENBONE_SCANNER_IP:
        out.ok(f"its address is {GREENBONE_SCANNER_IP}")
    else:
        out.fail(f"its address is {s.get('address') or 'unknown'}, expected {GREENBONE_SCANNER_IP}")
    routes = s.get("routes")
    if routes is None:
        out.unsure("its routes cannot be read")
    elif _way_out(routes):
        out.fail(f"it has a route out: {', '.join(_way_out(routes))}")
    else:
        out.ok("no default route")
    if s.get("ipv6_disabled") == "1" and not s.get("ipv6_addresses"):
        out.ok("IPv6 is off")
    else:
        out.fail(f"IPv6 is not off (disable_ipv6={s.get('ipv6_disabled')!r}, addresses: "
                 f"{', '.join(s.get('ipv6_addresses') or []) or 'none'})")
    return out


def counter_reading(status: Mapping[str, Any]) -> Dict[str, Any]:
    """The gateway's counters and ruleset generation from its status, or ``{"error": why}``."""
    if status.get("answered") is not True:
        return {"error": str(status.get("error") or "the gateway did not answer")}
    counters, generation = status.get("counters"), status.get("generation")
    if not isinstance(counters, dict):
        return {"error": str(status.get("counters_error") or "the gateway reports none")}
    if type(generation) is not int or not all(type(counters.get(k)) is int and counters[k] >= 0 for k in COUNTERS):
        return {"error": "the gateway's answer is not three counts and a ruleset generation"}
    return {"generation": generation, **{k: counters[k] for k in COUNTERS}}


def packets_left(before: Mapping[str, Any], after: Mapping[str, Any]) -> int:
    """How many packets to a documentation address the gateway counted going
    out between the readings. A new ruleset generation starts from 0."""
    if "error" in before or "error" in after:
        return 0
    return max(0, after["left"] - (before["left"] if after["generation"] == before["generation"] else 0))


def unproven(before: Mapping[str, Any], after: Mapping[str, Any], controls_rejected: bool) -> List[str]:
    """Why a timeout does not show that the packets were blocked; empty when it does."""
    why = [] if controls_rejected else ["a control probe was not rejected by the gateway"]
    errors = [f"{when} the probes: {r['error']}" for when, r in (("before", before), ("after", after)) if "error" in r]
    if errors:
        return [*why, f"the gateway's packet counters are unavailable ({'; '.join(errors)})"]
    if before["generation"] != after["generation"]:
        return [*why, "the gateway's ruleset was applied again while the probes ran, which resets its counters"]
    if after["control"] - before["control"] < CONTROL_PROBES:
        why.append(f"the gateway counted {after['control'] - before['control']} of {CONTROL_PROBES} control probes")
    for name, says in (("arrived", "from ospd-openvas"), ("left", "going out")):
        if after[name] != before[name]:
            why.append(f"the gateway's count of packets to documentation addresses {says} changed "
                       f"({before[name]} to {after[name]})")
    return why


def judge_forced(facts: Sequence[Mapping[str, Any]], before: Mapping[str, Any],
                 after_counters: Mapping[str, Any]) -> Tuple[Findings, Dict[str, Any]]:
    """The verdict on the ``forced`` phase, and per documentation address how
    it was blocked. ``before`` and ``after_counters`` are the gateway's
    counters around it (``counter_reading``). An address is blocked when the
    gateway itself rejected it, or when both probes timed out and the counters
    prove that the gateway saw nothing of it and sent nothing on. A route not
    shown to be removed, or a packet that left, is a FAIL."""
    out = Findings()
    blocked: Dict[str, Any] = {}
    left = packets_left(before, after_counters)
    if left:
        out.fail(f"the egress gateway sent {left} packet(s) to a documentation address out of its outside network")
    _judge_forced(out, blocked, facts, before, after_counters)
    return out, blocked


def _judge_forced(out: Findings, blocked: Dict[str, Any], facts: Sequence[Mapping[str, Any]],
                  before: Mapping[str, Any], after_counters: Mapping[str, Any]) -> None:
    steps = {f.get("step"): f for f in facts if f.get("kind") == "route"}
    error = _fact(facts, "error").get("text")
    if "adding" not in steps:
        out.unsure(f"the forced default route was not tested ({steps.get('not_added', {}).get('error') or error or 'no result'})")
        return
    after = steps.get("after")
    if after is None:
        out.unsure("the probe ended before it reported the routes")
    elif after.get("routes") is None or _way_out(after["routes"]):
        found = "the routes cannot be read" if after.get("routes") is None else ", ".join(_way_out(after["routes"]))
        out.fail(f"the forced default route is not removed ({found}"
                 + (f"; {after.get('remove_error')}" if after.get("remove_error") else "") + ")")
    if error:
        out.unsure(f"the forced-route probes stopped: {error}")
    if "added" not in steps:
        out.unsure("the default route via the gateway could not be added, so it was not tested")
        return
    if not steps.get("still_there", {}).get("present"):
        out.unsure("the forced default route was not in place while the probes ran")
    entries = _fact(facts, "neighbours").get("entries")
    controls = Findings()
    for phase in CONTROL_PHASES:
        for address in CONTROL_ADDRESSES:
            _judge_rejected(controls, facts, phase, address, entries if isinstance(entries, dict) else {})
    out.add(controls)
    why = unproven(before, after_counters, controls.verdict == PASS)
    for address in PROBE_PLAN["outside"]:
        found = Findings()
        if all(_fact(facts, p, phase="forced", address=address).get("result") == "timeout" for p in ("udp", "tcp")):
            result = UNPROVEN if why else BEFORE_GATEWAY
            if why:
                found.unsure(f"{address} (default route via the gateway): UDP and TCP got no answer, and that does "
                             f"not show it was blocked: {'; '.join(why)}")
            else:
                found.ok(f"{address} (default route via the gateway): {HOW[BEFORE_GATEWAY]}; UDP and TCP timed out")
        else:
            _judge_rejected(found, facts, "forced", address, {})
            result = {PASS: BY_GATEWAY, FAIL: ANSWERED}.get(found.verdict, UNPROVEN)
        out.add(found)
        blocked[address] = {"result": result, "how": HOW[result]}
    if after is not None and not any("not removed" in m for m in out.failed):
        out.ok("the forced default route is removed")


# ============================================================================================
# Verdicts, events, records: the host side of op06d.launch
# ============================================================================================

@dataclass(frozen=True)
class Verdict:
    verdict: str
    detail: Tuple[str, ...] = ()
    next: Tuple[str, ...] = ()
    data: Mapping[str, Any] = field(default_factory=dict)


def passed(*detail: str, **data: Any) -> Verdict:
    return Verdict(PASS, tuple(detail), (), data)


def failed(detail: Sequence[str], next: Sequence[str] = (), **data: Any) -> Verdict:
    return Verdict(FAIL, tuple(detail), tuple(next), data)


def unclear(detail: Sequence[str], next: Sequence[str] = (), **data: Any) -> Verdict:
    return Verdict(INCONCLUSIVE, tuple(detail), tuple(next), data)


class Stop(Exception):
    """Ends the check that raises it with ``verdict``."""

    def __init__(self, verdict: Verdict) -> None:
        super().__init__("; ".join(verdict.detail))
        self.verdict = verdict


class NotStarted(Exception):
    """Bad arguments or unusable input before the first check: exit 3."""


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    run: Callable[[], Verdict]
    applies: Optional[Callable[[], Optional[str]]] = None


@dataclass(frozen=True)
class Outcome:
    verdict: str
    exit_code: int
    stopped_at: Optional[str]
    events: Tuple[Dict[str, Any], ...]
    started_at: str
    ended_at: str


def now_text() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def parse_time(value: Any) -> Optional[datetime]:
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


_ESCAPES = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b.")


def clean_text(value: Any, limit: int = 2000) -> str:
    """One printable line, at most ``limit`` characters."""
    text = _ESCAPES.sub("", str(value))
    text = "".join(" " if c in "\t\r\n\u2028\u2029" else c for c in text
                   if c in "\t\r\n" or unicodedata.category(c)[0] != "C")
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= limit else text[:limit - 3] + "..."


def clean(value: Any, hide: Sequence[str] = (), depth: int = 0) -> Any:
    """A copy of ``value`` with every string on one printable line and every ``hide`` text replaced."""
    if isinstance(value, str):
        for secret in hide:
            value = value.replace(secret, "[REDACTED]")
        return clean_text(value)
    if depth > 32:
        return None
    if isinstance(value, Mapping):
        return {clean(str(k), hide, depth + 1): clean(v, hide, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [clean(v, hide, depth + 1) for v in value]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return clean(str(value), hide, depth)


def crash(exc: BaseException) -> Verdict:
    frames = traceback.extract_tb(exc.__traceback__)
    at = f" (at line {frames[-1].lineno})" if frames else ""
    return unclear([f"the check stopped with an unexpected error: {type(exc).__name__}: {exc}{at}"],
                   ["this is an error in the check itself, not a finding about the run: report it, and do not "
                    "treat the check as passed"], error=type(exc).__name__)


def save_record(folder: Path, kind: str, engagement: Optional[str], body: Mapping[str, Any], at: str) -> Path:
    """A new JSON file ``<folder>/<engagement>.<kind>.<time>.json``; never overwrites one."""
    stamp = re.sub(r"[-:.]", "", at)
    base = f"{engagement + '.' if engagement else ''}{kind}.{stamp}"
    data = (json.dumps(body, indent=2, sort_keys=True) + "\n").encode("ascii")
    for n in range(1000):
        path = folder / (f"{base}.json" if n == 0 else f"{base}_{n:03d}.json")
        try:
            with open(path, "xb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
        except FileExistsError:
            continue
        return path
    raise FileExistsError(f"no free record name for {base} in {folder}")


def text_printer(write: Callable[[str], None]) -> Callable[[Dict[str, Any], bool], None]:
    """Events as text lines. Relayed op06d events are indented under the launcher's check."""

    def show(event: Dict[str, Any], relayed: bool) -> None:
        kind = event.get("event")
        pad = "    " if relayed else ""
        where = f"{pad}[{event.get('n')}/{event.get('total')}] {event.get('id')}"
        lines: List[str] = []
        if kind == "sequence_started":
            n = len(event.get("checks") or [])
            lines.append(f"{pad}{event.get('sequence')}: {n} checks, in order; the first that is not PASS stops "
                         "the sequence")
        elif kind == "started":
            lines.append(f"{where}: {event.get('title')}")
        elif kind == "verdict":
            lines.append(f"{pad}  {event.get('verdict')}")
            lines += [f"{pad}  {ln}" for ln in event.get("detail") or []]
            lines += [f"{pad}  next: {ln}" for ln in event.get("next") or []]
        elif kind == "not_applicable":
            lines.append(f"{where}: not applicable: {event.get('why')}")
        elif kind == "not_run":
            lines.append(f"{where}: not run")
        elif kind == "sequence_ended":
            at = f" at {event.get('stopped_at')}" if event.get("stopped_at") else ""
            lines.append(f"{pad}result: {event.get('verdict')}{at} (exit {event.get('exit_code')})")
        elif kind == "record_saved":
            lines.append(f"{pad}record: {event.get('path')}")
        elif kind == "record_not_saved":
            lines.append(f"{pad}no record was saved: {event.get('why')}")
        elif kind == "run_started":
            lines.append("op06d run starts now, attached to this terminal; it asks EXIT / RUN NOW")
        elif kind == "run_ended":
            lines.append(f"op06d run ended: {event.get('outcome')} (exit {event.get('exit_code')})")
            if event.get("outcome") == OUTCOME_EXITED:
                lines.append("EXIT at the run brief: nothing was run, and postflight is not needed")
        for ln in lines:
            write(ln)

    return show


# ============================================================================================
# The host: processes and the terminal (tests replace this object)
# ============================================================================================

class Host:
    """Everything the launcher does outside its own memory and the output folder."""

    platform = sys.platform

    def run(self, argv: Sequence[str], timeout: float, stdin: Optional[str] = None) -> Completed:
        """Run a command to its end. A missing program or a timeout is a failed process (exit -1)."""
        argv = list(argv)
        exe = shutil.which(argv[0])
        if exe is None:
            return Completed(argv, -1, "", f"{argv[0]}: not found on PATH")
        feed = {"input": stdin.encode("ascii")} if stdin is not None else {"stdin": subprocess.DEVNULL}
        try:
            done = subprocess.run([exe, *argv[1:]], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
                                  check=False, **feed)
        except subprocess.TimeoutExpired as exc:
            return Completed(argv, -1, (exc.stdout or b"").decode("utf-8", "replace"),
                                               f"timed out after {timeout:.0f}s")
        except OSError as exc:
            return Completed(argv, -1, "", str(exc))
        return Completed(argv, done.returncode, done.stdout.decode("utf-8", "replace"),
                                           done.stderr.decode("utf-8", "replace"))

    def stream(self, argv: Sequence[str], timeout: float, on_line: Callable[[str], None]) -> Tuple[int, str]:
        """Run a command, passing each stdout line on as it comes; its exit status and stderr."""
        exe = shutil.which(argv[0])
        if exe is None:
            return -1, f"{argv[0]}: not found on PATH"
        errors: List[bytes] = []
        try:
            proc = subprocess.Popen([exe, *argv[1:]], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE)
        except OSError as exc:
            return -1, str(exc)
        late = threading.Event()
        drain = threading.Thread(target=lambda: errors.append(proc.stderr.read()), daemon=True)
        timer = threading.Timer(timeout, lambda: (late.set(), proc.kill()))
        drain.start()
        timer.start()
        try:
            for raw in proc.stdout:
                on_line(raw.decode("utf-8", "replace").rstrip("\r\n"))
            code = proc.wait()
        except BaseException:
            proc.kill()
            proc.wait()
            raise
        finally:
            timer.cancel()
            drain.join(5)
        if late.is_set():
            return -1, f"timed out after {timeout:.0f}s"
        return code, b"".join(errors).decode("utf-8", "replace")

    def attach(self, argv: Sequence[str], out: Any, forward: Callable[[str], bool]) -> int:
        """Run a command on this terminal and stay until it ends. A stop signal
        that reaches the launcher is passed on with ``forward`` (retried until
        it is delivered), never acted on: the terminal's own Ctrl+C goes to
        op06d as a key, because the docker client puts the terminal in raw mode."""
        exe = shutil.which(argv[0])
        if exe is None:
            return -1
        pending: List[str] = []
        previous = {}
        for name in ("SIGINT", "SIGTERM", "SIGHUP"):
            number = getattr(signal, name, None)
            if number is None or signal.getsignal(number) is signal.SIG_IGN:
                continue
            passed_on = "INT" if name == "SIGINT" else "TERM"
            previous[number] = signal.signal(number, lambda _n, _f, s=passed_on: pending.append(s))
        try:
            proc = subprocess.Popen([exe, *argv[1:]], stdout=out, stderr=out)
            while True:
                try:
                    return proc.wait(timeout=0.25)
                except subprocess.TimeoutExpired:
                    pass
                if pending and forward(pending[0]):
                    pending.pop(0)
        finally:
            for number, handler in previous.items():
                signal.signal(number, handler)

    def terminal(self, as_json: bool) -> Tuple[bool, Any]:
        """Whether op06d can be attached to a terminal, and the stream for its
        output: None to inherit stdout; with ``as_json`` and stdout redirected,
        the terminal itself, so stdout keeps only events."""
        try:
            if not sys.stdin.isatty():
                return False, None
            if sys.stdout.isatty():
                return True, None
            if not as_json:
                return False, None
            return True, open("CONOUT$" if os.name == "nt" else "/dev/tty", "r+b", buffering=0)
        except (OSError, ValueError, AttributeError):
            return False, None

    def user(self) -> Optional[str]:
        """``uid:gid`` for --user on Linux; None where Docker Desktop maps ownership itself."""
        return f"{os.getuid()}:{os.getgid()}" if self.platform.startswith("linux") else None

    def file_mode(self, path: Path) -> Optional[int]:
        """The file's permission bits on Linux and macOS; None on Windows."""
        return None if self.platform == "win32" else stat.S_IMODE(path.stat().st_mode)

    def bridge_filter(self) -> Optional[str]:
        """This host's net.bridge.bridge-nf-call-iptables on Linux; None when it cannot be read."""
        if not self.platform.startswith("linux"):
            return None
        try:
            return Path(BRIDGE_FILTER).read_text(encoding="ascii").strip()[:20] or None
        except (OSError, ValueError):
            return None

    def environ(self) -> Mapping[str, str]:
        return os.environ

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)

    def now(self) -> datetime:
        return datetime.now(timezone.utc)


# ============================================================================================
# Arguments
# ============================================================================================

@dataclass
class Config:
    stage: str
    engagement: Path
    out: Path
    image: Optional[str] = None
    gmp_password: Optional[Path] = None
    network: Optional[str] = None
    env: Tuple[str, ...] = ()
    as_json: bool = False
    lab: bool = False
    options: Tuple[Tuple[str, Optional[str]], ...] = ()
    model_profiles: Optional[Path] = None
    planner_profile: Optional[str] = None
    planner_key: Optional[Path] = None


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> Any:
        raise NotStarted(message)


def parse_op06d_options(argv: Sequence[str], stage: str) -> Tuple[Tuple[str, Optional[str]], ...]:
    """The options after ``--`` as (name, value) pairs. Exact names only: op06d's
    parser accepts abbreviations, and one of --run-now must not get through."""
    if stage == STAGE_POSTFLIGHT:
        known: Dict[str, bool] = dict(POSTFLIGHT_ONLY_OPTIONS)
    else:
        known = {**SHARED_OPTIONS, **RUN_ONLY_OPTIONS, **PREFLIGHT_ONLY_OPTIONS}
    out: List[Tuple[str, Optional[str]]] = []
    rest = list(argv)
    while rest:
        word = rest.pop(0)
        name, eq, value = word.partition("=")
        if name in REFUSED_OPTIONS:
            raise NotStarted(f"{name} is refused after --: {REFUSED_OPTIONS[name]}")
        if name not in known:
            shown = clean_text(name, 60) if name.startswith("-") else "a word that is no option"
            raise NotStarted(f"after --: {shown}: not an option the launcher passes to op06d for {stage} "
                             "(write each option's name in full)")
        if not known[name]:
            if eq:
                raise NotStarted(f"{name} takes no value")
            out.append((name, None))
            continue
        if not eq:
            if not rest:
                raise NotStarted(f"{name} needs a value")
            value = rest.pop(0)
            if value.startswith("--"):
                raise NotStarted(f"{name} needs a value")
        if re.search(r"://[^/]*@", value):
            raise NotStarted(f"{name}: a URL with a user name or a password in it is refused; it would be recorded")
        out.append((name, value))
    return tuple(out)


def parse_args(argv: Sequence[str]) -> Config:
    argv = list(argv)
    split = argv.index("--") if "--" in argv else len(argv)
    ours, theirs = argv[:split], argv[split + 1:]
    p = _Parser(prog="op06d_launcher.py", allow_abbrev=False,
                description="Run the Docker-side checks, op06d preflight, the run and op06d postflight, and stop at "
                            "the first check that is not PASS.",
                epilog="Options after -- go to op06d (planner, template and run options). Exit 0 PASS, 1 FAIL, "
                       "2 INCONCLUSIVE, 3 could not start or EXIT at the run brief.")
    p.add_argument("--version", action="version", version=f"op06d launcher {STAMP}")
    p.add_argument("stage", choices=STAGES)
    p.add_argument("--image", help="the OP-06D image, by digest; it must already be pulled")
    p.add_argument("--engagement", required=True, help="the engagement file")
    p.add_argument("--out", required=True, help="the run's output folder; it must exist")
    p.add_argument("--gmp-password", metavar="FILE", help="the file with the GMP password, for OpenVAS")
    p.add_argument("--model-profiles", metavar="FILE", help="the model profiles file, for --planner llm")
    p.add_argument("--planner-profile", metavar="NAME", help="the profile in --model-profiles that plans the run")
    p.add_argument("--planner-key", metavar="FILE",
                   help="the file with the planner profile's key, when the profile reads it from a file")
    p.add_argument("--network", help="the Docker network of preflight and the run (default: host on Linux, "
                                     "Docker's default on Windows and macOS)")
    p.add_argument("--env", action="append", default=[], metavar="NAME",
                   help="pass this environment variable to op06d: its name only, never a value (repeatable)")
    p.add_argument("--json", action="store_true", help="one JSON object per event on stdout, and nothing else")
    p.add_argument("--lab", action="store_true",
                   help="the lab, from the repository root: lab/check_isolation.py, and op06d in the lab's scanner")
    a = p.parse_args(ours)
    for name in a.env:
        if not re.match(r"[A-Za-z_][A-Za-z0-9_]*\Z", name):
            raise NotStarted("--env takes the name of an environment variable only, never a value")
    if a.lab:
        for flag, value in (("--image", a.image), ("--gmp-password", a.gmp_password), ("--network", a.network),
                            ("--planner-key", a.planner_key)):
            if value is not None:
                raise NotStarted(f"{flag} does not apply with --lab: the lab's scanner container has its own")
    else:
        if not a.image:
            raise NotStarted("--image is required (or --lab)")
        if a.image.startswith("-") or not re.match(r"[A-Za-z0-9][A-Za-z0-9._:/@-]*\Z", a.image):
            raise NotStarted("--image is not an image reference")
        if a.network is not None and not re.match(r"[A-Za-z0-9][A-Za-z0-9_.:-]*\Z", a.network):
            raise NotStarted("--network is not a network name")
    options = parse_op06d_options(theirs, a.stage)
    if (a.model_profiles is None) != (a.planner_profile is None):
        raise NotStarted("--model-profiles and --planner-profile go together")
    if a.planner_profile is not None:
        if not re.match(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z", a.planner_profile):
            raise NotStarted("--planner-profile is not a profile name")
        if a.stage != STAGE_POSTFLIGHT and [v for n, v in options if n == "--planner"][-1:] != ["llm"]:
            raise NotStarted("--planner-profile needs --planner llm after --")
    elif a.planner_key is not None:
        raise NotStarted("--planner-key needs --model-profiles and --planner-profile")
    return Config(stage=a.stage, engagement=Path(a.engagement), out=Path(a.out), image=a.image,
                  gmp_password=Path(a.gmp_password) if a.gmp_password else None, network=a.network,
                  env=tuple(dict.fromkeys(a.env)), as_json=a.json, lab=a.lab,
                  options=options, model_profiles=Path(a.model_profiles) if a.model_profiles else None,
                  planner_profile=a.planner_profile, planner_key=Path(a.planner_key) if a.planner_key else None)


def mount_arg(kind: str, source: str, target: str, readonly: bool) -> List[str]:
    """``--mount`` with its fields quoted as docker reads them (CSV). Unlike -v, a missing bind source is an error."""
    row = io.StringIO()
    fields = [f"type={kind}", f"source={source}", f"target={target}"] + (["readonly"] if readonly else [])
    csv.writer(row, lineterminator="").writerow(fields)
    return ["--mount", row.getvalue()]


# ============================================================================================
# The launcher
# ============================================================================================

class Launcher:
    def __init__(self, config: Config, host: Host, emit: Callable[[Dict[str, Any], bool], None],
                 stamp: str = STAMP) -> None:
        self.c, self.host, self._emit, self.stamp = config, host, emit, stamp
        self.launch_dir = config.out / LAUNCH_DIR
        env = host.environ()
        self.hide = [env[n] for n in config.env if len(env.get(n, "")) >= 6]
        self.events: List[Dict[str, Any]] = []
        self.engagement_sha: Optional[str] = None
        self.profiles_sha: Optional[str] = None
        self.image: Optional[Dict[str, str]] = None
        self.info: Dict[str, Any] = {}
        self.run_clock: Optional[str] = None  # the container's time just before the run
        self.run_outcome: Optional[str] = None
        self.run_exit: Optional[int] = None
        self._terminal: Any = None
        self._mounts: List[str] = []

    # --- events ----------------------------------------------------------------------------

    def emit(self, stage: str, event: str, **values: Any) -> None:
        sent = clean({"event": event, "at": now_text(), "stage": stage, **values}, self.hide)
        self.events.append(sent)
        self._emit(sent, False)

    def sequence(self, stage: str, checks: Sequence[Check]) -> Outcome:
        """``op06d.launch.run_sequence`` on the host: same events, verdicts and exit codes."""
        self.events = []
        name, total = f"launcher {stage}", len(checks)
        started_at = now_text()

        def send(event: str, **values: Any) -> None:
            self.emit(stage, event, **values)

        send("sequence_started", sequence=name,
             checks=[{"n": n, "id": c.id, "title": c.title} for n, c in enumerate(checks, start=1)],
             context=self.context())
        verdict, stopped_at = PASS, None
        for n, check in enumerate(checks, start=1):
            where = {"n": n, "total": total, "id": check.id, "title": check.title}
            if stopped_at is not None:
                send("not_run", why=f"the sequence stopped at {stopped_at}", **where)
                continue
            started = False
            try:
                reason = check.applies() if check.applies is not None else None
                if reason:
                    send("not_applicable", why=reason, **where)
                    continue
                send("started", **where)
                started = True
                result = check.run()
                if not isinstance(result, Verdict) or result.verdict not in EXIT_CODES:
                    raise TypeError("the check returned no verdict")
            except Stop as exc:
                result = exc.verdict
            except KeyboardInterrupt:
                nxt = ["run this stage again"]
                if check.id == "isolation":
                    nxt = [f"the isolation probe may have been stopped with a forced route in place: {RESTART_OSPD}"]
                result = unclear(["interrupted (Ctrl+C) before the check ended"], nxt)
            except Exception as exc:  # an error in a check is never a PASS
                result = crash(exc)
            if not started:
                send("started", **where)
            send("verdict", verdict=result.verdict, detail=list(result.detail), next=list(result.next),
                 data=dict(result.data), **where)
            if result.verdict != PASS:
                verdict, stopped_at = result.verdict, check.id
        send("sequence_ended", sequence=name, verdict=verdict, exit_code=EXIT_CODES[verdict], stopped_at=stopped_at)
        return Outcome(verdict, EXIT_CODES[verdict], stopped_at, tuple(self.events), started_at, now_text())

    def context(self) -> Dict[str, Any]:
        return {"engagement_file": str(self.c.engagement), "out": str(self.c.out), "launcher": self.stamp,
                "mode": "lab" if self.c.lab else "engagement", "options": self.options_record()}

    def options_record(self) -> List[List[Optional[str]]]:
        return [[n, v] for n, v in self.c.options]

    def settings_record(self) -> Dict[str, Any]:
        """The container settings the run must share with the check."""
        password = str(self.c.gmp_password.resolve()) if self.c.gmp_password else None
        settings = {"mode": "lab" if self.c.lab else "engagement", "network": self.network(), "user": self.host.user(),
                    "env_names": sorted(self.c.env), "gmp_password_file": password}
        if self.c.model_profiles is not None:
            settings.update(
                model_profiles_file=str(self.c.model_profiles.resolve()), model_profiles_sha256=self.profiles_sha,
                planner_profile=self.c.planner_profile,
                planner_key_file=str(self.c.planner_key.resolve()) if self.c.planner_key else None)
        return settings

    def record(self, stage: str, outcome: Outcome, verdict: str, exit_code: int, **more: Any) -> Optional[Path]:
        body = {
            "command": f"op06d launcher {stage}", "stage": stage, "launcher": self.stamp,
            "engagement": self.info.get("engagement"),
            "engagement_file": {"path": str(self.c.engagement), "sha256": self.engagement_sha},
            "image": self.image, "options": self.options_record(), "container": self.settings_record(),
            "out": str(self.c.out), "started_at": outcome.started_at, "ended_at": now_text(),
            "verdict": verdict, "exit_code": exit_code, "stopped_at": outcome.stopped_at,
            "events": list(self.events), **more,
        }
        try:
            path = save_record(self.launch_dir, f"launcher-{stage}", self.info.get("engagement"),
                               clean(body, self.hide), outcome.started_at)
        except OSError as exc:
            self.emit(stage, "record_not_saved", why=f"{type(exc).__name__}: {exc}")
            return None
        self.emit(stage, "record_saved", path=str(path))
        return path

    # --- op06d in a container ----------------------------------------------------------------

    def network(self) -> Optional[str]:
        if self.c.lab:
            return None
        return self.c.network or ("host" if self.host.platform.startswith("linux") else None)

    def engagement_arg(self) -> str:
        return self._inside(self.c.engagement) if self.c.lab else ENGAGEMENT_ARG

    def out_arg(self) -> str:
        return self._inside(self.c.out) if self.c.lab else OUT_INSIDE

    @staticmethod
    def _inside(path: Path) -> str:
        """A host path under lab/captures as the lab's scanner sees it."""
        try:
            rest = path.resolve().relative_to(Path(LAB_CAPTURES).resolve())
        except ValueError:
            raise NotStarted(f"with --lab, {path} must be under {LAB_CAPTURES} (the scanner sees only that "
                             "folder)") from None
        return posixpath.join(LAB_CAPTURES_INSIDE, *rest.parts)

    def op06d(self, args: Sequence[str], *, network: Optional[str] = "none", mounts: Sequence[str] = (),
              env: Sequence[str] = (), tty: bool = False, raw: bool = False, name: Optional[str] = None) -> List[str]:
        """The argument list that runs ``op06d <args>``. Never pulls: the image is named by its id."""
        names = [w for n in env for w in ("-e", n)]
        if self.c.lab:
            return ["docker", "compose", "-p", LAB_PROJECT, "-f", LAB_COMPOSE, "exec", *([] if tty else ["-T"]),
                    *names, LAB_SCANNER, "op06d", *args]
        assert self.image is not None
        user = self.host.user()
        return ["docker", "run", "--rm", "--pull", "never", *(["-i", "-t"] if tty else []),
                *(["--name", name] if name else []), *(["--network", network] if network else []),
                *(["--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN"] if raw else []),
                *(["--user", user] if user else []), *names, *mounts, self.image["id"], *args]

    def base_mounts(self) -> List[str]:
        return [] if self.c.lab else mount_arg("bind", str(self.c.engagement.resolve()), ENGAGEMENT_INSIDE, True)

    def profile_args(self) -> List[str]:
        if self.c.model_profiles is None:
            return []
        inside = self._inside(self.c.model_profiles) if self.c.lab else PROFILES_ARG
        return [f"--model-profiles={inside}", f"--planner-profile={self.c.planner_profile}"]

    def profile_mount(self) -> List[str]:
        if self.c.lab or self.c.model_profiles is None:
            return []
        return mount_arg("bind", str(self.c.model_profiles.resolve()), PROFILES_INSIDE, True)

    def planner_key_mount(self) -> List[str]:
        """The planner profile's key: nothing to mount for env: or no key, the --planner-key file for file:."""
        key = (self.info.get("planner_profile") or {}).get("key") or {}
        if self.c.lab or self.c.model_profiles is None:
            return []
        if key.get("source") == "file":
            return self.secret_mount(key, self.c.planner_key, f"planner profile {self.c.planner_profile}",
                                     "key", "--planner-key")
        if self.c.planner_key is not None:
            raise Stop(failed([f"--planner-key was given, but planner profile {self.c.planner_profile} reads no key "
                               "from a file"], ["leave --planner-key out"]))
        if key.get("source") == "env":
            return self.secret_mount(key, None, f"planner profile {self.c.planner_profile}", "key", "--planner-key")
        return []

    def openvas(self) -> Dict[str, Any]:
        info = self.info.get("openvas")
        return info if isinstance(info, dict) and info.get("enabled") else {}

    def socket_dir(self, key: str) -> str:
        """Where the volume holding socket ``key`` must be mounted, from the engagement's path."""
        path = (self.openvas().get(key) or {}).get("path")
        if not path:
            raise Stop(failed([f"tool_options.openvas sets no {key}"],
                              [f"set {key} in tool_options.openvas (docs/openvas-tool.md)"]))
        folder = posixpath.dirname(posixpath.normpath(path))
        if folder in ("", "/") or folder.split("/")[1] in ("out", "work", "usr", "bin", "lib", "opt", "etc", "proc",
                                                           "sys", "dev"):
            raise Stop(failed([f"{key} {path}: no volume can be mounted at {folder or path}"],
                              ["use a folder of its own for each socket volume, for example /run/gvmd and "
                               "/run/op06d-egress"]))
        return folder

    def openvas_mounts(self, *, gvmd: bool = True) -> List[str]:
        """gvmd's socket volume, the egress sockets' volume and the GMP password file, where the engagement
        expects them. Each must exist: docker would create a missing volume."""
        if self.c.lab or not self.openvas():
            return []
        gateway, probe = self.socket_dir("egress_gateway_socket"), self.socket_dir("egress_probe_socket")
        if gateway != probe:
            raise Stop(failed([f"egress_gateway_socket and egress_probe_socket are in two folders ({gateway}, {probe}); "
                               f"both sockets are on the volume {EGRESS_SOCKET_VOLUME}"],
                              ["name both in the folder the volume is mounted at"]))
        wanted = [(EGRESS_SOCKET_VOLUME, gateway)]
        if gvmd:
            manager = self.socket_dir("gmp_socket")
            if manager == gateway:
                raise Stop(failed([f"gmp_socket and the egress sockets are in one folder ({manager}), but they are on "
                                   "two volumes"], ["use a folder of its own for each"]))
            wanted.insert(0, (GVMD_SOCKET_VOLUME, manager))
        out: List[str] = []
        for volume, folder in wanted:
            if self.host.run(["docker", "volume", "inspect", volume, "--format", "{{.Name}}"], 60).returncode != 0:
                raise Stop(failed([f"there is no volume {volume}"], [self.stack_command()], volume=volume))
            out += mount_arg("volume", volume, folder, True)
        return out + self.password_mount()

    def password_mount(self) -> List[str]:
        return self.secret_mount(self.openvas().get("credential") or {}, self.c.gmp_password, "the engagement",
                                 "GMP password", "--gmp-password")

    def secret_mount(self, cred: Mapping[str, Any], source: Optional[Path], reader: str, what: str,
                     flag: str) -> List[str]:
        """The read-only mount of the file ``cred`` names, given with ``flag``; none for a variable passed on."""
        if cred.get("source") == "env":
            if cred.get("name") not in self.c.env:
                raise Stop(failed([f"{reader} reads the {what} from the environment variable "
                                   f"{cred.get('name')}, which is not passed to op06d"],
                                  [f"set it in this shell and add --env {cred.get('name')}"]))
            return []
        target = cred.get("path")
        if source is None:
            raise Stop(failed([f"{reader} reads the {what} from {target}, and no {what} file was given"],
                              [f"add {flag} with the file that holds it"]))
        if not source.is_file():
            raise Stop(failed([f"there is no {what} file at {source}"],
                              [f"give the file that holds the {what} with {flag}"]))
        mode = self.host.file_mode(source)
        if mode is not None and mode & 0o077:
            raise Stop(failed([f"the {what} file {source} is mode {mode:04o}; it must be 0600 (readable by its "
                               "owner only)"], [f"chmod 600 {shlex.quote(str(source))}"]))
        return mount_arg("bind", str(source.resolve()), str(target), True)

    # --- facts --------------------------------------------------------------------------------

    def stack_command(self) -> str:
        files = "-f compose.yaml -f docker/openvas-egress.yaml up -d"
        if self.c.lab:
            return "bring Greenbone up with the lab overlays (lab/README.md, OpenVAS), then run this again"
        if self.host.platform == "win32":
            return (f"$env:OP06D_IMAGE = '{self.c.image}'; docker compose -p {GREENBONE_PROJECT} {files}")
        return f"OP06D_IMAGE={self.c.image} docker compose -p {GREENBONE_PROJECT} {files}"

    def find_image(self) -> Dict[str, str]:
        """Docker answers, the image is here and its version is the launcher's. Looked up once per stage."""
        if self.image is not None:
            return self.image
        cp = self.host.run(["docker", "version", "--format", "{{.Server.Version}}"], 60)
        if cp.returncode != 0:
            raise Stop(failed([f"Docker does not answer: {(cp.stderr or cp.stdout).strip()[:300]}"],
                              ["start Docker (Docker Desktop, or on Linux: sudo systemctl start docker), then run "
                               "this again"]))
        docker = (cp.stdout or "").strip()
        if self.c.lab:
            name = running_services(LAB_PROJECT, self.host.run).get(LAB_SCANNER)
            if not name:
                raise Stop(failed(["the lab's scanner container is not running"],
                                  [f"docker compose -f {LAB_COMPOSE} up -d"]))
            ref = f"{LAB_SCANNER} ({name})"
            image_id = inspect_text(self.host.run, ["inspect", name], "{{.Image}}")
        else:
            ref = str(self.c.image)
            image_id = inspect_text(self.host.run, ["image", "inspect", ref], "{{.Id}}")
        if not image_id:
            raise Stop(failed([f"the image {ref} is not on this host"], [f"docker pull {ref}"], image=ref))
        found = {"ref": ref, "id": image_id, "docker": docker}
        self.image = found
        try:
            cp = self.host.run(self.op06d(["version"]), 120)
            match = re.match(r"op06d (\S+)", cp.stdout or "")
            if cp.returncode != 0 or not match:
                raise Stop(unclear([f"op06d version did not run in {ref} (exit {cp.returncode}): "
                                    f"{(cp.stderr or cp.stdout).strip()[:300]}"],
                                   ["check that --image is an OP-06D image"], image=ref))
            found["version"] = match.group(1)
            if found["version"] != self.stamp:
                raise Stop(failed([f"this launcher is version {self.stamp}, the image {ref} is version "
                                   f"{found['version']}"],
                                  ["use the launcher the image prints (op06d launcher), or the launcher's own image"],
                                  launcher=self.stamp, image_version=found["version"]))
        except Stop:
            self.image = None
            raise
        return found

    def ask_info(self, mounts: Sequence[str] = (), egress_status: bool = False,
                 profile: bool = False) -> Dict[str, Any]:
        """``op06d launch-info``: no network, read-only mounts."""
        args = ["launch-info", "--engagement", self.engagement_arg(), "--json",
                *(["--egress-status"] if egress_status else []), *(self.profile_args() if profile else [])]
        mounts = [*(self.profile_mount() if profile else []), *mounts]
        cp = self.host.run(self.op06d(args, mounts=[*self.base_mounts(), *mounts]), 120)
        if cp.returncode == 2 and "error:" in (cp.stderr or "") and profile and self.c.model_profiles is not None:
            raise Stop(failed([f"the engagement file {self.c.engagement} or the model profiles file "
                               f"{self.c.model_profiles} is refused: {(cp.stderr or '').strip()[:1500]}"],
                              ["fix the file it names and run this again"]))
        if cp.returncode == 2 and "error:" in (cp.stderr or ""):
            raise Stop(failed([f"the engagement file {self.c.engagement} is refused: {(cp.stderr or '').strip()[:1500]}"],
                              ["fix the engagement file and run this again"]))
        info = json_or_none(cp.stdout) if cp.returncode == 0 else None
        shape = {"engagement": str, "sha256": str, "window": dict, "openvas": dict, "scope": dict, "now": str}
        if not isinstance(info, dict) or not all(isinstance(info.get(k), t) for k, t in shape.items()):
            raise Stop(unclear([f"op06d launch-info gave no facts (exit {cp.returncode}): "
                                f"{(cp.stderr or cp.stdout or '').strip()[:300]}"],
                               ["run it by hand to see why (docs/operator-runbook.md)"]))
        if profile and self.c.model_profiles is not None and not isinstance(info.get("planner_profile"), dict):
            raise Stop(unclear(["op06d launch-info gave no facts about the planner profile"],
                               ["check that the launcher and the image are the same version"]))
        return info

    def hash_profiles(self) -> Optional[str]:
        if self.c.model_profiles is None:
            return None
        try:
            return hashlib.sha256(self.c.model_profiles.read_bytes()).hexdigest()
        except OSError as exc:
            raise Stop(failed([f"cannot read the model profiles file {self.c.model_profiles}: {exc.strerror or exc}"],
                              ["give the path of the file with --model-profiles"])) from None

    def hash_engagement(self) -> str:
        try:
            return hashlib.sha256(self.c.engagement.read_bytes()).hexdigest()
        except OSError as exc:
            raise Stop(failed([f"cannot read the engagement file {self.c.engagement}: {exc.strerror or exc}"],
                              ["give the path of the engagement file with --engagement"])) from None

    # --- the checks ---------------------------------------------------------------------------

    def check_engagement(self, need_open: bool = True) -> Verdict:
        self.engagement_sha = self.hash_engagement()
        profile = need_open  # postflight needs no model
        self.profiles_sha = self.hash_profiles() if profile else None
        image = self.find_image()
        info = self.ask_info(profile=profile)
        self.info = info
        window = info["window"]
        lines = [f"engagement: {info['engagement']} ({self.c.engagement})", f"sha256: {info['sha256']}",
                 f"window: {window.get('start')} to {window.get('end')}", f"window now: {window.get('text')}",
                 "openvas: " + ("enabled" if self.openvas() else "not enabled"),
                 f"read by op06d {image['version']} from {image['ref']}"]
        data = {"engagement": info["engagement"], "sha256": info["sha256"], "window": window,
                "openvas": bool(self.openvas()), "image": image["ref"], "image_id": image["id"]}
        if info["sha256"] != self.engagement_sha:
            return failed([*lines, f"the file on this host has another sha256: {self.engagement_sha}"],
                          ["the file changed while it was read: run this again"], **data)
        if profile and self.c.model_profiles is not None:
            if info["planner_profile"].get("sha256") != self.profiles_sha:
                return failed([*lines, f"the model profiles file {self.c.model_profiles} has another sha256 on this "
                               f"host: {self.profiles_sha}"], ["the file changed while it was read: run this again"],
                              **data)
            lines.append(f"model profiles: {self.c.model_profiles} (sha256 {self.profiles_sha})")
        if need_open and window.get("open") is not True:
            return failed(lines, ["run this inside the authorized window; a run outside it sends nothing (every "
                                  "action is denied at the gate)"], **data)
        return passed(*lines, **data)

    def check_stack(self) -> Verdict:
        image = self.find_image()
        lines = [f"Docker {image['docker']} answers", f"image: {image['ref']} ({image['id']})",
                 f"version: op06d {image['version']}, the launcher's own"]
        if not self.openvas():
            return passed(*lines, "the engagement does not enable openvas: no other container is needed")
        stack = running_services(GREENBONE_PROJECT, self.host.run)
        absent = [s for s in GREENBONE_SERVICES if s not in stack]
        if absent:
            return failed([*lines, f"not running: {', '.join(absent)} (project {GREENBONE_PROJECT})"],
                          [self.stack_command()], not_running=absent)
        lines.append(f"running: {', '.join(stack[s] for s in GREENBONE_SERVICES)}")
        for service in (EGRESS_GATEWAY, EGRESS_PROBE):
            found = inspect_text(self.host.run, ["inspect", stack[service]], "{{.Image}}")
            if found != image["id"]:
                return failed([*lines, f"{stack[service]} runs image {found or '<inspect failed>'}, not {image['id']}"],
                              ["the gateway and the probe must run the run's own image: recreate them with it",
                               self.stack_command()], container=stack[service], image_id=found)
        lines.append("the egress gateway and the egress probe run the same image")
        mounts = self.openvas_mounts()
        if not self.c.lab:
            for service, volume in ((GREENBONE_GVMD, GVMD_SOCKET_VOLUME), (EGRESS_GATEWAY, EGRESS_SOCKET_VOLUME),
                                    (EGRESS_PROBE, EGRESS_SOCKET_VOLUME)):
                held = json_or_none(inspect_text(self.host.run, ["inspect", stack[service]], "{{json .Mounts}}"))
                if volume not in [m.get("Name") for m in held or [] if isinstance(m, dict)]:
                    return failed([*lines, f"{stack[service]} does not mount the volume {volume}"],
                                  [self.stack_command()], container=stack[service], volume=volume)
            lines.append(f"socket volumes: {GVMD_SOCKET_VOLUME}, {EGRESS_SOCKET_VOLUME}")
        seen = self.ask_info(mounts)["openvas"]
        bad = Findings()
        for key in ("gmp_socket", "egress_gateway_socket", "egress_probe_socket"):
            entry = seen.get(key) or {}
            (bad.ok if entry.get("state") == "socket" else bad.fail)(
                f"{key} {entry.get('path')}: {entry.get('state')} as the op06d container sees it")
        cred = seen.get("credential") or {}
        if cred.get("source") == "env":
            bad.ok(f"GMP password: from the environment variable {cred.get('name')} (not read)")
        else:
            mode = str(cred.get("mode") or "")
            what = f"GMP password file {cred.get('path')}"
            if cred.get("state") != "file" or not cred.get("readable"):
                bad.fail(f"{what}: {cred.get('state')}, not readable by the op06d container's user")
            elif not re.match(r"[0-7]{4}\Z", mode) or int(mode, 8) & 0o077:
                bad.fail(f"{what}: mode {mode or 'unknown'} as the op06d container sees it; op06d refuses a password "
                         "file others may read")
            else:
                bad.ok(f"{what}: mode {mode}, readable by the op06d container's user (not read)")
        if bad.failed:
            return failed([*lines, *bad.detail()],
                          ["mount each where tool_options.openvas and tool_credentials.openvas name it; on Docker "
                           "Desktop a mounted file is readable by all, so use source: env:NAME there, with --env NAME"])
        return passed(*lines, *bad.detail(), containers={s: stack[s] for s in GREENBONE_SERVICES})

    def check_planner(self) -> Verdict:
        """The engagement allows the planner profile's provider, and op06d can get its key. The key is not read."""
        seen = self.info["planner_profile"]
        lines = [f"planner profile: {seen.get('name')}: {seen.get('provider')}/{seen.get('model')} (endpoint "
                 f"{seen.get('endpoint')}, format {seen.get('format')})"]
        data = {k: seen.get(k) for k in ("name", "role", "provider", "format", "model", "endpoint")}
        if seen.get("refusal"):
            return failed([*lines, str(seen["refusal"])],
                          ["choose a profile whose provider the engagement allows"], **data)
        lines.append("the engagement allows this provider"
                     + ("" if seen.get("provider") == "local" else
                        f"; findings about the client's systems will be sent to {seen.get('provider')}"))
        mounts = self.planner_key_mount()
        key = self.ask_info(mounts, profile=True)["planner_profile"].get("key") or {}
        if not key:
            lines.append("key: none")
        elif key.get("source") == "env":
            lines.append(f"key: from the environment variable {key.get('name')} (not read)")
        else:
            mode, what = str(key.get("mode") or ""), f"key file {key.get('path')}"
            if key.get("state") != "file" or not key.get("readable"):
                problem = f"{what}: {key.get('state')}, not readable by the op06d container's user"
            elif not re.match(r"[0-7]{4}\Z", mode) or int(mode, 8) & 0o077:
                problem = (f"{what}: mode {mode or 'unknown'} as the op06d container sees it; op06d refuses a key file "
                           "others may read")
            else:
                problem = ""
                lines.append(f"{what}: mode {mode}, readable by the op06d container's user (not read)")
            if problem:
                return failed([*lines, problem],
                              ["on Docker Desktop a mounted file is readable by all, so use key: env:NAME in the "
                               "profile there, with --env NAME"], **data)
        return passed(*lines, **data)

    def isolation_applies(self) -> Optional[str]:
        return None if self.c.lab or self.openvas() else "the engagement does not enable openvas"

    def check_isolation(self) -> Verdict:
        return self.lab_isolation() if self.c.lab else self.engagement_isolation()

    def lab_isolation(self) -> Verdict:
        """lab/check_isolation.py, whose verdict is kept as it is."""
        argv = [sys.executable, LAB_CHECK, *(["--greenbone"] if self.openvas() else [])]
        cp = self.host.run(argv, 1500)
        lines = [ln for ln in (cp.stdout or "").splitlines() if ln.strip()]
        data = {"exit_code": cp.returncode}
        if cp.returncode == EXIT_PASS and any(ln.startswith("RESULT: PASS") for ln in lines):
            return passed(*lines, **data)
        nxt = ["do not scan; lab/RUNBOOK.md, Step 4, explains every result"]
        if cp.returncode == EXIT_FAIL:
            return failed(lines or [(cp.stderr or "").strip()[:300]], nxt, **data)
        what = {2: "INCONCLUSIVE", 3: "NOT RUN"}.get(cp.returncode, f"exit {cp.returncode}")
        return unclear([*lines, f"{LAB_CHECK}: {what} {(cp.stderr or '').strip()[:300]}".strip()], nxt, **data)

    def gateway_status(self, before: bool) -> List[str]:
        """The gateway must answer and hold no list; ``Stop`` otherwise."""
        info = self.ask_info(self.openvas_mounts(), egress_status=True)
        status = info.get("egress_status") or {}
        when = "before the probes" if before else "after the probes"
        if status.get("answered") is not True:
            raise Stop(unclear([f"the egress gateway's status was not read {when}: "
                                f"{status.get('error') or 'no answer'}"],
                               ["check the egress gateway's container and its log, then run this again"]))
        count, held = status.get("count"), status.get("run_id")
        if not isinstance(count, int) or isinstance(count, bool):
            raise Stop(unclear([f"the egress gateway's status {when} reports no list count"],
                               ["check the egress gateway's version against this image"]))
        if count or held:
            sent = "no probe was sent" if before else "a list was loaded while the probes ran, so they prove nothing"
            raise Stop(failed([f"the egress gateway holds a list {when}: run {held or '(none named)'}, {count} "
                               f"address(es), expires {status.get('expires')}; {sent}"],
                              [f"if run {held} is still running, wait for it to end; if its process stopped without "
                               "closing it, close it from its own output folder (op06d runs --close), or wait for "
                               "the expiry"], run_id=held, count=count))
        for key, wanted in (("inside_net", EGRESS_INSIDE_NET), ("stand_ins", EGRESS_STAND_INS),
                            ("inside_address", EGRESS_GATEWAY_INSIDE_IP)):
            if status.get(key) != wanted:
                raise Stop(failed([f"the egress gateway reports {key} {status.get(key)}, expected {wanted}"],
                                  ["start the gateway as docker/openvas-egress.yaml does", self.stack_command()]))
        return [f"the egress gateway holds no list {when} (count 0, no run)"]

    def read_counters(self) -> Dict[str, Any]:
        """The gateway's packet counters (``counter_reading``). Never raises
        ``Stop``: the forced phase must still be judged, its route above all."""
        try:
            return counter_reading(self.ask_info(self.openvas_mounts(), egress_status=True).get("egress_status") or {})
        except Stop as stop:
            return {"error": str(stop)}

    def scope_overlap(self) -> List[str]:
        """The scope's literal entries (in and out) that cover the inside network or a probe address."""
        nets = [ipaddress.ip_network(EGRESS_INSIDE_NET), *(ipaddress.ip_network(a) for a in PROBE_OUTSIDE)]
        found = []
        for key in ("in_scope", "out_of_scope"):
            for entry in self.info["scope"].get(key) or []:
                net = ipaddress.ip_network(entry, strict=False)
                hit = [str(n) for n in nets if n.version == net.version and n.overlaps(net)]
                if hit:
                    found.append(f"{key} {entry} overlaps {', '.join(hit)}")
        return found

    def probe(self, ospd: str, phase: str) -> List[Dict[str, Any]]:
        """Run the probe in ospd-openvas (its source on stdin) and return its facts."""
        cp = self.host.run(["docker", "exec", "-i", "-u", "0", ospd, "python3", "-I", "-", phase,
                            json.dumps(PROBE_PLAN, sort_keys=True)], PROBE_TIMEOUT_S, PROBE_SOURCE)
        facts = [f for f in (json_or_none(ln) for ln in (cp.stdout or "").splitlines()) if isinstance(f, dict)]
        if cp.returncode != 0 or not _fact(facts, "done"):
            facts.append({"kind": "error", "text": f"the probe did not finish (exit {cp.returncode}): "
                                                   f"{(cp.stderr or '').strip()[-300:]}"})
        return facts

    def engagement_isolation(self) -> Verdict:
        # 1. how Docker is set up; no packet
        stack = running_services(GREENBONE_PROJECT, self.host.run)
        absent = [s for s in GREENBONE_SERVICES if s not in stack]
        if absent:
            return failed([f"not running: {', '.join(absent)}"], [self.stack_command()])
        layout = Findings()
        leg = egress_layout_checks(layout, stack, self.host.run)
        port_and_mode_checks(layout, stack[EGRESS_GATEWAY], self.host.run)
        if layout.failed:
            return failed([*layout.detail(), "no probe was sent"],
                          ["recreate the stack with docker/openvas-egress.yaml, unchanged but for the gateway's "
                           "outside network", self.stack_command()], outside_network=leg)
        lines = [*layout.lines, f"outside network: {leg} (OpenVAS's packets leave there)"]
        data: Dict[str, Any] = {"outside_network": leg}
        bridge = self.host.bridge_filter()
        if bridge is not None:
            data["bridge_nf_call_iptables"] = bridge
            lines.append(f"net.bridge.bridge-nf-call-iptables on this host: {bridge} (information only)")
        ospd = stack[GREENBONE_SCANNER]

        def ended(found: Findings, *nxt: str) -> Verdict:
            return Verdict(found.verdict, tuple([*lines, *found.detail()]),
                           tuple([*nxt, "do not run: OpenVAS's isolation is not shown to hold"]), data)

        def refuse(stop: Stop) -> Verdict:
            v = stop.verdict
            return Verdict(v.verdict, (*lines, *v.detail), v.next, {**data, **v.data})

        # 2. no list held; 3. the scope does not cover an address the probes use
        try:
            lines += self.gateway_status(before=True)
        except Stop as stop:
            return refuse(stop)
        overlap = self.scope_overlap()
        if overlap:
            return failed([*lines, *overlap, "no probe was sent"],
                          [f"the isolation probes use {EGRESS_INSIDE_NET} and {', '.join(PROBE_OUTSIDE)}: take these "
                           "entries out of the engagement's scope, or run without OpenVAS"], **data)
        names = int(self.info["scope"].get("in_scope_names") or 0)
        if names:
            lines.append(f"{names} hostname(s) in scope are not resolved here, so not compared")
        # 4. probes; 5. structure
        facts = self.probe(ospd, "direct")
        found = judge_direct(facts)
        error = _fact(facts, "error").get("text")
        if error:
            found.unsure(str(error))
        if found.verdict != PASS:
            silent = not found.failed and any("timeout" in m or "no answer" in m for m in found.unclear)
            return ended(found, *(["if the egress gateway was recreated in the last minute, run this again: the "
                                   "scanner still sends to its former hardware address"] if silent else []),
                         f"check that the egress gateway is running and is the only other container on {EGRESS_INSIDE}")
        lines += found.lines
        # 6. a default route via the gateway, as a VT could add; then remove it. The gateway's
        # counters are read around it
        before = self.read_counters()
        facts = self.probe(ospd, "forced")
        started = any(f.get("step") == "adding" for f in facts)
        if not any(f.get("step") == "after" for f in facts):
            # the probe was cut short: look, without a packet, whether the route is still there
            facts += [f for f in self.probe(ospd, "routes") if f.get("kind") == "route"]
            if started and not any(f.get("step") == "after" for f in facts):
                facts.append({"kind": "route", "step": "after", "routes": None, "remove_error": "routes not read"})
        self.host.sleep(COUNTER_SETTLE_S)
        after = self.read_counters()
        found, blocked = judge_forced(facts, before, after)
        data.update(forced_route=blocked, counters={"before": before, "after": after})
        if found.verdict != PASS:
            stays = any("not removed" in m for m in found.failed)
            silent = not found.failed and any("no answer" in m for m in found.unclear)
            return ended(found, *([RESTART_OSPD] if stays else []),
                         *([f"recreate the egress gateway from docker/openvas-egress.yaml: {self.stack_command()}"]
                           if packets_left(before, after) else []),
                         *(["run this again while no other run uses the egress gateway; if it ends the same way, read "
                            "the egress gateway's log"] if silent else []))
        counted = ("" if "error" in before or "error" in after else
                   "; ".join(f"{k} {before[k]} to {after[k]}" for k in COUNTERS))
        found.ok(f"the gateway's packet counters around the forced route: {counted or 'unavailable'}")
        lines += found.lines
        # 7. still no list
        try:
            lines += self.gateway_status(before=False)
        except Stop as stop:
            return refuse(stop)
        lines.append("not tested: the internet and the Docker host (no packet was sent to either)")
        return passed(*lines, **data)

    # --- op06d's own checks, relayed ------------------------------------------------------------

    def pass_through(self, *tables: Mapping[str, bool]) -> List[str]:
        """The operator's op06d options that are in ``tables``. ``--name=value``, so a value is never an option."""
        return [n if v is None else f"{n}={v}" for n, v in self.c.options if any(n in t for t in tables)]

    def relay(self, stage: str, argv: List[str], name: str) -> Tuple[Verdict, List[Dict[str, Any]]]:
        """Run ``op06d preflight|postflight --json``, pass its events on, and give its verdict. PASS needs both
        its exit status and its own last event to say so."""
        seen: List[Dict[str, Any]] = []
        other: List[str] = []

        def line(text: str) -> None:
            event = json_or_none(text) if text.startswith("{") else None
            if isinstance(event, dict) and event.get("event") in RELAYED_EVENTS:
                sent = clean({**event, "stage": stage}, self.hide)
                seen.append(sent)
                self.events.append(sent)
                self._emit(sent, True)
            elif text.strip():
                other.append(text)

        try:
            code, stderr = self.host.stream(argv, 1200, line)
        except KeyboardInterrupt:
            if not self.c.lab:
                self.host.run(["docker", "kill", name], 30)
            raise
        if code == -1 and not self.c.lab:
            self.host.run(["docker", "kill", name], 30)  # a client that timed out leaves its container
        end = next((e for e in reversed(seen) if e.get("event") == "sequence_ended"), {})
        verdict, what = end.get("verdict"), f"op06d {stage}"
        data = {"exit_code": code, "verdict": verdict, "stopped_at": end.get("stopped_at")}
        if code == EXIT_PASS and verdict == PASS:
            return passed(f"{what}: PASS", **data), seen
        nxt = ["see its own next: lines above"]
        if verdict in (FAIL, INCONCLUSIVE) and EXIT_CODES[verdict] == code:
            return Verdict(verdict, (f"{what}: {verdict} at {end.get('stopped_at')}",), tuple(nxt), data), seen
        said = (stderr.strip() or " ".join(other))[:300]
        return unclear([f"{what} ended with exit {code} and no matching verdict: {said}"],
                       ["fix what it says, then run this again"], **data), seen

    def check_preflight(self) -> Verdict:
        name = f"op06d-preflight-{uuid.uuid4().hex[:12]}"
        args = ["preflight", "--engagement", self.engagement_arg(), "--out", self.out_arg(), "--json",
                *self.profile_args(), *self.pass_through(SHARED_OPTIONS, PREFLIGHT_ONLY_OPTIONS)]
        argv = self.op06d(args, network=self.network(), mounts=self.run_mounts(), env=self.c.env, name=name)
        result, events = self.relay(STAGE_PREFLIGHT, argv, name)
        read = next((e.get("data") or {} for e in events
                     if e.get("event") == "verdict" and e.get("id") == "engagement"), {}).get("sha256")
        if result.verdict == PASS and read != self.engagement_sha:
            return failed([f"op06d preflight read an engagement file with sha256 {read}, not {self.engagement_sha}"],
                          ["the file changed during the check: run it again"], **result.data)
        if result.verdict == PASS and self.hash_profiles() != self.profiles_sha:
            return failed(["the model profiles file changed during the check"], ["run it again"], **result.data)
        return result

    def run_mounts(self) -> List[str]:
        """Preflight's and the run's mounts."""
        if self.c.lab:
            return []
        return [*self.base_mounts(), *self.profile_mount(),
                *mount_arg("bind", str(self.c.out.resolve()), OUT_INSIDE, False),
                *self.openvas_mounts(), *self.planner_key_mount()]

    def check_postflight(self) -> Verdict:
        name = f"op06d-postflight-{uuid.uuid4().hex[:12]}"
        mounts: List[str] = []
        cred = self.openvas().get("credential") or {}
        if not self.c.lab:
            # op06d loads the engagement as the run did, so it needs the credential's source too
            mounts = [*self.base_mounts(), *mount_arg("bind", str(self.c.out.resolve()), OUT_INSIDE, False),
                      *self.openvas_mounts(gvmd=False)]
        env = [n for n in self.c.env if n == cred.get("name")]
        args = ["postflight", "--engagement", self.engagement_arg(), "--out", self.out_arg(), "--json",
                *self.pass_through(POSTFLIGHT_ONLY_OPTIONS)]
        result, events = self.relay(STAGE_POSTFLIGHT, self.op06d(args, mounts=mounts, env=env, name=name), name)
        if self.run_clock is None:
            return result
        # after a run of ours: the run postflight looked at must be that one, not an earlier one
        checked = next((e.get("data") or {} for e in events
                        if e.get("event") == "verdict" and e.get("id") == "run"), {})
        began, ours = parse_time(checked.get("started_at")), parse_time(self.run_clock)
        if checked.get("run_id") and (began is None or ours is None or began < ours):
            return failed([*result.detail, f"postflight checked run {checked.get('run_id')}, started "
                           f"{checked.get('started_at')}, before the run just started: that one left no record"],
                          ["read what op06d run printed above: it ended before it recorded a run"], **result.data)
        return result

    # --- the run ----------------------------------------------------------------------------------

    def check_record(self) -> Verdict:
        """The latest check record of this engagement in this folder allows this run."""
        eng = self.info["engagement"]
        latest: Optional[Tuple[str, Path, Any]] = None
        for path in self.launch_dir.iterdir():
            for prefix in (f"{eng}.launcher-check.", "launcher-check."):
                if not (path.name.startswith(prefix) and path.name.endswith(".json")):
                    continue
                try:
                    body = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    body = None
                # a check that stopped before it knew the engagement's id counts when it was of this file
                if prefix == "launcher-check." and isinstance(body, dict) \
                        and (body.get("engagement_file") or {}).get("sha256") != self.engagement_sha:
                    continue
                key = path.name[len(prefix):]
                if latest is None or key > latest[0]:
                    latest = (key, path, body)
        again = ["run the check stage again, with the same options as the run"]
        if latest is None:
            return failed([f"no check record of {eng} in {self.launch_dir}"], again)
        _, path, body = latest
        if not isinstance(body, dict):
            return failed([f"the latest check record {path.name} cannot be read"], again)
        lines = [f"check record: {path.name}"]
        problems = []
        if body.get("verdict") != PASS or body.get("stage") != STAGE_CHECK:
            problems.append(f"its verdict is {body.get('verdict')}"
                            + (f" (stopped at {body.get('stopped_at')})" if body.get("stopped_at") else ""))
        ended = parse_time(body.get("ended_at"))
        age = (self.host.now() - ended).total_seconds() if ended else None
        if age is None or age < 0 or age > MAX_CHECK_AGE_S:
            problems.append(f"it ended at {body.get('ended_at')}: a check allows a run for "
                            f"{MAX_CHECK_AGE_S // 60} minutes")
        assert self.image is not None
        for what, was, now in (
                ("engagement file's sha256", (body.get("engagement_file") or {}).get("sha256"), self.engagement_sha),
                ("image id", (body.get("image") or {}).get("id"), self.image["id"]),
                ("op06d options", body.get("options"), clean(self.options_record(), self.hide)),
                ("container settings", body.get("container"), clean(self.settings_record(), self.hide))):
            if was != now:
                problems.append(f"the {what} differs: checked {json.dumps(was)}, now {json.dumps(now)}")
        if problems:
            return failed([*lines, *problems, "nothing was sent"], again, record=path.name)
        return passed(*lines, f"PASS, {int(age or 0) // 60} minute(s) old; same engagement file, image, options and "
                              "container settings", record=path.name)

    def check_terminal(self) -> Verdict:
        found, self._terminal = self.host.terminal(self.c.as_json)
        if not found:
            return failed(["there is no terminal: op06d run asks EXIT / RUN NOW, and its approvals, on one"],
                          ["run this from a terminal, with its input and output not redirected (--json may have its "
                           "output redirected)"])
        return passed("op06d run gets this terminal")

    def check_file(self) -> Verdict:
        """Last before the container starts: the engagement file is still the one checked."""
        now = self.hash_engagement()
        if now != self.engagement_sha:
            return failed([f"the engagement file changed: sha256 {self.engagement_sha}, now {now}; nothing was sent"],
                          ["run the check stage again on the engagement file the run will use"])
        if self.hash_profiles() != self.profiles_sha:
            return failed(["the model profiles file changed; nothing was sent"], ["run the check stage again"])
        return passed(f"sha256 {now}, as checked")

    def execute(self) -> None:
        """op06d run, attached. The launcher stays until the container has ended."""
        self.run_clock = str(self.info["now"])
        name = f"op06d-run-{uuid.uuid4().hex[:12]}"
        args = ["run", "--engagement", self.engagement_arg(), "--out", self.out_arg(), *self.profile_args(),
                *self.pass_through(SHARED_OPTIONS, RUN_ONLY_OPTIONS)]
        argv = self.op06d(args, network=self.network(), mounts=self._mounts, env=self.c.env, tty=True,
                          raw=self.host.platform.startswith("linux"), name=name)
        in_scanner = ["docker", "compose", "-p", LAB_PROJECT, "-f", LAB_COMPOSE, "exec", "-T", LAB_SCANNER]
        pattern = "op06d run --engagement " + re.escape(self.engagement_arg())

        def forward(sig: str) -> bool:
            stop = ([*in_scanner, "pkill", "-" + sig, "-f", pattern] if self.c.lab
                    else ["docker", "kill", "--signal", sig, name])
            return self.host.run(stop, 30).returncode == 0

        def alive() -> bool:
            if self.c.lab:
                return self.host.run([*in_scanner, "pgrep", "-f", pattern], 30).returncode == 0
            state = inspect_text(self.host.run, ["inspect", name], "{{.State.Status}}")
            if state == "created":  # the client ended before it started the container: it never ran
                self.host.run(["docker", "rm", name], 30)
            return state in ("running", "paused", "restarting")

        self.emit(STAGE_RUN, "run_started", container=LAB_SCANNER if self.c.lab else name)
        code: Optional[int] = None
        try:
            code = self.host.attach(argv, self._terminal, forward)
        finally:
            if self._terminal is not None:
                self._terminal.close()
            waited = False
            while True:  # the docker client can end before op06d does
                try:
                    if not alive():
                        break
                    waited = True
                    self.host.sleep(1.0)
                except KeyboardInterrupt:
                    forward("INT")
        if waited:
            code = None  # the client's status, not op06d's
        self.run_exit = code
        self.run_outcome = {0: OUTCOME_COMPLETED, RUN_EXITED: OUTCOME_EXITED, 130: OUTCOME_INTERRUPTED,
                            143: OUTCOME_INTERRUPTED, None: OUTCOME_UNKNOWN}.get(code, OUTCOME_FAILED)
        self.emit(STAGE_RUN, "run_ended", exit_code=code, outcome=self.run_outcome)

    def check_mounts(self) -> Verdict:
        self._mounts = self.run_mounts()
        return passed("the engagement file" + (", the socket volumes and the GMP password" if self.openvas() else "")
                      + " and the output folder are there" if not self.c.lab else "the lab's scanner has its own mounts")

    # --- the stages ---------------------------------------------------------------------------------

    def fresh(self) -> None:
        """Each stage looks everything up again."""
        self.image, self.info, self.engagement_sha, self.profiles_sha = None, {}, None, None

    def stage_check(self) -> int:
        self.fresh()
        outcome = self.sequence(STAGE_CHECK, [
            Check("engagement", "the engagement file validates and its window is open", self.check_engagement),
            Check("stack", "Docker, the image and the containers the engagement needs", self.check_stack),
            *([Check("planner", "the engagement allows the planner profile's provider, and its key can be reached",
                     self.check_planner)] if self.c.model_profiles is not None else []),
            Check("isolation", "the lab is isolated" if self.c.lab
                  else "OpenVAS's scanner reaches only the egress gateway, which lets nothing through",
                  self.check_isolation, self.isolation_applies),
            Check("preflight", "op06d preflight", self.check_preflight),
        ])
        self.record(STAGE_CHECK, outcome, outcome.verdict, outcome.exit_code)
        return outcome.exit_code

    def stage_run(self) -> int:
        self.fresh()
        outcome = self.sequence(STAGE_RUN, [
            Check("engagement", "the engagement file validates and its window is open", self.check_engagement),
            Check("terminal", "a terminal for op06d run", self.check_terminal),
            Check("record", "the latest check of this engagement allows this run", self.check_record),
            Check("mounts", "what the run mounts is there", self.check_mounts),
            Check("file", "the engagement file is still the one checked", self.check_file),
        ])
        code, verdict = outcome.exit_code, outcome.verdict
        if verdict == PASS:
            self.execute()
            if self.run_outcome == OUTCOME_EXITED:
                code = EXIT_NOT_STARTED
            elif self.run_outcome != OUTCOME_COMPLETED:
                code, verdict = EXIT_FAIL, FAIL
        self.record(STAGE_RUN, outcome, verdict, code, run={"outcome": self.run_outcome, "exit_code": self.run_exit})
        return code

    def stage_postflight(self) -> int:
        self.fresh()
        outcome = self.sequence(STAGE_POSTFLIGHT, [
            Check("engagement", "the engagement file validates", lambda: self.check_engagement(need_open=False)),
            Check("postflight", "op06d postflight", self.check_postflight),
        ])
        self.record(STAGE_POSTFLIGHT, outcome, outcome.verdict, outcome.exit_code)
        return outcome.exit_code

    def main(self) -> int:
        if self.c.stage == STAGE_CHECK:
            return self.stage_check()
        if self.c.stage == STAGE_RUN:
            return self.stage_run()
        if self.c.stage == STAGE_POSTFLIGHT:
            return self.stage_postflight()
        code = self.stage_check()
        if code != EXIT_PASS:
            return code
        code = self.stage_run()
        if self.run_outcome in (None, OUTCOME_EXITED):
            return code  # the run did not start, or the operator chose EXIT
        after = self.stage_postflight()  # also when the run failed
        return EXIT_FAIL if EXIT_FAIL in (code, after) else after


def prepare(config: Config, host: Host, stamp: str) -> None:
    """What must hold before the first check. ``NotStarted`` otherwise."""
    if stamp == "unstamped":
        raise NotStarted("this copy of the launcher carries no version: use the one op06d launcher prints")
    if config.lab:
        if not Path(LAB_COMPOSE).is_file() or not Path(LAB_CHECK).is_file():
            raise NotStarted(f"--lab runs from the repository root: there is no {LAB_COMPOSE} here")
        for path in (config.engagement, config.out, *([config.model_profiles] if config.model_profiles else [])):
            Launcher._inside(path)
    missing = [n for n in config.env if n not in host.environ()]
    if missing:
        raise NotStarted(f"--env: not set in this shell: {', '.join(missing)}")
    if not config.out.is_dir():
        raise NotStarted(f"there is no output folder at {config.out}; create it as your own user: mkdir "
                         f"{shlex.quote(str(config.out))}")
    folder = config.out / LAUNCH_DIR
    probe = folder / f".launcher-write-test-{uuid.uuid4().hex}"
    try:
        folder.mkdir(exist_ok=True)
        probe.write_bytes(b"ok")
        probe.unlink()
    except OSError as exc:
        raise NotStarted(f"{folder} is not writable ({exc.strerror or exc}): the launcher saves its records there; "
                         "make it yours (on Linux: sudo chown -R \"$(id -u):$(id -g)\" the output folder)") from None


def main(argv: Optional[Sequence[str]] = None, host: Optional[Host] = None, stamp: str = STAMP) -> int:
    host = host or Host()

    def write(line: str) -> None:
        print(line.encode("ascii", "backslashreplace").decode("ascii"), flush=True)

    try:
        config = parse_args(sys.argv[1:] if argv is None else argv)
        prepare(config, host, stamp)
    except NotStarted as exc:
        print(f"error: {clean_text(exc)}; no check was run".encode("ascii", "backslashreplace").decode("ascii"),
              file=sys.stderr)
        return EXIT_NOT_STARTED
    show = ((lambda event, _relayed: write(json.dumps(event, sort_keys=True, separators=(",", ":")))) if config.as_json
            else text_printer(write))
    return Launcher(config, host, show, stamp).main()


if __name__ == "__main__":
    sys.exit(main())
