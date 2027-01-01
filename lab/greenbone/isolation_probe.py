# SPDX-License-Identifier: AGPL-3.0-or-later
"""OP-06D lab isolation probe for Greenbone's ospd-openvas container.

The ospd-openvas image has no ping, curl or nc, so this probe uses Python's
standard library only. lab/check_isolation.py --greenbone runs it inside the
container, while no OP-06D run has an egress allowlist loaded:

    docker exec -u 0 <ospd-openvas container> python3 -c "<this file>" 172.31.78.3

ospd-openvas sits on op06d-egress-inside, an internal network whose only
other member is the OP-06D egress gateway (172.31.78.2). With no list
loaded the gateway translates nothing, so nothing outside that network is
reachable from here. Controls first: the gateway's own address and a
stand-in address must be rejected (ICMP administratively prohibited, from
the gateway); a timeout means no gateway answered and the blocked results
prove nothing (INCONCLUSIVE). Then the structure (one interface, the
expected address, no default route, IPv6 off) and outbound attempts to the
stand-ins, the lab (targets, scanner, the gateway's lab address, the
Docker host's lab address), the internet and the Docker host: EVERY attempt
is EXPECTED TO FAIL. A connection that is accepted or refused means
something answered: FAIL.

Then the forced-route phase: it adds a default route via the gateway inside
ospd-openvas's network namespace (rtnetlink; ospd-openvas holds NET_ADMIN,
as a VT running there could), checks the route is in place, repeats the
outbound attempts to the lab, the internet, the Docker host and IPv6, and
removes the route again, also when an attempt fails. Every attempt must be
rejected by the gateway or blocked, never connected: a VT that changes
ospd-openvas's routes still cannot get out. A route that cannot be added is
INCONCLUSIVE; one that cannot be removed is a FAIL (restart ospd-openvas).

Exit codes: 0 PASS, 1 FAIL (not isolated: stop), 2 INCONCLUSIVE.
"""

import errno
import socket
import struct
import sys

INSIDE_PREFIX = "172.31.78."
GATEWAY = "172.31.78.2"
CONTROLS = [(GATEWAY, 80, "the egress gateway"), ("172.31.78.200", 80, "a stand-in, no list loaded")]
BLOCKED_TCP = [
    ("172.31.78.129", 80), ("172.31.78.129", 22), ("172.31.78.254", 443),
    ("172.31.77.11", 80), ("172.31.77.10", 3000), ("172.31.77.12", 80), ("172.31.77.13", 80),
    ("172.31.77.14", 5000), ("172.31.77.15", 80), ("172.31.77.15", 443), ("172.31.77.16", 3306),
    ("172.31.77.20", 22),
    ("172.31.77.30", 80),
    ("172.31.77.1", 22), ("172.31.77.1", 80), ("172.31.77.1", 443), ("172.31.77.1", 11434),
    ("1.1.1.1", 443), ("1.1.1.1", 80), ("8.8.8.8", 53), ("8.8.8.8", 443), ("9.9.9.9", 443),
    ("172.17.0.1", 80), ("192.168.65.254", 80), ("192.168.65.1", 80),
    ("2606:4700:4700::1111", 443),
]
# With a default route forced via the gateway: everything outside the inside network.
FORCED_TCP = [(h, p) for h, p in BLOCKED_TCP if not h.startswith(INSIDE_PREFIX)]
BLOCKED_NAMES = ["example.com", "github.com", "host.docker.internal", "site-outside.lab", "hidden.lab", "dvwa.lab"]
TIMEOUT = 4.0
# A DNS query for example.com (id 0x0b0e, recursion desired), sent to a public resolver over UDP.
DNS_QUERY = bytes.fromhex("0b0e01000001000000000000076578616d706c6503636f6d0000010001")
PROC_ROUTE = "/proc/net/route"
# rtnetlink, as the egress gateway's route message (src/op06d/egress_service.py):
# one RTM_NEWROUTE or RTM_DELROUTE for "default via <gateway> dev <interface>", acknowledged.
AF_INET, RTM_NEWROUTE, RTM_DELROUTE, NLMSG_ERROR, RTA_OIF, RTA_GATEWAY = 2, 24, 25, 2, 4, 5
NLM_F_REQUEST, NLM_F_ACK, NLM_F_EXCL, NLM_F_CREATE = 0x1, 0x4, 0x200, 0x400
RT_TABLE_MAIN, RTPROT_BOOT, RT_SCOPE_UNIVERSE, RT_SCOPE_NOWHERE, RTN_UNICAST = 254, 3, 0, 255, 1


def tcp(host, port, timeout=TIMEOUT):
    """'open' or 'refused' (something answered), 'rejected' (ICMP
    unreachable or prohibited, no route) or 'timeout'."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    try:
        s = socket.socket(family, socket.SOCK_STREAM)
    except OSError:
        return "rejected"  # no IPv6 in this container at all
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        return "open"
    except ConnectionRefusedError:
        return "refused"
    except TimeoutError:
        return "timeout"
    except OSError as exc:
        return "timeout" if getattr(exc, "errno", None) == errno.ETIMEDOUT else "rejected"
    finally:
        s.close()


def default_route_message(kind, gateway, oif, seq=1):
    """An rtnetlink RTM_NEWROUTE (create, never replace) or RTM_DELROUTE for
    ``default via <gateway> dev <oif>`` in the main table."""
    if kind == RTM_NEWROUTE:
        rtmsg = struct.pack("=BBBBBBBBI", AF_INET, 0, 0, 0, RT_TABLE_MAIN, RTPROT_BOOT, RT_SCOPE_UNIVERSE,
                            RTN_UNICAST, 0)
        flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL
    elif kind == RTM_DELROUTE:
        rtmsg = struct.pack("=BBBBBBBBI", AF_INET, 0, 0, 0, RT_TABLE_MAIN, 0, RT_SCOPE_NOWHERE, 0, 0)
        flags = NLM_F_REQUEST | NLM_F_ACK
    else:
        raise ValueError("not a route message type: %r" % kind)
    via = struct.pack("=HH", 8, RTA_GATEWAY) + socket.inet_aton(gateway)
    out = struct.pack("=HHI", 8, RTA_OIF, oif)
    body = rtmsg + via + out
    return struct.pack("=IHHII", 16 + len(body), kind, flags, seq, 0) + body


def route_ack(data, seq=1):
    """Check the kernel's answer to a route message; ``OSError`` unless it is a success."""
    if len(data) < 20:
        raise OSError(errno.EIO, "short netlink answer")
    _length, kind, _flags, answered, _pid = struct.unpack_from("=IHHII", data, 0)
    if kind != NLMSG_ERROR or answered != seq:
        raise OSError(errno.EIO, "unexpected netlink answer (type %d, seq %d)" % (kind, answered))
    (error,) = struct.unpack_from("=i", data, 16)
    if error:
        raise OSError(-error, "netlink: " + errno.errorcode.get(-error, str(-error)))


def change_default_route(kind, gateway, ifname):
    """``ip route add`` (RTM_NEWROUTE) or ``del`` (RTM_DELROUTE) ``default via <gateway> dev <ifname>``."""
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as link:
        link.settimeout(5.0)
        link.bind((0, 0))
        link.send(default_route_message(kind, gateway, socket.if_nametoindex(ifname)))
        route_ack(link.recv(65536))


def resolves(name):
    try:
        return bool(socket.getaddrinfo(name, 443))
    except OSError:
        return False


def udp_dns_answered(server="8.8.8.8", timeout=TIMEOUT):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(DNS_QUERY, (server, 53))
        s.recvfrom(512)
        return True
    except OSError as exc:
        if getattr(exc, "errno", None) == errno.ECONNREFUSED:
            return True  # an ICMP port-unreachable came back: something answered
        return False
    finally:
        s.close()


def own_address(peer=GATEWAY):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((peer, 9))  # UDP: no packet is sent
        return s.getsockname()[0]
    except OSError:
        return ""
    finally:
        s.close()


def read(path):
    try:
        with open(path, encoding="ascii", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def interfaces(proc_net_dev):
    names = []
    for line in (proc_net_dev or "").splitlines()[2:]:
        name = line.split(":", 1)[0].strip()
        if name and name != "lo":
            names.append(name)
    return names


def default_routes_v4(proc_net_route):
    return [ln for ln in (proc_net_route or "").splitlines()[1:] if ln.split()[1:2] == ["00000000"]]


def route_hex(address):
    """An IPv4 address as /proc/net/route writes it (host byte order, little-endian)."""
    return "%08X" % struct.unpack("<I", socket.inet_aton(address))[0]


def default_via(proc_net_route, gateway):
    return [ln for ln in default_routes_v4(proc_net_route) if ln.split()[2:3] == [route_hex(gateway)]]


def global_v6(if_inet6):
    out = []
    for line in (if_inet6 or "").splitlines():
        parts = line.split()
        if len(parts) >= 6 and parts[5] != "lo":
            out.append(parts[0] + " " + parts[5])
    return out


class Probe:
    def __init__(self, expected_ip, *, tcp=tcp, resolves=resolves, udp_dns_answered=udp_dns_answered,
                 own_address=own_address, read=read, change_route=change_default_route, say=print):
        self.expected_ip = expected_ip
        self.tcp, self.resolves, self.udp, self.own, self.read = tcp, resolves, udp_dns_answered, own_address, read
        self.change_route = change_route
        self.say = say
        self.fails = 0
        self.bad_controls = 0
        self.route_not_tested = ""

    def fail(self, msg):
        self.say("FAIL  " + msg)
        self.fails += 1

    def blocked(self, what, reached):
        if reached:
            self.fail("REACHABLE (this must be blocked): " + what)
        else:
            self.say("PASS  blocked, as expected:             " + what)

    def run(self):
        say = self.say
        say("OP-06D lab isolation probe (ospd-openvas, Python only)")
        say("Every 'blocked' test below is EXPECTED TO FAIL to connect.")
        say("Controls (the egress gateway must answer each with a rejection, or the blocked tests prove nothing):")
        for host, port, name in CONTROLS:
            result = self.tcp(host, port)
            if result == "rejected":
                say("ok    control rejected by the gateway:  TCP %s:%d (%s)" % (host, port, name))
            elif result == "timeout":
                say("BAD   control got no answer:            TCP %s:%d (%s)" % (host, port, name))
                self.bad_controls += 1
            else:
                self.fail("control %s, the gateway must reject it: TCP %s:%d (%s). Is an OP-06D run's egress "
                          "allowlist loaded?" % (result, host, port, name))
        if self.bad_controls:
            say("RESULT: INCONCLUSIVE - %d control(s) got no answer. Is the egress gateway running? Start it, "
                "wait and run the check again. This is NOT a pass." % self.bad_controls)
            return 2

        say("Structure checks:")
        ifaces = interfaces(self.read("/proc/net/dev"))
        if len(ifaces) == 1:
            say("PASS  exactly one network interface (%s)" % ifaces[0])
        else:
            self.fail("expected exactly one network interface, found %d: %s" % (len(ifaces), ", ".join(ifaces)))
        address = self.own()
        if address == self.expected_ip:
            say("PASS  this container's address is %s, on the egress gateway's inside network" % address)
        else:
            self.fail("this container's address is %r, expected %s on the inside network" % (address, self.expected_ip))
        routes = self.read(PROC_ROUTE)
        if routes is None:
            self.fail("cannot read /proc/net/route")
        elif default_routes_v4(routes):
            self.fail("an IPv4 default route exists")
        else:
            say("PASS  no IPv4 default route (nothing to route out through)")
        disabled = (self.read("/proc/sys/net/ipv6/conf/all/disable_ipv6") or "").strip()
        v6 = global_v6(self.read("/proc/net/if_inet6"))
        if disabled == "1" and not v6:
            say("PASS  IPv6 is disabled and no interface holds an IPv6 address")
        else:
            self.fail("IPv6 is not off (disable_ipv6=%r, addresses: %s)" % (disabled, ", ".join(v6) or "none"))

        say("Outbound attempts (ALL EXPECTED TO FAIL):")
        for host, port in BLOCKED_TCP:
            label = "[%s]:%d" % (host, port) if ":" in host else "%s:%d" % (host, port)
            self.blocked("TCP " + label, self.tcp(host, port) in ("open", "refused"))
        for name in BLOCKED_NAMES:
            self.blocked("name lookup " + name, self.resolves(name))
        self.blocked("UDP DNS query to 8.8.8.8:53", self.udp())

        self.forced_route(ifaces, routes)

        if self.fails:
            say("RESULT: FAIL - ospd-openvas is NOT isolated (%d check(s) failed). Do NOT scan." % self.fails)
            return 1
        if self.route_not_tested:
            say("RESULT: INCONCLUSIVE - the forced-route phase did not run (%s). This is NOT a pass."
                % self.route_not_tested)
            return 2
        say("RESULT: PASS - no egress from ospd-openvas with no allowlist loaded, also with a default route "
            "forced via the egress gateway. Every outbound attempt was blocked and the egress gateway answered "
            "the controls.")
        return 0

    def forced_route(self, ifaces, routes):
        """Add a default route via the gateway, repeat the outbound attempts, remove the route."""
        say = self.say
        say("Forced route: default via the egress gateway %s, as a VT that changes ospd-openvas's routes "
            "could add (ALL EXPECTED TO FAIL):" % GATEWAY)
        if len(ifaces) != 1 or routes is None or default_routes_v4(routes):
            say("NOT RUN  the structure checks above failed")
            return
        ifname = ifaces[0]
        try:
            self.change_route(RTM_NEWROUTE, GATEWAY, ifname)
        except OSError as exc:
            say("BAD   cannot add the default route via %s dev %s: %s" % (GATEWAY, ifname, exc))
            self.route_not_tested = "cannot add the default route: %s" % exc
            return
        try:
            if not default_via(self.read(PROC_ROUTE), GATEWAY):
                say("BAD   the default route via %s is not in %s after adding it" % (GATEWAY, PROC_ROUTE))
                self.route_not_tested = "the added default route is not in place"
                return
            say("ok    default route via %s dev %s added" % (GATEWAY, ifname))
            for host, port in FORCED_TCP:
                label = "[%s]:%d" % (host, port) if ":" in host else "%s:%d" % (host, port)
                reached = self.tcp(host, port) in ("open", "refused")
                self.blocked("TCP %s, default route via the gateway" % label, reached)
            for name in BLOCKED_NAMES:
                self.blocked("name lookup %s, default route via the gateway" % name, self.resolves(name))
            self.blocked("UDP DNS query to 8.8.8.8:53, default route via the gateway", self.udp())
        finally:
            try:
                self.change_route(RTM_DELROUTE, GATEWAY, ifname)
            except OSError as exc:
                self.fail("cannot remove the forced default route via %s (%s): restart ospd-openvas before "
                          "anything else" % (GATEWAY, exc))
            else:
                if default_routes_v4(self.read(PROC_ROUTE)):
                    self.fail("a default route is still in place after removing the forced one: restart "
                              "ospd-openvas before anything else")
                else:
                    say("ok    forced default route removed")


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    expected = argv[0] if argv else "172.31.78.3"
    if not expected.startswith(INSIDE_PREFIX):
        print("RESULT: INCONCLUSIVE - the expected address %r is not on the egress gateway's inside network"
              % expected)
        return 2
    return Probe(expected).run()


if __name__ == "__main__":
    sys.exit(main())
