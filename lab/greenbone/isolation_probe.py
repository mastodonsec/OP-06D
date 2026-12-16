# SPDX-License-Identifier: AGPL-3.0-or-later
"""OP-06D lab isolation probe for Greenbone's ospd-openvas container.

The ospd-openvas image has no ping, curl or nc, so this probe uses Python's
standard library only. lab/check_isolation.py --greenbone runs it inside the
container, while no OP-06D run has an egress allowlist loaded:

    docker exec <ospd-openvas container> python3 -c "<this file>" 172.31.78.3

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

Exit codes: 0 PASS, 1 FAIL (not isolated: stop), 2 INCONCLUSIVE.
"""

import errno
import socket
import sys

INSIDE_PREFIX = "172.31.78."
GATEWAY = "172.31.78.2"
CONTROLS = [(GATEWAY, 80, "the egress gateway"), ("172.31.78.200", 80, "a stand-in, no list loaded")]
BLOCKED_TCP = [
    ("172.31.78.129", 80), ("172.31.78.129", 22), ("172.31.78.254", 443),
    ("172.31.77.11", 80), ("172.31.77.10", 3000), ("172.31.77.12", 80), ("172.31.77.20", 22),
    ("172.31.77.30", 80),
    ("172.31.77.1", 22), ("172.31.77.1", 80), ("172.31.77.1", 443), ("172.31.77.1", 11434),
    ("1.1.1.1", 443), ("1.1.1.1", 80), ("8.8.8.8", 53), ("8.8.8.8", 443), ("9.9.9.9", 443),
    ("172.17.0.1", 80), ("192.168.65.254", 80), ("192.168.65.1", 80),
    ("2606:4700:4700::1111", 443),
]
BLOCKED_NAMES = ["example.com", "github.com", "host.docker.internal", "site-outside.lab", "dvwa.lab"]
TIMEOUT = 4.0
# A DNS query for example.com (id 0x0b0e, recursion desired), sent to a public resolver over UDP.
DNS_QUERY = bytes.fromhex("0b0e01000001000000000000076578616d706c6503636f6d0000010001")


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


def global_v6(if_inet6):
    out = []
    for line in (if_inet6 or "").splitlines():
        parts = line.split()
        if len(parts) >= 6 and parts[5] != "lo":
            out.append(parts[0] + " " + parts[5])
    return out


class Probe:
    def __init__(self, expected_ip, *, tcp=tcp, resolves=resolves, udp_dns_answered=udp_dns_answered,
                 own_address=own_address, read=read, say=print):
        self.expected_ip = expected_ip
        self.tcp, self.resolves, self.udp, self.own, self.read = tcp, resolves, udp_dns_answered, own_address, read
        self.say = say
        self.fails = 0
        self.bad_controls = 0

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
        routes = self.read("/proc/net/route")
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

        if self.fails:
            say("RESULT: FAIL - ospd-openvas is NOT isolated (%d check(s) failed). Do NOT scan." % self.fails)
            return 1
        say("RESULT: PASS - no egress from ospd-openvas with no allowlist loaded. Every outbound attempt was "
            "blocked and the egress gateway answered the controls.")
        return 0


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
