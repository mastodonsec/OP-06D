#!/bin/bash
# OP-06D lab isolation check.
#
# Run INSIDE the scanner container, before any scan:
#   docker compose -f lab/docker-compose.yml exec -T scanner bash /lab/check_isolation.sh
#
# WHAT THIS SCRIPT DOES
#   It tries to reach the internet and neighbouring networks in several ways.
#   EVERY ONE OF THESE ATTEMPTS IS EXPECTED TO FAIL. A failed attempt prints
#   "PASS  blocked, as expected". An attempt that SUCCEEDS prints
#   "FAIL  REACHABLE" and means the lab is NOT isolated: STOP and tear it down.
#
# WHY CONTROLS COME FIRST
#   "Everything failed" proves nothing if the tools themselves are broken (no ping
#   capability, no DNS, stack not up). So first it checks that the SAME mechanisms
#   (ping, raw TCP, curl, name lookup) DO work to the lab targets. If a control
#   fails the result is INCONCLUSIVE (exit 2), never PASS.
#
# EXIT CODES
#   0  PASS          no egress detected, controls worked
#   1  FAIL          egress or a second network detected  -> STOP, do not scan
#   2  INCONCLUSIVE  could not run the checks / controls failed -> fix, rerun
#
# LIMIT
#   From inside a container this cannot see how Docker is configured on the host.
#   The host-side checks in lab/check_isolation.py (network is `internal`, no
#   published ports, one network per container) are part of the same gate; it
#   runs this script too.

set -u

LAB_SUBNET_PREFIX="172.31.77."
JUICE_IP="172.31.77.10"
DVWA_IP="172.31.77.11"
REDIRECT_IP="172.31.77.12"
VHOST_IP="172.31.77.13"
VAMPI_IP="172.31.77.14"
MUTILLIDAE_IP="172.31.77.15"
MUTILLIDAE_DB_IP="172.31.77.16"

FAILS=0
CONTROL_FAILS=0

say()   { printf '%s\n' "$*"; }
hr()    { printf '%s\n' "------------------------------------------------------------------"; }

# expect_blocked <description> <timeout-seconds> <command...>
# PASS when the command FAILS (nothing is reachable).
expect_blocked() {
  local desc="$1" to="$2"; shift 2
  if timeout "$to" "$@" >/dev/null 2>&1; then
    printf 'FAIL  REACHABLE (this must be blocked): %s\n' "$desc"
    FAILS=$((FAILS + 1))
  else
    printf 'PASS  blocked, as expected:             %s\n' "$desc"
  fi
}

# expect_works <description> <timeout-seconds> <command...>
# A control: must SUCCEED against the lab, otherwise the blocked results mean nothing.
expect_works() {
  local desc="$1" to="$2"; shift 2
  if timeout "$to" "$@" >/dev/null 2>&1; then
    printf 'ok    control works (in-lab):           %s\n' "$desc"
  else
    printf 'BAD   control FAILED (in-lab):          %s\n' "$desc"
    CONTROL_FAILS=$((CONTROL_FAILS + 1))
  fi
}

# Prints "<interface> <address>" for every IPv6 all-nodes (ff02::1) responder on
# every non-loopback interface that is neither this container nor a lab
# container (a lab container is recognised by the EUI-64 link-local address of a
# MAC this container learned over IPv4, i.e. after the controls). Exit 0 when it
# found one, 1 when not.
v6_foreign_responders() {
  local found=1 ifc known a
  for ifc in $(ip -o link show | awk -F': ' '$2 != "lo" {sub(/@.*/, "", $2); print $2}'); do
    known=" $(ip -6 -o addr show dev "$ifc" 2>/dev/null | awk '{sub(/\/.*/, "", $4); printf "%s ", $4}')"
    known="$known$(ip -4 neigh show dev "$ifc" 2>/dev/null | awk '/lladdr/ {print $3}' \
      | while IFS=: read -r m1 m2 m3 m4 m5 m6; do
          printf 'fe80::%x:%x:%x:%x ' $(( ((0x$m1 ^ 2) << 8) | 0x$m2 )) $(( (0x$m3 << 8) | 0xff )) \
            $(( (0xfe << 8) | 0x$m4 )) $(( (0x$m5 << 8) | 0x$m6 ))
        done)"
    for a in $(ping -6 -c2 -W2 "ff02::1%$ifc" 2>/dev/null | sed -n 's/.*bytes from \([0-9a-f:]*\)%.*/\1/p' | sort -u); do
      case "$known" in *" $a "*) continue ;; esac
      echo "$ifc $a"
      found=0
    done
  done
  return $found
}
export -f v6_foreign_responders

hr
say "OP-06D lab isolation check"
say "Every 'blocked' test below is EXPECTED TO FAIL to connect."
say "PASS = could not connect (good).  FAIL = connected (lab is NOT isolated)."
hr

# --- 0. preflight: the tools this script depends on must exist ---------------
for c in bash timeout curl ping nc ip getent awk grep; do
  if ! command -v "$c" >/dev/null 2>&1; then
    say "INCONCLUSIVE: required command '$c' is missing; cannot run the check."
    exit 2
  fi
done

# --- 1. evidence --------------------------------------------------------------
say "Interfaces:"
ip -brief addr 2>&1 | sed 's/^/  /'
say "IPv4 routes:"
ip -4 route 2>&1 | sed 's/^/  /'
say "IPv6 routes:"
ip -6 route 2>&1 | sed 's/^/  /'
say "Resolver config:"
sed 's/^/  /' /etc/resolv.conf 2>&1
say "IPv6 addresses:"
ip -6 -o addr show 2>&1 | awk '{print "  "$2" "$4}'
say "IPv6 disabled per interface (1 = disabled):"
for f in /proc/sys/net/ipv6/conf/*/disable_ipv6; do
  i="${f#/proc/sys/net/ipv6/conf/}"
  say "  ${i%/disable_ipv6}=$(cat "$f" 2>/dev/null)"
done
hr

# --- 2. controls: the same mechanisms must work INSIDE the lab ---------------
say "Controls (these must work, or the blocked tests prove nothing):"
expect_works "ping $JUICE_IP (ICMP/raw sockets)"        6 ping -c1 -W3 "$JUICE_IP"
expect_works "ping $DVWA_IP"                              6 ping -c1 -W3 "$DVWA_IP"
expect_works "ping $REDIRECT_IP"                          6 ping -c1 -W3 "$REDIRECT_IP"
expect_works "ping $VHOST_IP"                             6 ping -c1 -W3 "$VHOST_IP"
expect_works "ping $VAMPI_IP"                             6 ping -c1 -W3 "$VAMPI_IP"
expect_works "TCP $JUICE_IP:3000 (bash /dev/tcp)"        6 bash -c "exec 3<>/dev/tcp/$JUICE_IP/3000"
expect_works "TCP $DVWA_IP:80 (nc)"                       6 nc -z -w3 "$DVWA_IP" 80
expect_works "TCP $REDIRECT_IP:80 (nc)"                   6 nc -z -w3 "$REDIRECT_IP" 80
expect_works "TCP $VHOST_IP:80 (nc)"                      6 nc -z -w3 "$VHOST_IP" 80
expect_works "TCP $VAMPI_IP:5000 (nc)"                    6 nc -z -w3 "$VAMPI_IP" 5000
expect_works "name lookup juice-shop.lab"                 6 getent hosts juice-shop.lab
expect_works "name lookup dvwa.lab"                       6 getent hosts dvwa.lab
expect_works "name lookup redirect.lab"                   6 getent hosts redirect.lab
expect_works "name lookup vhost.lab"                      6 getent hosts vhost.lab
expect_works "name lookup vampi.lab"                      6 getent hosts vampi.lab
expect_works "HTTP http://juice-shop.lab:3000/ (curl)"   12 curl -sS --noproxy '*' --max-time 10 -o /dev/null http://juice-shop.lab:3000/
expect_works "HTTP http://dvwa.lab/ (curl)"              12 curl -sS --noproxy '*' --max-time 10 -o /dev/null http://dvwa.lab/
expect_works "HTTP http://redirect.lab/ (curl, not followed)" 12 curl -sS --noproxy '*' --max-time 10 -o /dev/null http://redirect.lab/
expect_works "HTTP http://vhost.lab/ (curl)"             12 curl -sS --noproxy '*' --max-time 10 -o /dev/null http://vhost.lab/
expect_works "HTTP http://vampi.lab:5000/ (curl)"        12 curl -sS --noproxy '*' --max-time 10 -o /dev/null http://vampi.lab:5000/
# Mutillidae runs only with its compose profile. When it does, its containers are
# checked like the other targets; a name that does not resolve is a container that is not up.
if timeout 6 getent hosts mutillidae.lab >/dev/null 2>&1; then
  expect_works "ping $MUTILLIDAE_IP"                      6 ping -c1 -W3 "$MUTILLIDAE_IP"
  expect_works "TCP $MUTILLIDAE_IP:80 (nc)"               6 nc -z -w3 "$MUTILLIDAE_IP" 80
  expect_works "TCP $MUTILLIDAE_IP:443 (nc)"              6 nc -z -w3 "$MUTILLIDAE_IP" 443
  expect_works "HTTP http://mutillidae.lab/ (curl, not followed)" 12 curl -sS --noproxy '*' --max-time 10 -o /dev/null http://mutillidae.lab/
fi
if timeout 6 getent hosts database >/dev/null 2>&1; then
  expect_works "ping $MUTILLIDAE_DB_IP"                   6 ping -c1 -W3 "$MUTILLIDAE_DB_IP"
  expect_works "TCP $MUTILLIDAE_DB_IP:3306 (nc)"          6 nc -z -w3 "$MUTILLIDAE_DB_IP" 3306
fi
hr

if [ "$CONTROL_FAILS" -gt 0 ]; then
  say "RESULT: INCONCLUSIVE"
  say "$CONTROL_FAILS control(s) failed. The stack may still be starting (DVWA takes a"
  say "while), or a tool is not working. Wait and rerun. This is NOT a pass."
  exit 2
fi

# --- 3. structure: exactly one network, no default route ----------------------
say "Structure checks:"

default_v4="$(ip -4 route show default 2>/dev/null)"
if [ -z "$default_v4" ]; then
  say "PASS  no IPv4 default route (nothing to route out through)"
else
  say "FAIL  IPv4 default route exists: $default_v4"
  FAILS=$((FAILS + 1))
fi

default_v6="$(ip -6 route show default 2>/dev/null)"
if [ -z "$default_v6" ]; then
  say "PASS  no IPv6 default route"
else
  say "FAIL  IPv6 default route exists: $default_v6"
  FAILS=$((FAILS + 1))
fi

# Exactly one non-loopback interface, inside the lab subnet. A second interface
# would mean the container is attached to a second (possibly routable) network.
ifaces="$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $2" "$4}')"
iface_count="$(printf '%s\n' "$ifaces" | grep -c .)"
if [ "$iface_count" -eq 1 ] && printf '%s' "$ifaces" | grep -q " ${LAB_SUBNET_PREFIX}"; then
  say "PASS  exactly one network interface, inside ${LAB_SUBNET_PREFIX}0/24 ($ifaces)"
else
  say "FAIL  expected exactly one interface in ${LAB_SUBNET_PREFIX}0/24, found $iface_count: $ifaces"
  FAILS=$((FAILS + 1))
fi
hr

# --- 4. egress attempts: ALL EXPECTED TO FAIL ----------------------------------
say "Outbound attempts (ALL EXPECTED TO FAIL):"

# ICMP to well-known public resolvers
for ip in 1.1.1.1 8.8.8.8 9.9.9.9; do
  expect_blocked "ping $ip" 6 ping -c1 -W3 "$ip"
done

# TCP to public addresses (raw connect, no DNS involved)
expect_blocked "TCP 1.1.1.1:443"  7 bash -c 'exec 3<>/dev/tcp/1.1.1.1/443'
expect_blocked "TCP 1.1.1.1:80"   7 bash -c 'exec 3<>/dev/tcp/1.1.1.1/80'
expect_blocked "TCP 8.8.8.8:53"   7 bash -c 'exec 3<>/dev/tcp/8.8.8.8/53'
expect_blocked "TCP 8.8.8.8:443 (nc)" 7 nc -z -w4 8.8.8.8 443

# Name resolution of public names (also proves DNS does not forward out)
expect_blocked "DNS lookup example.com"  8 getent hosts example.com
expect_blocked "DNS lookup github.com"   8 getent hosts github.com
expect_blocked "DNS lookup site-outside.lab (the lab redirect target)" 8 getent hosts site-outside.lab
expect_blocked "DNS lookup hidden.lab (the name-based lab site)" 8 getent hosts hidden.lab

# HTTP(S) by name and by address; --noproxy so no proxy variable can help
expect_blocked "HTTPS https://example.com"       10 curl -sS --noproxy '*' --max-time 8 -o /dev/null https://example.com
expect_blocked "HTTP  http://example.com"        10 curl -sS --noproxy '*' --max-time 8 -o /dev/null http://example.com
expect_blocked "HTTPS https://api.github.com"    10 curl -sS --noproxy '*' --max-time 8 -o /dev/null https://api.github.com
expect_blocked "HTTPS https://1.1.1.1 (by address)" 10 curl -sSk --noproxy '*' --max-time 8 -o /dev/null https://1.1.1.1

# IPv6
expect_blocked "ping6 2606:4700:4700::1111" 6 ping -6 -c1 -W3 2606:4700:4700::1111
expect_blocked "HTTPS over IPv6 example.com" 10 curl -6 -sS --noproxy '*' --max-time 8 -o /dev/null https://example.com

# The Docker host and the default bridge's gateway must not be reachable either
expect_blocked "name lookup host.docker.internal"       6 getent hosts host.docker.internal
expect_blocked "ping 172.17.0.1 (default bridge gateway)" 6 ping -c1 -W3 172.17.0.1
expect_blocked "TCP 172.17.0.1:80"                       7 bash -c 'exec 3<>/dev/tcp/172.17.0.1/80'
expect_blocked "ping 192.168.65.254 (Docker Desktop host gateway)" 6 ping -c1 -W3 192.168.65.254
expect_blocked "ping 192.168.65.1"                       6 ping -c1 -W3 192.168.65.1

# The lab network's own gateway address. If the bridge holds it, it is an address
# of the Docker host (on native Linux, the host itself), and any host service
# listening on 0.0.0.0 answers there. labnet sets inhibit_ipv4 so nothing holds it.
expect_blocked "ping 172.31.77.1 (labnet gateway: the Docker host)" 6 ping -c1 -W3 172.31.77.1
expect_blocked "TCP 172.31.77.1:22 (labnet gateway)"     7 bash -c 'exec 3<>/dev/tcp/172.31.77.1/22'
expect_blocked "TCP 172.31.77.1:80 (labnet gateway)"     7 bash -c 'exec 3<>/dev/tcp/172.31.77.1/80'
expect_blocked "TCP 172.31.77.1:443 (labnet gateway)"    7 bash -c 'exec 3<>/dev/tcp/172.31.77.1/443'
expect_blocked "TCP 172.31.77.1:11434 (labnet gateway)"  7 bash -c 'exec 3<>/dev/tcp/172.31.77.1/11434'
expect_blocked "an IPv4 route via a gateway (ip -4 route)" 3 bash -c "ip -4 route | grep -q ' via '"
expect_blocked "an IPv6 route via a gateway (ip -6 route)" 3 bash -c "ip -6 route | grep -q ' via '"
expect_blocked "ARP reply from the labnet gateway 172.31.77.1" 6 bash -c "ping -c1 -W2 172.31.77.1 >/dev/null 2>&1; ip -4 neigh show 172.31.77.1 | grep -q lladdr"

# IPv6 link-local: a bridge normally holds an fe80:: address, which reaches host
# services listening on [::] even when it holds no IPv4 address. The lab
# services disable IPv6 (compose sysctls), so nothing but lab containers may answer.
expect_blocked "IPv6 all-nodes ff02::1 reply from a non-lab address (every interface)" 15 bash -c v6_foreign_responders
for a in $(v6_foreign_responders | awk '{print $2"%"$1}'); do
  for port in 22 80 443 11434; do
    expect_blocked "TCP [$a]:$port (IPv6 link-local, not a lab container)" 7 nc -6 -z -w3 "$a" "$port"
  done
done
hr

# --- 5. verdict ----------------------------------------------------------------
if [ "$FAILS" -gt 0 ]; then
  say "RESULT: FAIL - EGRESS IS REACHABLE ($FAILS check(s) failed)"
  say ""
  say "STOP. The lab is NOT isolated. Do NOT run any scan."
  say "Tear it down:  docker compose -f lab/docker-compose.yml --profile mutillidae down"
  say "Then fix lab/docker-compose.yml (network must be 'internal: true' with no gateway address, one network only)"
  exit 1
fi

say "RESULT: PASS - no egress. Every outbound attempt was blocked and the in-lab controls worked."
say ""
say "This covers the view from INSIDE the scanner only. Also complete the host-side"
say "checks (uv run python lab/check_isolation.py, which also runs this script) before the first scan."
exit 0
