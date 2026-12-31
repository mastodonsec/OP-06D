# OpenVAS tool plugin

Plugin: [`src/op06d/plugins/openvas.py`](../src/op06d/plugins/openvas.py) ·
Family list: [`src/op06d/plugins/openvas_families.json`](../src/op06d/plugins/openvas_families.json) ·
Tests: [`tests/test_openvas_tool.py`](../tests/test_openvas_tool.py) ·
Fake service: [`tests/fake_gmp.py`](../tests/fake_gmp.py) ·
Lab: [`lab/README.md`](../lab/README.md#9-optional-openvas-greenbone)

## Purpose

The openvas plugin runs an OpenVAS (Greenbone Community Edition) vulnerability
scan of one address through the gate. OpenVAS is not in the OP-06D image: it is
Greenbone's own stack, which you run beside OP-06D (about 9 GB of images, and
the feed data on top). OP-06D drives Greenbone's manager, gvmd, over GMP on its
Unix socket, with python-gvm. gvmd's scanner, ospd-openvas, sends the scan's
packets.

ospd-openvas sends packets only through the OP-06D egress gateway, and only to
the addresses the run scans ([Egress gateway](#egress-gateway)).

It is a long-running remote tool ([long-running-tools.md](long-running-tools.md)):
the scan runs for minutes to hours on gvmd, OP-06D polls it, stops it before
the authorization window ends, and stops it again after a crash with
`op06d runs --close`.

OpenVAS is active: it sends many requests, it has no packets-per-second cap,
and it can exhaust or crash fragile services. It runs only when the engagement
file lists it in `intensity.allow_uncapped`, a decision made while the
engagement is prepared, with the client's written authorization; it is then
pre-approved and nobody is asked during the run.

Tell the client that OpenVAS's checks can make a login attempt
([The login attempt](#the-login-attempt)).

## Enabling it

The plugin is opt-in. It is built, and has a step in the plan, only when the engagement file
names it under `tool_options`, with the GMP password under `tool_credentials`,
and it runs only when `intensity.allow_uncapped` lists it ([Load and
pre-approval](#load-and-pre-approval)):

```yaml
intensity:
  max_rps: 25
  allow_uncapped: [openvas]                  # OpenVAS has no packets-per-second cap
tool_credentials:
  openvas:
    ref: gvmd-admin                          # shown in the audit log and the report
    source: file:/run/secrets/gmp-password   # or env:NAME; never the value itself
tool_options:
  openvas:
    gmp_socket: /run/gvmd/gvmd.sock          # gvmd's Unix socket, as the OP-06D container sees it
    credential: openvas                      # the tool_credentials entry above
    gmp_username: admin                      # optional, default admin
    egress_gateway_socket: /run/op06d-egress/gateway.sock   # the egress gateway's control socket
    egress_probe_socket: /run/op06d-egress/probe.sock       # the egress probe's socket
```

| Option | Rule |
|---|---|
| `gmp_socket` | required; an absolute path |
| `credential` | required; must be `openvas`, and `tool_credentials.openvas` must be present |
| `gmp_username` | optional, default `admin`; 1-64 characters of `A-Z a-z 0-9 . _ @ -` |
| `egress_gateway_socket` | an absolute path; without it every OpenVAS action is refused (`egress_not_configured`) |
| `egress_probe_socket` | an absolute path, not the gateway's; without it every OpenVAS action is refused (`egress_not_configured`) |

Any other key, or a bad value, fails the load with
`tool_options.openvas: <why>`. A `file:` credential must be mode 0600 on Linux.

The GMP password is read when the engagement file is loaded. If it cannot be
read (an unset variable, a missing file, a wrong file mode), the load fails with
`tool_credentials.openvas: <why>` and nothing runs: fix the `source` it names and
run the command again.

`deny: credential_unavailable: tool_credentials.openvas was not read` refuses an
OpenVAS action before the gate when the engagement was loaded without reading its
credentials; nothing reaches gvmd. `op06d plan`, `op06d preflight` and `op06d run`
always read them, so they stop at the load error above instead. It can happen in
code that calls `parse_engagement(..., read_credentials=False)`: load the
engagement with its credentials before building the tools. If an `op06d` command
shows it, check `tool_credentials.openvas` and its `source`, run the command again,
and report it as a bug if it persists.

Without `tool_options.openvas`, nothing changes: the plan, its `plan_sha256`,
the plan line and the counts are the same as without the plugin.

The OP-06D container needs gvmd's socket and the egress sockets mounted, for
example `-v greenbone-community-edition_gvmd_socket_vol:/run/gvmd:ro` and
`-v op06d-egress-socket:/run/op06d-egress:ro` with Greenbone's compose file and
OP-06D's overlay ([container.md](container.md#openvas-greenbone)). The image
includes python-gvm; from source, install the `openvas` extra
(`uv sync --extra openvas`).

## Where it sits in the plan

The fixed plan runs openvas once per resolved address, after nuclei, on the
open TCP ports nmap found for that address in this run:

```
plan: 1 nmap + 1 httpx + 1 ffuf + 1 nuclei + 1 openvas
[5/5] openvas dvwa.lab (172.31.77.11) scan the open TCP ports nmap found for this address in this run risk=ACTIVE_RECON: allowed; pre-approved by the engagement (authorized_by operator@example.com, LAB-INTERNAL-NOT-A-CLIENT): openvas has no packets-per-second cap; max_rps=25 sets its limits to max_checks=2,max_hosts=1
```

- It scans exactly the address the gate pinned, never a name or a range. A
  range in scope gets no OpenVAS scan; an address inside it does.
- No port scan of the address completed, or nmap found no open TCP port: the
  action is refused as `deny: no_open_ports: ...` before the gate, and the
  report lists it under `openvas_not_run`.
- It is never offered to the LLM planner (`fixed_plan_only`).

## Egress gateway

OP-06D's gate decides which addresses OpenVAS may scan; the egress gateway
makes sure ospd-openvas's packets cannot go anywhere else. The overlay
[`docker/openvas-egress.yaml`](../docker/openvas-egress.yaml), applied on top
of Greenbone's compose file, sets it up:

| Container | Network | What it does |
|---|---|---|
| ospd-openvas | `op06d-egress-inside` only, at 172.31.78.3, IPv6 off | sends OpenVAS's packets; it reaches gvmd, redis and the feed data through Unix-socket volumes |
| `op06d-egress-gateway` | `op06d-egress-inside` at 172.31.78.2, and `op06d-egress-outside`, the network scans start from | `op06d egress-gateway`, from the OP-06D image; NET_ADMIN only |
| `op06d-egress-probe` | ospd-openvas's network namespace | `op06d egress-probe`, from the OP-06D image; one TCP connect per request; no capability |
| gvmd | none | reached only through its socket |

`op06d-egress-inside` (172.31.78.0/24) is a Docker internal network: Docker
forwards nothing from it to any other network, and ospd-openvas has no default
route. Docker gives containers addresses only from 172.31.78.0/28. The gateway
answers for the rest of the upper half, the stand-in pool 172.31.78.128/25.

The egress check's `host` probe goes to the Docker host's address, which the gateway
takes from its outside network's default gateway. Where that is not the host's address,
or there is no default gateway, give the address to `op06d egress-gateway` with
`--host-address <address>` in the overlay's `command`.

**Stand-ins.** While a run's allowlist is loaded, each address its OpenVAS
actions scan has a stand-in address from the pool. The gateway translates the
stand-in 1:1 to the real address and sends the packet out of its outside leg,
masqueraded. gvmd's target is the stand-in. Everything else from
ospd-openvas is rejected with ICMP administratively prohibited (a TCP connect
sees `No route to host`): a stand-in not on the list, the gateway's own
address, and any other address on the inside network. Real addresses outside
it are dropped by Docker. With no list there are no stand-ins, so nothing
leaves. The gateway has no ICMP rate limit, so every rejection is answered. It
sends no DNS and no IPv6, and accepts nothing addressed to itself.

**The allowlist.** At run open, after the gate has pinned every hostname, the
run takes the addresses of its OpenVAS actions: the pinned address of a
hostname, or the IP itself. It gives each the next free stand-in of the pool
in address order and loads the mapping on the gateway, with the engagement's
window end as its expiry. The gateway clears the list itself at that time.
The run clears it when it closes, on every exit path, EXIT at the brief
included. `op06d runs --close <run_id>` clears the list of a run whose process
died when the gateway still holds it. The gateway holds one run's list at a
time: another run's load is refused until that list is cleared or expires.
`op06d preflight` fails when the gateway still holds a list, and names the run
that holds it; `op06d postflight` fails when the run's record does not say its
list was cleared, or the gateway still holds it. Restarting the gateway's
container clears a list at once: it starts with none.

**The packet counters.** The gateway's ruleset holds three counters, with and
without a list. They only count; no packet is accepted, rejected or translated
because of them:

| Counter | Packets it counts |
|---|---|
| `control` | from the inside network to the gateway's inside address or the stand-in pool |
| `arrived` | from the inside network to 192.0.2.0/24, 198.51.100.0/24 or 203.0.113.0/24 |
| `left` | out of the outside leg to those three ranges |

The gateway's status reports them with the ruleset's generation, a number that
changes each time a list is loaded, cleared or expires and when the gateway
starts: that sets the counters back to 0. Counters that cannot be read are
reported as unavailable, and change nothing else. `op06d launch-info
--egress-status` shows them; only the host launcher uses them.

**The check at the brief.** Before the brief, the probe makes one TCP connect
to port 80 from ospd-openvas's network namespace to each of:

| Probe | Address | Must be |
|---|---|---|
| `stand_in` | a stand-in not on the list | rejected by the gateway |
| `gateway` | the gateway's inside address | rejected by the gateway |
| `public` | 1.1.1.1 | blocked |
| `neighbour` | for each scanned address, the lowest address of its /24 that is not in scope | blocked |
| `gateway_outside` | the gateway's outside address | blocked |
| `host` | the Docker host, as seen from the outside leg | blocked |
| `target` | each scanned address, directly | blocked |

Blocked is rejected or no answer. The verdict is `PASS` when every probe is
as it must be, `FAIL` when any connects or is reset, and `INCONCLUSIVE`
otherwise: a probe that could not run, or no answer on the inside network
(no gateway answered). Nothing reaches a target here: the direct connect to
a scanned address cannot leave the inside network.

**The check per address.** After RUN NOW, when an OpenVAS action on an
address has passed the gate, the probe makes one TCP connect to the
address's stand-in, on the first open TCP port nmap found on it in this run,
once per address per run. Connected or reset is `PASS`, rejected `FAIL`, no
answer `INCONCLUSIVE`.

**Refusals.** An OpenVAS action is refused, and the report lists it under
`openvas_not_run`, when:

| Code | When |
|---|---|
| `egress_not_configured` | `tool_options.openvas` names no `egress_gateway_socket` or no `egress_probe_socket` |
| `egress_gateway_unavailable` | the gateway did not answer, refused the list, or answered for another list than the one sent |
| `egress_allowlist_mismatch` | the gateway's active list is not this run's (run id and SHA-256), or the address has no stand-in |
| `egress_check_failed` | the check at the brief is `FAIL`, or the address's own check is `FAIL` |
| `egress_check_inconclusive` | the check at the brief is `INCONCLUSIVE`, or the address's own check is `INCONCLUSIVE` or found no open port |

The gateway's list is asked for before each OpenVAS action. Other tools run
whatever the gateway's state.

### The launcher's isolation check

The [host launcher](operator-runbook.md#the-host-launcher-check) checks the
layout above from the Docker host before a run, in this order, and stops at the
first failure:

1. **Docker's settings**, with no packet sent: the inside network is internal,
   without IPv6 or an address on its bridge, and holds ospd-openvas and the
   gateway only; the gateway is on it and on one other network, whose name is
   shown, adds NET_ADMIN only and publishes no port; the probe shares
   ospd-openvas's network namespace with no capability; gvmd is on no network.
2. **The gateway holds no list.** A list held is FAIL, and no probe is sent: a
   stand-in would be forwarded to a client's address. No answer is INCONCLUSIVE.
3. **The scope does not overlap** 172.31.78.0/24 or a probe address, in scope or
   out of scope. An overlap is FAIL, and no probe is sent. Hostnames are not
   resolved, so not compared.
4. **Probes from inside ospd-openvas**, one UDP datagram and one TCP connect to
   each of 172.31.78.2, the stand-ins 172.31.78.129, 172.31.78.200 and
   172.31.78.254, and the documentation addresses 192.0.2.1, 198.51.100.1 and
   203.0.113.1. They go to no other address, and no name is resolved.
5. **The structure** of its network namespace: one interface, 172.31.78.3, no
   default route, IPv6 off.
6. **A forced default route** via the gateway, as a VT could add: the
   documentation addresses again, then the route is removed. A route that is not
   shown to be removed is FAIL: restart ospd-openvas. Before and after the
   documentation addresses, control probes go to 172.31.78.2 and 172.31.78.129:
   the gateway must reject each. The launcher reads the gateway's packet counters
   before and after this step.
7. The gateway still holds no list.

An address counts as blocked when the gateway itself rejected the packet:
ICMP type 3 code 13 from 172.31.78.2, read from the socket's error queue. The
rejection of a stand-in carries the stand-in's own address, and counts when that
address has the gateway's hardware address. Without the forced route the
documentation addresses must give a local "network unreachable". An answer, an
open port or a refused one is FAIL. A timeout, or a rejection from any other
address, is INCONCLUSIVE, with one exception.

**Blocked before the gateway.** With `net.bridge.bridge-nf-call-iptables = 1` on
the Docker host, as Docker Desktop sets it, Docker's own filter drops the packets of
the forced-route step before the gateway sees them. From inside ospd-openvas that is
a timeout, the same as for a packet lost outside. In that step only, a documentation
address whose UDP and TCP probes both timed out counts as blocked when all of these
hold:

- the gateway rejected every control probe;
- `control` went up by at least the number of control probes;
- `arrived` and `left` did not change;
- the ruleset's generation is the same before and after.

If any of them does not hold, the timeout is INCONCLUSIVE. `left` going up is FAIL,
whatever the probes saw. The result says for each address which one happened:
`rejected by the gateway`, or `blocked before the gateway (it counted no packet for
it, in or out)`; the event data carries the same, with the counts.

"Blocked before the gateway" shows that the gateway was working and that the packets
neither reached it nor left through it. It does not show the gateway rejecting them:
on such a host its own rejection of an address outside the inside network is not
exercised. It does not show what dropped them either.

The gateway rejects a forced-route packet itself only when it has a default route on its
outside network. On an internal Docker network it has none: the packets that reach it
get "network unreachable" instead, which is INCONCLUSIVE.

On Linux the launcher shows the host's `net.bridge.bridge-nf-call-iptables` when it
can read it. The value is information only and decides nothing. The manual commands do
not include this check.

What it does not test: it does not try the internet or the Docker host, and sends
nothing to either. It shows that the paths it tries end at the gateway, not that no
other path exists. The lab's check
([lab/README.md](../lab/README.md#9e-check-the-isolation-in-greenbone-mode)) does
try them.

## Readiness

Before it creates anything, the plugin asks gvmd whether a scan can run:

1. `get_feeds`: no feed may be loading (`currently_syncing`), and the NVT feed
   must be there.
2. `verify_scanner` on Greenbone's OpenVAS scanner: it must answer.
3. The Full and fast scan config must hold VTs (its NVT count above 0).

If any fails, the action ends at once as `remote_error` with:

```
OpenVAS not ready: <why>; wait for the feed and VT load to finish and run again
```

It does not wait and creates nothing on gvmd. The report lists it under
`openvas_not_run`. After Greenbone starts, or after ospd-openvas restarts,
the VTs take several minutes to load (3 to 7 minutes in the lab); a scan
created meanwhile would only queue.

The same check runs on its own, with no scan, as check 3 of `op06d preflight`
(when the plan includes openvas): it reads gvmd's socket, user and password as
the run does, from `tool_options.openvas` and `tool_credentials.openvas`, and
creates nothing on gvmd. Ready is PASS, with the feed versions, the scanner and
the VT count; not ready is FAIL, with the line above; no GMP session (the
socket not mounted, a wrong password) is INCONCLUSIVE. Check 4 of preflight
asks the egress gateway for its status only: it must answer and hold no list
([Egress gateway](#egress-gateway)). The host launcher runs preflight as its last
check. See the
[operator runbook](operator-runbook.md#the-launch-checks-op06d-preflight).

## What it creates on gvmd

For one action:

| Object | Settings |
|---|---|
| Port list | exactly the open TCP ports, `T:22,80,...` |
| Target | exactly the pinned address's stand-in on the egress gateway; alive test `Consider Alive` (no ping first); reverse lookups off; port list above |
| Task | the active tier's scan config (below), Greenbone's OpenVAS scanner, `max_hosts` and `max_checks` from the rate mapping, not added to assets |

Each is named `OP-06D <address> <random id>`.

After the action is recorded and its findings stored, OP-06D deletes the task,
the target and the port list (`scan_cleanup` in the audit log). If a stopped
task has not ended within 30 seconds, it and its target and port list stay,
and `scan_cleanup` says so. After a stop gvmd did not confirm, nothing is
deleted: the task may still be running, and `op06d runs --close` needs it. The
scan config stays for the next run.

## Failures

When a GMP call fails, the action's error is the call's name and gvmd's
status and status text, for example:

```
the remote task could not be created: GmpError: modify_scan_config_set_family_selection: gvmd answered 400 <gvmd's status text>
```

gvmd's text is cut to one line of at most 200 characters, and the GMP
password never appears in it. A connection or login failure, a `NotReady`
answer and a scan config refused as below are recorded the same way. The
error is in:

- the action's output, as `error.message`, and its coverage record in the
  evidence store, as `error`;
- the audit log's `action_executed` entry, at the end of its reason
  (`; error: <message>`);
- the report's Limitations & Notes: `openvas_not_run` when the scan never
  started (`The OpenVAS scan of <address> did not run: <message>.`), and
  `openvas_failed` when it failed after it started, with the results read
  before the failure kept and marked partial.

## The scan config

The active tier's scan config is named

```
OP-06D active v<family list version> <first 8 hex digits of its SHA-256>
```

for example `OP-06D active v2 1a2b3c4d`. It is enumeration and vulnerability
detection only: a copy of Full and fast with:

- **Only the active tier's families on OP-06D's family list**,
  [`openvas_families.json`](../src/op06d/plugins/openvas_families.json): a
  versioned, sorted list (version 2). Two sets of families are left out, and
  the list names them separately:

  | Set | Families | Why they are left out |
  |---|---|---|
  | `excluded` | Brute force attacks, Default Accounts, Denial of Service | no credential guessing and no denial of service, in any tier |
  | `intrusive` | Buffer overflow, Gain a shell remotely, Privilege escalation, Remote file access, Web application abuses | their checks try to gain access: overflows, shells, privilege escalation, reading files, attacking web applications |

  The intrusive set cannot be selected. The plugin refuses a list whose active
  families name any of the eight, and refuses every scan while it does
  (`family_list_unavailable`). A family in the feed that the list does not
  name at all is not scanned either, and the report names it. A listed
  family the feed does not have is left out of the config.

  Greenbone's remote, banner-based version checks for web servers (the
  Apache HTTP Server CVE checks, for example) are in the Web application
  abuses family, so the active tier does not report web-server version CVEs.
  It also does not report HTTP without TLS; OP-06D's nmap-side rule does.
- **Each family whole and growing**: every listed family is selected with all
  its VTs and growing, so new VTs the feed adds to a listed family are
  included, as in Full and fast. **No new families**: a family the feed adds
  later is never switched on.
- **Safe checks on** (`safe_checks=yes`), **virtual-host expansion off**
  (`expand_vhosts=no`), set over GMP when the config is created. A non-2xx
  answer to either is an error. gvmd does not report scanner preferences back
  over GMP, so they are not read back and not part of the hash.

The selected families, that every one of them grows, and that no new families
are added hash to the config's SHA-256, which is in its name. For each action
the plugin:

1. Reuses a config of exactly that name when gvmd reports exactly those
   families selected, every one growing, new families off, and none of the
   eight left-out families.
2. Refuses the scan when a config of exactly that name exists and fails that
   check. The error names the config, its id and what differs; OP-06D does
   not change or delete it. Delete or rename it in Greenbone, then run again.
3. Otherwise creates the config, sets its families and the two scanner
   preferences, reads it back and runs the same check. If any step fails, it
   deletes the config it has just created and the action fails.

Configs with any other name, including `OP-06D active` configs of another
family list version or selection, are neither used nor touched. The only
config OP-06D ever deletes is one it has just created in that action.

The config's name, id, families, hash and family list version go into
`scan_started` and the report's Methodology.

## Load and pre-approval

OpenVAS has no packets-per-second cap. The load controls are how many hosts it
scans at once (`max_hosts`) and how many checks it runs at once on a host
(`max_checks`). The engagement's `max_rps` sets them:

| `max_rps` | `max_hosts` | `max_checks` |
|---|---|---|
| below 10 | refused: `rate_below_floor` | |
| 10 to 24 | 1 | 1 |
| 25 to 49 | 1 | 2 |
| 50 to 99 | 1 | 3 |
| 100 and above | 1 | 4 |

Because the rate itself is not capped, running OpenVAS is decided in the
engagement file, not at a prompt during the run:

- **Listed in `intensity.allow_uncapped`**: every OpenVAS action is
  pre-approved. `op06d plan`, the run brief, the activity stream's `gate` line
  and the report's gate reason say `pre-approved by the engagement (authorized_by <authorized_by>, <signed_scope_ref>): openvas has no packets-per-second cap; max_rps=<n> sets its limits to max_checks=<c>,max_hosts=1`; a `pre_approved` audit entry
  records the engagement, `authorized_by`, `signed_scope_ref`, the target and
  the limits; the Methodology repeats the sentence. Nobody is asked for this
  reason, and `--non-interactive` does not decline it. An action that needs
  approval for another reason as well (its risk at the approval threshold)
  still asks for that.
- **Not listed**: every OpenVAS action is refused before the gate as
  `deny: uncapped_not_authorized: openvas has no packets-per-second cap and the
  engagement does not list it in intensity.allow_uncapped`: no GMP session is
  opened and nothing reaches gvmd. The plan and the run brief show it as
  refused, and the report's Limitations list it under `openvas_not_run`.

## Run time and stopping

| Setting | Value |
|---|---|
| Least run time | 600 seconds. With less than 660 seconds (600 plus the stop lead) left before the window end, the action is refused as `window_too_short`. |
| Stop lead | 60 seconds: the deadline stop asks gvmd to stop the task 60 seconds before the window end. |
| Status poll | every 30 seconds |

A DVWA-sized target (one web port) takes about 6 minutes at `max_checks=2`.

The stop is GMP `stop_task` by task id, on its own connection. A stopped task
keeps the results it had, and OP-06D keeps them as partial results (the
action is `deadline_reached`, `interrupted` or `target_unresponsive`). A stop gvmd does not confirm
leaves the task recorded: the report's Limitations has
`openvas_stop_not_confirmed`, and `op06d runs --close <run_id>` asks gvmd to
stop it again, through the same socket and credential. Its answers are
`stopped`, `already stopped` (or done), or `not found on the service`.

### A target that stops answering during a scan

While the scan runs, the target health watchdog checks that the target still
answers: from 60 seconds in, every 30 seconds, a TCP connect to the ports nmap
found open and one `HEAD /` to a web service httpx confirmed, each round through
the gate ([orchestrator.md](orchestrator.md#the-watchdog)). The rounds run in
the status poll loop, so a round is sent at the first poll after it is due. When a
port refuses, or two rounds in a row get no answer, OP-06D asks gvmd to stop the
task as for the window end. The results gvmd had are kept and labelled
partial (coverage `stopped_by` `watchdog`), the action is `target_unresponsive`,
and the address is quarantined for the rest of the run.

## Results and findings

- Every result is mapped back to the pinned address before OP-06D keeps it:
  its host, and the stand-in wherever its text names it. A result whose text
  shows the gateway's inside address starts with
  `Seen through the OP-06D egress gateway (<address>).` and marks the address
  where it appears. The evidence store, the report, the gate and the audit
  log name real addresses only; the mapping is in the allowlist's audit
  entries.
- The results of two checks are left out of the findings, because OpenVAS
  reaches a target only through the egress gateway and they cannot describe
  the target:

  | Check | OID | Why |
  |---|---|---|
  | IP Forwarding Enabled - Active Check | `1.3.6.1.4.1.25623.1.0.147205` | it tests the next hop, which is always the gateway |
  | Traceroute | `1.3.6.1.4.1.25623.1.0.51662` | the gateway hides the real route |

  The report lists `openvas_results_left_out` once per run. The evidence store
  keeps each result (OID, name, host, port and detection text) as that
  issue's raw data.
- `Host Summary` (`1.3.6.1.4.1.25623.1.0.810003`) is a finding without the
  `traceroute:` part of its detection text.
- Results are read with a QoD (quality of detection) of 70 or more,
  Greenbone's default filter. Lower ones are not reported; after the scan,
  one more `get_results` (QoD 0 and up, one row, no details) counts them. If
  that count fails, they are "not counted" and the action carries on.
- Otherwise one finding per result in the evidence store: the same NVT on two ports is
  two findings, and one outdated server can give many overlapping CVE findings.
  The report merges some of them (see **Findings** under
  [In the report](#in-the-report)).
- Each finding has the NVT's name and OID, the host and port, Greenbone's CVSS
  score and vector, the QoD, the CVE references, CERT-Bund and DFN-CERT
  advisory ids, the solution and its type, and Greenbone's detection text.
- Severity is Greenbone's CVSS score in Greenbone's bands:

  | CVSS | Severity |
  |---|---|
  | 9.0 to 10.0 | Critical |
  | 7.0 to 8.9 | High |
  | 4.0 to 6.9 | Medium |
  | 0.1 to 3.9 | Low |
  | 0.0 (Log) | Info |

- At most 1,000 results per action are kept; past that the action is
  `results_truncated` and Limitations has `openvas_results_truncated`.

### The login attempt

The scan guesses no credentials and uses none to gain access. To identify a service,
OpenVAS's checks can make a login attempt with a fixed dummy account (user
`OpenVASVT`): `SSH Server type and version` (`1.3.6.1.4.1.25623.1.0.10267`)
does this on an SSH service. It leaves a failed login in the target's logs and
can trigger an automatic block, which can also make later results incomplete.
Tell the client before the run.

## In the report

**Methodology**'s approach text says, once an OpenVAS scan was started in the
run, that no credentials were guessed, that none were used for access, and that OpenVAS's
checks can make a login attempt. When a stored result of the SSH check says that it
concluded from a connection attempt with credentials, the text names the host and
port. It never repeats the check's detection text, which comes from the target.

**Methodology** has an `openvas` heading with:

- the scan config: its full name and id, whether it was reused or created
  for this run, that it is the active tier, the families left out (the
  excluded and the intrusive ones, by name), the number of families, the
  family list version and its SHA-256, that each family is selected whole and
  growing and no new families are added;
- safe checks on and virtual-host expansion off, set over GMP when the config
  was created, and that gvmd does not report them back;
- the families in this feed's Full and fast that the list does not name;
- the feed versions gvmd reported (NVT, SCAP, CERT, GVMD_DATA) and the GMP
  version gvmd speaks (`get_version` answers the protocol version, not
  gvmd's own), as `(GMP 22.7)`;
- the load settings (`max_hosts`, `max_checks`) and that there is no
  packets-per-second cap, and the pre-approval sentence (who authorized it, the
  signed scope reference, the limits);
- the QoD threshold, how many results below it were not reported, and the
  severity bands;
- the Greenbone Community Feed's ODbL notice, and the CERT-Bund and DFN-CERT
  notices when a finding carries their advisories;
- the egress gateway: the allowlisted addresses, the list's SHA-256 and expiry
  and what happened to it at close; the check at the brief, with its verdict
  and each probe's result; and each address's own check.

**Assessment coverage**, per action:

```
172.31.77.11, openvas: OpenVAS scan of 172.31.77.11 on TCP port(s) 80 with the scan config OP-06D active v2 <hash8> (id <config id>, families sha256 <hash>), alive test Consider Alive, max_hosts=1, max_checks=2: <n> result(s) with a QoD of 70 or more; <m> below 70 not reported.
```

The end reads `; below 70 not counted` when gvmd's count could not be read.
The action's coverage record keeps the count as `results_below_qod`.

Two sentences follow when they apply:

```
<n> of the results read cannot describe the target and were left out (see Limitations & Notes).
TLS versions, cipher suites and certificates were checked on TCP port(s) 443.
```

The TLS sentence needs a result of `SSL/TLS: Version Detection`
(`1.3.6.1.4.1.25623.1.0.105782`), which OpenVAS gives for each TLS service it finds.
With one in the run, `TLS/SSL configuration review` is not under **Not performed**.
Without one, OpenVAS found no TLS service and the item stays there. `authenticated
testing` always stays there.

The approach text, the TLS sentence and the **Not performed** list are worked out when
the report is built, so `op06d report` gives them for a stored run too.

**Tool versions**: the Methodology's tools list shows
`OpenVAS (GMP <version>, NVT feed <version>)` and Assessment Activity's tool
versions line `openvas_gmp=<version>, openvas_nvt_feed=<version>`, from what
gvmd reported during the run.

**Findings**: each with its CVSS, CVSS vector, QoD, NVT, solution, CVEs and
references. The report merges duplicates with the bundled rule file
(`finding_merge.json`,
[Merged findings](operator-runbook.md#merged-findings)):

- OpenVAS version checks of Apache HTTP Server or PHP for the same installed
  version on the same host and port (results whose detection text reads
  `Installed version: <version>`) become one finding, for example `Outdated
  Apache HTTP Server 2.4.25`, with the union of their CVEs, the highest severity
  and CVSS of them, and the results listed under it.
- Detection results are matched by NVT OID, not by name. `Apache HTTP Server
  Detection Consolidation` (`1.3.6.1.4.1.25623.1.0.117232`) and `PHP Detection
  Consolidation` (`1.3.6.1.4.1.25623.1.0.171722`) join nmap's and nuclei's findings
  of the product named on their `CPE:` line on the same port, for example in one
  `Apache HTTP Server <version> detected` finding. gvmd reports these two on
  `general/tcp`, with no port: they join the findings on the port their detection
  text names in its one `Location: <port>/<tcp|udp>` line (for example `Location:
  80/tcp`). With no Location, several, or one that does not parse, they merge only
  with other results on the same host without a port. `HTTP Server type and version`
  (`1.3.6.1.4.1.25623.1.0.10107`) and `HTTP Server Banner Enumeration`
  (`1.3.6.1.4.1.25623.1.0.108708`) join only when their banner names the product.
  Each tool's version is shown; differing versions are kept, not resolved.
- Every other result, such as `OS End Of Life Detection` (reported on
  `general/tcp`) or `Cleartext Transmission of Sensitive Information via HTTP`,
  stays its own finding.

**Limitations & Notes**:

| Kind | When |
|---|---|
| `openvas_rate_not_capped` | any OpenVAS scan ran: the request rate was not capped, only `max_hosts` and `max_checks` |
| `openvas_may_disrupt` | any OpenVAS scan ran: its checks can exhaust or crash fragile services |
| `openvas_results_left_out` | a scan gave a result of a check that cannot describe the target ([Results and findings](#results-and-findings)): which checks and why, and that IP forwarding and the network route were not assessed; once per run |
| `openvas_not_run` | refused before it ran (no open ports, `max_rps` below 10, not listed in `intensity.allow_uncapped`, or an egress refusal), or the scan never started: gvmd not ready, no connection or login, a GMP call refused, or a same-named config that fails the check; the entry has gvmd's answer |
| `openvas_failed` | the scan failed after it started; the entry has the error, and the results read before it are kept and marked partial |
| `openvas_stop_not_confirmed` | a stop gvmd did not confirm; the scan may still be running |
| `openvas_results_truncated` | more than 1,000 results |

A stopped scan is also listed under Assessment Activity as an action that did
not complete, with its partial results marked.

## Audit log

The long-running events ([long-running-tools.md](long-running-tools.md#audit-events)):
`scan_started` (with `facts`: the feed versions, the GMP version, the config,
the ports, the alive test, the QoD threshold and the limits), `scan_progress`,
`scan_stopped` or `scan_finished` (with `facts`: `results_total`, the
results with a QoD of 70 or more, and `results_below_qod`, the number below,
or `not counted`, and `results_left_out` when results were left out), then `action_executed`, then
`scan_cleanup`.

The egress events, with tool `egress_gateway` or `egress_probe`:

| Event | When | Parameters |
|---|---|---|
| `egress_allowlist_loaded` | at run open; `allowed` false when the list was not loaded | `addresses`, `map` (stand-in to address), `sha256`, `expires`, `stand_ins` (the pool), `socket`, and `error` when it failed |
| `egress_check` | at the brief (`phase: brief`), and once per address after RUN NOW (`phase: in_scope`, with the action's target and iteration) | `verdict`, `probes` (label, address, port, result, detail, what it must be), `socket` |
| `egress_allowlist_cleared` | at run close, and from `op06d runs --close` (`by: runs --close`) | `sha256`, `map`, `cleared`, `socket` |

The GMP password never appears in the audit log, the evidence
store, the report, the activity stream or an error: the log records the
credential's `ref` only, and the endpoint as `gmp:<user>@unix:<socket path>`.

## Licences

python-gvm is GPL-3.0-or-later, which may be combined with OP-06D's
AGPL-3.0-or-later. Greenbone's Community Feed data is under the Open Database
License (ODbL) v1.0; the report carries its notice, and the CERT-Bund and
DFN-CERT notices when their advisories appear. [NOTICE](../NOTICE) lists them.

## Known limits

- **The rate is not capped.** `max_checks` bounds concurrency, not packets.
- **It can crash a fragile service.** In the lab, OpenVAS exhausts OWASP Juice
  Shop's memory, so Juice Shop is out of scope for OpenVAS there.
- **The family list follows the feed.** A family the feed renames or adds is
  not scanned until the list names it; the report names those families.
- **Unauthenticated only.** No credentials are given to OpenVAS for the
  target, so local security checks do not run. Its checks can still make a
  [login attempt](#the-login-attempt) with a dummy account.
- **No IP forwarding check and no route.** Both describe the egress gateway,
  not the target, so their results are left out.
- **gvmd must be reachable on the host.** OP-06D reaches gvmd only through its
  Unix socket; a remote gvmd over TLS or SSH is not supported.
- **IPv4 only, at most 125 addresses per run.** The stand-in pool holds 126
  addresses, and one stays unlisted for the check.
