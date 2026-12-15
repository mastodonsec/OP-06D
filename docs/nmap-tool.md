# nmap tool wrapper

Modules: [`src/op06d/nmap_tool.py`](../src/op06d/nmap_tool.py) ·
[`src/op06d/tools.py`](../src/op06d/tools.py) ·
Tests: [`tests/test_nmap_tool.py`](../tests/test_nmap_tool.py) ·
Fixture: [`tests/fixtures/nmap_service_scan.xml`](../tests/fixtures/nmap_service_scan.xml)

## Purpose

The first real tool behind `GatedToolbox` (see [orchestrator.md](orchestrator.md)).
It lets the orchestrator run an nmap scan against a **gate-approved** target and
get **structured findings**, with the raw XML kept separately as evidence.

Nothing outside the toolbox constructs or calls it: its plugin,
`op06d.plugins.nmap`, is the only module that imports `op06d.nmap_tool`, and only
`op06d.registry.build_tools` builds it, through that plugin (tests assert both;
see [plugin-boundary.md](plugin-boundary.md)). By the
time `NmapTool.run` is called the action has already passed
`validate -> destructive check -> refusal_for -> Gate.check -> approval`.

## Scope of the wrapper

**In scope:** the nmap `Tool`, argv construction, XML parsing, per-invocation
risk, error handling, and the toolbox features it needed (per-invocation
risk/destructiveness, parameter validation hook, secret redaction, structured
`ToolOutput`).

**Not here:**

| Concern | Where |
|---|---|
| httpx, ffuf and nuclei wrappers | [httpx-tool.md](httpx-tool.md), [ffuf-tool.md](ffuf-tool.md), [nuclei-tool.md](nuclei-tool.md) |
| Normalizing findings into the report schema | the normalizer, `op06d.normalize` |
| Persisting raw output as evidence | the evidence store, `op06d.evidence` |
| Real lab to validate against a live nmap | [lab/RUNBOOK.md](../lab/RUNBOOK.md) |

## How a scan flows

```
planner: {"type":"action","tool":"nmap","target":"203.0.113.5","parameters":{"profile":"service","ports":"22,80,443"}}
   |
   v  GatedToolbox.execute
   |- allowed parameters only (profile, ports, scripts); NmapTool.validate_parameters
   |- risk_for(params)  -> invocation risk;   destructive_for(params)
   |- refusal_for, window_refusal -> profile_too_slow, window_too_short (before the gate)
   |- Gate.check        -> window / scope / rate
   |- approval          -> if invocation risk >= threshold (default INTRUSIVE)
   |                       or more ports per host than approve_ports_over (default 1000)
   |- NmapTool.run      -> argv list, no shell, -oX -, --max-rate <max_rps>,
   |                       timeouts capped at the time left before the deadline
   |- parse XML         -> structured findings   (raw XML kept as evidence)
   |- sanitize findings -> wrapped for the planner
   `- audit record      -> status, risk, output sha256, raw sha256
```

## Parameters

The planner can set exactly three, none of which can carry a host:

| Parameter | Values | Notes |
|---|---|---|
| `profile` | `ping`, `quick`, `default` (default), `service`, `full`, `aggressive` | see table below |
| `ports` | e.g. `"22,80,8000-8100"`, each 1 to 65535 | only with profiles `default` and `service` |
| `scripts` | list of NSE **categories** | categories only: never script names, files, expressions or `--script-args` |

| Profile | nmap flags | Risk |
|---|---|---|
| `ping` | `-sn` | ACTIVE_RECON |
| `quick` | `-F` | ACTIVE_RECON |
| `default` | (none) | ACTIVE_RECON |
| `service` | `-sV` | ACTIVE_RECON |
| `full` | `-p- -sV` | ACTIVE_RECON |
| `aggressive` | `-A` | **INTRUSIVE** |

## Security properties

### argv, never a shell
`run_subprocess` calls `subprocess.run(argv, shell=False, stdin=DEVNULL,
timeout=...)` with a list. The command is always:

```
nmap -oX - --no-stylesheet -n --max-rate <max_rps> --host-timeout <sized>s <profile flags>
     [-p <ports>] [--script=<cat,cat>[,http-title]] -- <target>
```

`--host-timeout` is sized per call (see
[Host timeouts and timeout sizing](#host-timeouts-and-timeout-sizing)).
`http-title` is added by the wrapper on the `service` and `full` profiles
only (see [Redirect observation](#redirect-observation)).

The target is one argv element placed after `--`, so it can never be read as an
option. Before that the wrapper refuses (as `invalid_input`, without starting
nmap) any target that is not a hostname, IP or CIDR: shell metacharacters,
whitespace, newlines, leading `-`, comma lists, wildcards, and nmap octet ranges
such as `203.0.113.1-20` (which would scan many hosts).

### Parameter allow-list
`allowed_parameters = {profile, ports, scripts}`. The toolbox denies anything else
**before the gate** (e.g. `targets`, `iL`, `exclude`, `script_args`,
`extra_args`), and `validate_parameters` checks values against strict patterns.
`--script-args` is deliberately not exposed: scripts can add targets through
arguments like `newtargets`, which the gate would never see.

### Rate propagation
`NmapTool.from_engagement(engagement)` takes `intensity.max_rps` and always
passes it as `--max-rate`, so the packets nmap itself emits are bounded, not just
how often scans start. nmap's `--max-rate` is packets per second, which is at
least as strict as requests per second for a single probe type. `--min-rate` is
never passed.

### Risk comes from the invocation
`risk_for(parameters)` classifies the actual scan:

| Selection | Risk | Effect |
|---|---|---|
| plain / service / full / ping / quick, or categories `safe`, `default`, `discovery`, `version` | ACTIVE_RECON | runs after the gate (unless it scans more ports than `approve_ports_over`, below) |
| categories `vuln`, `intrusive`, `brute`, `auth`, `external`, `fuzzer`, `malware`, `broadcast`, or profile `aggressive` | **INTRUSIVE** | trips the operator-approval threshold |
| categories `dos`, `exploit` | **EXPLOIT** and destructive | needs approval **and** an engagement with `destructive: true` |

The highest of the profile and category risks wins. If `risk_for` fails, the
toolbox treats the action as EXPLOIT (the most dangerous).

### Approval by volume
A scan's risk tier does not grow with its port count, but its traffic and run
time do. So `approval_reason(parameters)` asks for operator approval when a call
scans more ports per host than the engagement's `intensity.approve_ports_over`
(default 1000), whatever its risk. The count is `port_count(parameters)`: the
ports the `ports` list expands to (ranges expanded, overlaps counted once), or
else the profile's count.

| Profile | Ports per host | Risk | Asks for approval with the default (1000) |
|---|---|---|---|
| `ping` | 0 | ACTIVE_RECON | no |
| `quick` | 100 | ACTIVE_RECON | no |
| `default` | 1,000 | ACTIVE_RECON | no |
| `service` | 1,000 | ACTIVE_RECON | no |
| `default` or `service` with `ports` | the listed ports | ACTIVE_RECON | when the list covers more than 1,000 ports (`1-65535` does) |
| `full` | 65,535 | ACTIVE_RECON | yes: `65535 ports > 1000` |
| `aggressive` | 1,000 | INTRUSIVE | yes, for its risk: `risk INTRUSIVE` |

An action can need approval for both reasons (`risk INTRUSIVE; 65535 ports >
1000`, e.g. `service` with `ports: 1-65535` and `scripts: [vuln]` at a `max_rps`
of 52 or more; below that it is refused as `profile_too_slow` before any prompt). The prompt,
the audit `gate_decision` and `approval` entries, the activity stream and the
report's Assessment Activity show every reason. The fixed planner's `service`
scans never reach the limit with the default; a high value such as `65535`
turns the rule off.

### Secrets never reach the audit log
The audit log is handed to clients as evidence. The toolbox redacts parameters
before they reach any audit record, approval request or loop record:

- keys a tool lists in `sensitive_parameters`, and
- any key that looks like a secret (matching `pass`, `secret`, `token`, `key`,
  `cred`, `auth`, `cookie`, `session`, `bearer`, `signature`, `otp`)

become `[REDACTED]`. This includes **refused** actions, so a password in a denied
request does not leak either. Non-secret values are kept. nmap itself needs no
credentials; the mechanism is generic for later tools. Secrets should still
never be given to the planner at all: give it a reference (for example a
vault path) instead of the value.

### Errors do not crash the loop
`run` never raises. Every failure returns a `ToolOutput` with a non-ok `status`
and a structured error that the loop feeds back to the planner as a tool error:

| Status | Cause |
|---|---|
| `invalid_input` | target or parameters rejected by the wrapper |
| `nmap_not_found` | nmap is not installed or not executable (clear message, nothing runs) |
| `timeout` | the subprocess exceeded this call's run timeout (`--host-timeout` + 60 s, at least `run_timeout_s`, default 900 s); partial output kept as evidence |
| `deadline_reached` | the run was cut off at its deadline (the authorization window end, or the LLM planner's wall-clock end); see [The window bounds every call](#the-window-bounds-every-call) |
| `window_too_short` | the estimate is longer than the time left before the deadline; nmap is not started. Through the toolbox it is a refusal before the gate, not a tool error |
| `profile_too_slow` | the scan cannot finish at the engagement's `max_rps` within `max_host_timeout_s` (default 3600 s); nmap is not started. The toolbox refuses such an action before the gate and the approval prompt (see [Host timeouts and timeout sizing](#host-timeouts-and-timeout-sizing)), so through the toolbox it is a refusal, not a tool error |
| `host_timeout` | every host that responded was skipped at `--host-timeout`; the result is also `degraded` |
| `resolution_failed` | nmap reported it could not resolve the target (defense in depth; `-n` means this should not occur in practice, see [Resolve-once](#resolve-once)) |
| `host_unreachable` | no host came up (down, filtered or unreachable) |
| `nmap_failed` | non-zero exit with no output |
| `malformed_output` | not valid nmap XML, or contains DTD entity declarations |
| `output_too_large` | over 5 MB |
| `exec_failed`, `wrapper_error` | OS error starting nmap; unexpected wrapper bug |

`NmapTool.check_available()` raises `FileNotFoundError` with an install hint; call
it at startup to fail early.

## Output

`run` returns `ToolOutput(findings, raw, status)`:

- `findings` is parsed, structured data (the planner sees only its sanitized
  form; the normalizer's `normalize_nmap` turns it into report findings):

```json
{"scanner": "nmap", "version": "7.94",
 "hosts": [{"status": "up", "addresses": [{"address": "203.0.113.5", "type": "ipv4"}],
            "hostnames": ["app.acme.com"],
            "ports": [{"port": 22, "protocol": "tcp", "state": "open", "reason": "syn-ack",
                       "service": {"name": "ssh", "product": "OpenSSH", "version": "8.9p1 Ubuntu 3ubuntu0.4",
                                   "extrainfo": "...", "cpe": ["cpe:/a:openbsd:openssh:8.9p1"],
                                   "method": "probed", "conf": 10}}]}],
 "summary": {"hosts_up": 1, "hosts_down": 0, "hosts_total": 1, "elapsed_seconds": 12.34,
             "scan_types": ["syn"]},
 "coverage": {"profile": "service", "protocol": "tcp", "ports": 1000, "ports_list": null,
              "service_detection": true, "os_detection": false, "default_scripts": false,
              "script_categories": [], "scripts": ["http-title"], "scan_types": ["syn"]}}
```

  `coverage` is what the call assessed. The evidence store keeps it per action,
  and the report's Assessment coverage section is written from it.

- `service.method` and `service.conf` say how nmap identified the service:
  `probed` when a probe response matched a fingerprint in nmap's probe database,
  `table` when nmap only looked the port number up; `conf` is nmap's confidence,
  0 to 10. The evidence store keeps every `service` field as nmap reported it.

- `raw` is the unmodified XML, kept in `ExecutionResult.raw_output` for evidence.

  The execution audit record carries `raw_sha256` so the log ties to it, plus
  `risk=` and the sanitized-output hash.

**How the report shows a service.** A probed match at `conf` 10 is confirmed;
anything else is a guess. The open-port finding's title states only what is
confirmed:

| nmap reported | Title |
|---|---|
| probed, conf 10, product and version | `Open 80/tcp - HTTP (nginx 1.18.0)` |
| probed, conf 10, no product | `Open 80/tcp - HTTP` |
| probed, conf below 10 | `Open 8080/tcp - HTTP` |
| table (port-number guess) | `Open 3000/tcp` |

`extrainfo` and CPEs are never in the title: they come from the probe database,
whose descriptions can themselves be guesses, even on a conf-10 match. The
finding's detail lines label them:

- `Product: <product> <version>` for a confirmed match;
- `nmap fingerprint description: <extrainfo>` for a confirmed match;
- `nmap CPE (from fingerprint): <cpe>, ...` for a confirmed match;
- `Possible: <product> <version>, <extrainfo> (nmap fingerprint guess, confidence <conf>/10)`
  for a lower-confidence probe, or `Possible: <name> (nmap port-number guess, confidence <conf>/10)`
  for a table guess;
- `nmap CPE (nmap fingerprint guess, confidence <conf>/10): <cpe>, ...` for a guess.

For example, nmap's probe database matches Go's default `404 page not found`
response as `Golang net/http server` with the description
`Go-IPFS json-rpc or InfluxDB API` and CPEs for Go, InfluxDB and go-ipfs, at
conf 10. The title reads `Open 80/tcp - HTTP (Golang net/http server)`; the
description and CPEs appear only in the labelled detail lines. A stored service
without `method` and `conf` shows `Open <port>/<proto> - <product> <version>`,
with `extrainfo` in the description line. The open-port finding's ID keys on the
host, port and protocol only, so it does not change when the fingerprint or
the script output does.

**How the report shows script output.** nmap script results are never findings
of their own. Each port's script results are kept in the open-port finding's
evidence (`scripts`, a list of `{id, output}` as the parser returned them) and
shown as detail lines on that finding:

- `HTTP title: <output>` for `http-title`, for example
  `HTTP title: Site doesn't have a title (text/plain; charset=utf-8).`;
- `nmap script <id>: <output>` for any other script, its lines joined with `; `
  and `(no output)` when nmap returned none.

A host's script results (nmap's `hostscript`, with no port) make one `info`
finding per host, titled `Host details (nmap)`, in category `script_output`,
with the same detail lines. Its ID keys on the host only. Script output for a
port with no open-port finding (a port that is not open) is listed under
Limitations as `nmap_script_without_open_port`, with the port, its state and
the script lines. A cross-host redirect is still a finding of its own; see
[Redirect observation](#redirect-observation).

**Web services served over HTTP without TLS.** Every open TCP port that serves
HTTP without TLS is rated on its open-port finding, from data the run already
collected. The bundled severity mapping's nmap rules
(`src/op06d/severity_mapping.json`, `source_tool: "nmap"`) do the rating.
A port counts when nmap named the service `http*` (`http`, `http-proxy`,
`http-alt` and the like), or when an httpx or nuclei result on the same host
and port has scheme `http`. Each tool's plugin says what its results show of
an HTTP response (`http_observation`, [plugin-boundary.md](plugin-boundary.md)).
httpx probes every open TCP port nmap found, so a web service on a port nmap
guesses as something else (Juice Shop on 3000, which nmap calls `ppp`) is
identified and rated. In both cases the port must not be TLS: a tunnel of `ssl`
or a service name starting with `https` is never rated.

What the run saw on the port decides the severity:

| Seen | Port 80 | Any other port |
|---|---|---|
| `http-title` ran and the base URL redirected to an `https://` URL (same host or another) | not rated | not rated |
| `http-title` ran and the base URL served content, or redirected to an `http://` or relative URL | Low | Medium |
| `http-title` did not run, and httpx's answer on the port was a redirect to an `https://` URL | not rated | not rated |
| `http-title` did not run, and httpx's answer on the port was content, or a redirect to an `http://` or relative URL | Low | Medium |
| a nuclei result tagged `panel` on that host and port over `http` | Medium | Medium |
| neither `http-title` nor httpx saw the answer | Info | Medium |

When more than one row applies, the highest severity wins. A rated finding
keeps its `finding_id` and takes category `misconfiguration`. It keeps nmap's
`info` in `source_severity` and the rule in `severity_rule`, as the nuclei
rules do ([nuclei-tool.md](nuclei-tool.md#severity-mapping)). A port the
rules do not rate keeps nmap's `info` and its open-port or service category.
The rules do not affect the cross-host redirect finding or the
`redirect_not_followed` limitation ([Redirect observation](#redirect-observation)).

The report shows a rated port as `Served over HTTP without TLS: <title>`,
with its Severity line (`nmap rated info; raised by OP-06D severity mapping:
<reason>` when the severity went up). The description says what was seen,
names any nuclei panel, and, on a port other than 80, asks you to confirm
with the owner whether the service is in use. When `http-title` did not run,
it describes what httpx saw; with neither, it says `Redirect behaviour not
checked`, and if only nuclei saw HTTP there, adds that nmap's `http-title` did
not run because nmap did not identify the service as HTTP. The detail lines add:

- `HTTP: identified as HTTP by httpx; nmap's service guess differs` (or
  `by nuclei`), when only that tool saw HTTP on the port (nmap's own guess
  stays on its `Possible:` line);
- `HTTPS: Also served over HTTPS; HTTP should redirect to it.`, when another
  port on the same host has tunnel `ssl` or an `https*` service name, httpx or
  nuclei got an HTTPS answer on another port of the host, or the base URL
  redirected to `https://`; otherwise
  `HTTPS: No HTTPS endpoint was found on this host.`;
- `Remediation: Serve this service only over HTTPS, or redirect HTTP to HTTPS; if it is not needed, disable it.`

The rules read nmap, httpx and nuclei results together, so the run applies them
once, after its last action and before it is closed (a stopped run too), and
updates the stored port findings. The `done` lines of the activity stream
come from each action's own results and show these ports as `info`; the run
summary and the report show the rated severity.

In the report, an open-port finding whose service nmap confirmed with a CPE (for
example `cpe:/a:apache:http_server:2.4.25` or `cpe:/a:openbsd:openssh:7.4p1`) merges
with nuclei's and OpenVAS's findings of the same CPE vendor and product on the same
port into one `<product> <version> detected` finding that lists each of them, with
the version each tool reported
([Merged findings](operator-runbook.md#merged-findings)). A port finding the rules
above rated, such as `Served over HTTP without TLS`, is never merged: it stays its
own finding. A guessed service never merges.

The parser uses the standard library after rejecting DTD entities and oversized
documents. Every string field is clipped (2000 characters; fewer for short
fields), and host, port and script counts are capped.

### Privilege-degradation surfacing

`summary.scan_types` records every `<scaninfo>` technique nmap actually used
(`syn`, `connect`, ... - empty for a profile with no port-scan phase, e.g.
`ping`). `warnings` is populated whenever stderr has content, not only on a
non-zero exit, so a successful-but-degraded run reports `status=ok` with a
signal rather than none.

**Connect-scan fallback (every profile).** Without raw-socket privileges
nmap does not fail: it uses a TCP connect scan instead of a SYN scan, and its
host discovery only tries TCP connections to ports 80 and 443. Whenever
`scan_types` shows `connect` and no `syn` (and, for the `ping` profile, which
has no `<scaninfo>`, whenever the process is known to be unprivileged), the
result carries:

```json
{"degraded": true, "degraded_capabilities": ["syn_scan", "host_discovery"],
 "degraded_reason": "nmap ran without raw-socket privileges, so it used a TCP connect scan instead of a SYN scan, and host discovery used only TCP connections to ports 80 and 443: hosts without either port open may have been reported as down. ..."}
```

so the report's Limitations say so. This covers host installs run as a
non-root user and the container image without `--cap-add NET_RAW --cap-add
NET_ADMIN` (see [container.md](container.md)). As root, or with those
capabilities in the image, the scan is a SYN scan and nothing is degraded.

**Raw scans as a non-root user (container image).** The environment variable
`OP06D_NMAP_RAW` names a copy of nmap carrying the file capabilities
`cap_net_raw,cap_net_admin`. `probe_nmap_privilege` selects it, and the
wrapper runs it with `NMAP_PRIVILEGED=1`, only when the process is not root,
`no_new_privs` is off and the capability bounding set holds both NET_RAW and
NET_ADMIN; otherwise the plain nmap runs. The probe is injectable
(`NmapTool(privilege=...)`), so tests do not depend on who runs them.

**Environment.** nmap's whole environment is built by
`op06d.tools.tool_environment`: only `PATH`, `LANG`, `LC_ALL`, `LC_CTYPE`, `TZ`,
`TMPDIR`, `TEMP`, `TMP` and, on Windows, `SYSTEMROOT`, `WINDIR` and `PATHEXT`
are copied from OP-06D's environment (each only when set). `HOME` is a fresh,
empty directory created for the run and removed after it, so no `~/.nmap` can
change nmap's data files or NSE scripts. `NMAP_PRIVILEGED=1` is added when the
capable copy runs, and `NMAP_PRIVILEGED` is passed on as set when the operator
set it (the privilege probe then counts nmap as privileged). Nothing else
reaches nmap: no API key, token, proxy variable or `NMAPDIR`.

**OS detection.** The `aggressive` profile implies `-O` (OS detection), which
needs root/raw-socket privileges. Running unprivileged, nmap falls back to a
connect scan and simply omits OS detection, still exiting 0 with valid XML
(with the pinned nmap 7.93, **stderr is empty** in both the privileged and
unprivileged case, so there is no warning text to rely on for this specific
fallback). The result then adds
`os_detection`:

```json
{"degraded": true, "degraded_capabilities": ["syn_scan", "host_discovery", "os_detection"],
 "degraded_reason": "nmap ran without raw-socket privileges, ... OS detection (requested via the 'aggressive' profile) was not performed: the scan fell back from a SYN to a connect scan (scaninfo type=connect) - likely running without root/raw-socket privileges."}
```

`status` stays `"ok"` - a reduced-fidelity scan is not itself a tool failure,
it is a fidelity signal. The OS-detection trigger is structural (`aggressive` profile +
`scaninfo` type fell back to `connect` + no host carries an `os` result) OR a
literal root-privilege warning on stderr, should some other nmap build print
one; either is sufficient alone. A missing `os` element that is **not**
accompanied by either signal (e.g. a privileged SYN scan that simply could
not fingerprint the OS from the available ports) is left alone - that is not
a privilege problem and must not be reported as one.

`normalize_nmap` turns `degraded` into a `NormalizationIssue`
(`kind="nmap_degraded"`), so it reaches the evidence store and the client
report's Limitations section automatically, with no report-layer change
needed.

### Host timeouts and timeout sizing

**Detection.** When a host is still being scanned at `--host-timeout`, nmap
skips it, exits 0 and writes the host to the XML as up with
`timedout="true"` and no `<ports>`. With `-oX -` the "Skipping host ... due to
host timeout" line is not printed, so the attribute is the only signal. The
parser records it as `timed_out: true` on the host and
`summary.hosts_timed_out` (both present only when a host timed out). The
wrapper then sets:

```json
{"degraded": true, "degraded_capabilities": ["port_scan", "service_detection"],
 "degraded_reason": "nmap skipped 1 host(s) (192.0.2.10) at --host-timeout 710s before the scan finished (profile 'service', 1000 ports per host, max_rps 5). No port or service results were recorded for them, so the absence of findings does not mean no ports are open."}
```

`service_detection` is listed for the profiles that run `-sV` or `-A`. If at
least one host completed, `status` stays `"ok"` and that host's ports are
reported as usual. If every host that responded timed out, `status` is
`"host_timeout"` with a structured error, so the planner sees a failed scan
and not a host with no open ports. Either way `normalize_nmap` emits the
`nmap_degraded` issue, which reaches the report's Limitations. When the status
is `host_timeout`, the `host_timeout` issue names the same hosts, so the report
lists only the `nmap_degraded` entry; the evidence store keeps both.

The report adds the remedy to that entry, because it depends on the planner.
With the fixed planner, which always runs the `service` profile:
`Raise the engagement's max_rps, and if the scanning host is a VM, check that it uses bridged networking, not the hypervisor's NAT.`
With the LLM planner:
`Rerun with fewer ports (the 'quick' profile or a 'ports' list) or a higher max_rps, and if the scanning host is a VM, check that it uses bridged networking, not the hypervisor's NAT.`
The network check is
[If the scanning host is a VM, bridge it](operator-runbook.md#if-the-scanning-host-is-a-vm-bridge-it).
The report's Executive Summary also names each skipped host as a coverage gap,
and when every nmap action lost its results, Tools used marks nmap as not
completed.

**Sizing.** `--max-rate` paces the port scan, so the time a scan needs
depends on the port count and `max_rps`. Per call:

```
ports     = ping 0 | quick 100 | default, service, aggressive 1000 | full 65535
            (with 'ports': the number of ports listed, ranges expanded)
estimate  = ceil((ceil(ports * 2 / max_rps) + allowance) * 1.25) + 60
allowance = 120 s for -sV, 300 s for -A, plus 180 s when 'scripts' is given
--host-timeout     = max(host_timeout_s, estimate)          # host_timeout_s defaults to 300
subprocess timeout = max(run_timeout_s, --host-timeout + 60) # run_timeout_s defaults to 900
```

Both are then capped by the time left before the deadline (see
[The window bounds every call](#the-window-bounds-every-call)).

| Profile | `--host-timeout` at `max_rps` 5 | at 20 | at 50 |
|---|---|---|---|
| `ping`, `quick` | 300 s | 300 s | 300 s |
| `default` | 560 s | 300 s | 300 s |
| `service` | 710 s | 335 s | 300 s |
| `aggressive` | 935 s | 560 s | 485 s |
| `full` | refused | refused | 3488 s |

If the estimate is above `max_host_timeout_s` (constructor argument, default
3600 s) the action is refused as `profile_too_slow`; the message names the
profile, port count, rate, estimate and limit, and suggests the `quick`
profile, a shorter `ports` list or a higher `max_rps`. The toolbox asks the
wrapper's `refusal_for(parameters)` hook after the destructive check and before
the gate, so the refusal is a `gate_decision` entry with `allowed: false`
(`deny: profile_too_slow: ...`): no gate check, no rate-limit slot, no approval
prompt and no `approval` entry, even when the scan would need approval (`full`
does, for its port count). The planner is told the action was refused and why.
`run` refuses the same call again (status `profile_too_slow`, nmap not
started) as defence in depth. It is not in `validate_parameters` because it
depends on the rate and not on the parameter values alone. At `max_rps` 50,
`full` fits (3488 s) but `full` with `scripts` does not (3713 s). The estimate is per host: a CIDR target shares
`--max-rate` between the hosts nmap scans in parallel, so a range with many
live hosts can still hit `--host-timeout`; that is then reported as above.

### The window bounds every call

Each call has a deadline: the authorization window end, or the LLM planner's
wall-clock end when that is earlier
([gate-rate-and-window.md](gate-rate-and-window.md#the-window-bounds-every-action)).
The time left is the time to the deadline less 3 s, the stop grace.

- **Refused if the estimate does not fit.** When `estimate` is longer than the
  time left, the action is refused as `window_too_short`, through the
  wrapper's `window_refusal(parameters, seconds_left)` hook, asked after
  `refusal_for` and before the gate: a `gate_decision` entry with
  `allowed: false`, no rate-limit slot, no approval prompt, and the same line
  in `op06d plan` and the run brief. The message names the profile, port
  count, rate, estimate and time left, and suggests the `quick` profile, a
  shorter `ports` list or a longer window. `run` refuses the same call again
  (status `window_too_short`, nmap not started). Every nmap call needs at
  least 60 s (the estimate's fixed slack); at `max_rps` 50, `quick` needs
  about 65 s and `service` about 260 s.
- **Timeouts capped.** Otherwise the subprocess timeout is capped at the time
  left, and `--host-timeout` is kept below it by what the estimate leaves of
  it, at least 5 s and at most 60 s, so nmap reaches `--host-timeout` and
  writes its XML before the process is stopped.
- **Cut off at the deadline.** If the capped subprocess timeout fires, or nmap
  is still running at the deadline and is stopped there, the action ends with
  status `deadline_reached`. Its partial XML is not used as findings, and the
  report lists the action as stopped at the authorization window end.

A host timeout on a remote target can also come from the scanning host's network
rather than the port count or the rate. A VM behind its hypervisor's NAT slows raw
scans enough to hit `--host-timeout`, so fewer ports or a higher `max_rps` may not
help. Put the VM on bridged networking; see
[If the scanning host is a VM, bridge it](operator-runbook.md#if-the-scanning-host-is-a-vm-bridge-it).

### Redirect observation

**The fixed script.** The `service` and `full` profiles always run nmap's
`http-title` script: the wrapper appends it by name
(`FIXED_SERVICE_SCRIPTS`) after any categories the planner chose. It is never
a planner choice: `scripts` still accepts NSE categories only, so the planner
cannot add, remove or swap a script name. `aggressive` (`-A`) already runs the
`default` category, which includes `http-title`. The other profiles do not run
it. The parser keeps the script's `redirect_url` element when nmap reports one.

**The finding and the Limitation.** When `http-title` reports a redirect to a
different host (an absolute or scheme-relative `Location` whose host is
neither the scanned IP nor the target hostname), `normalize_nmap` reports it
as a finding of its own, besides the `HTTP title` line on the port finding:

- an `info` finding titled `HTTP redirect to another host: <ip>:<port> -> <location>`
  (tag `http-redirect`, the location and the redirect host in its evidence);
- if the redirect host is not in the engagement scope (checked with the
  engagement's own scope rules, without resolving or contacting it), also a
  `redirect_target_not_assessed` issue, which the report lists under
  Limitations. It names the host and says to add it to the engagement scope if
  it belongs to the client and is covered by the signed authorization.

A same-host or relative redirect (another port or scheme on the scanned host
included) is shown only as the `HTTP title` line on the port finding, plus a
`redirect_not_followed` issue, which the report lists under Limitations. Its
wording depends on where the redirect goes:

- another path on the same scheme and port (relative, or absolute on the same
  origin):
  `http://203.0.113.10:80/ answered with a redirect to /login.php. Checks that read the base URL's response saw only the redirect; the pages behind it were not assessed. Templates that request their own paths were not affected.`
- another scheme or port on the same host:
  `http://203.0.113.10:80/ answered with a redirect to https://203.0.113.10/; checks were not run past the redirect.`
  The report then adds `https://203.0.113.10 was assessed by this run.` when a
  completed nuclei action in the run was given that scheme and port on the same
  host (its recorded `coverage.url`), and
  `https://203.0.113.10 is covered only if it is scanned separately.` otherwise.
  A nuclei action given the bare target does not count: nuclei chose the scheme
  and port itself, and the record does not say which.

The issue's raw data keeps `redirect` (`path` or `origin`), the base URL, the
location, the scanned host's names and, for `origin`, the target scheme, port
and origin. nmap 7.93's `http-title` reports `redirect_url` only when the base URL answered
with a redirect: `Requested resource was <location>` when it followed it (same
host and port), `Did not follow redirect to <location>` otherwise. nuclei does
not follow redirects at all, so in both cases its checks saw only the redirect
response.

**Never followed.** OP-06D records a cross-host redirect and does not follow
it. nmap does not either: `http-title` follows a redirect only within the
scanned host, and for any other host its output is
`Did not follow redirect to <location>`. The redirect target is never scanned
unless it is in scope and the planner proposes it as a target, which then goes
through the gate like any other action.

## Usage

```python
from op06d.tools import GatedToolbox, default_tools

toolbox = GatedToolbox(eng, gate, log, default_tools(eng), approver=my_approver)
```

`default_tools(eng)` builds the registered tools through `op06d.registry.build_tools`;
nmap's plugin builds `NmapTool` with `max_rps` taken from the engagement.
For tests, inject the process runner and the nmap lookup:

```python
NmapTool(20, runner=fake_runner, which=lambda name: "/usr/bin/nmap")
```

Run the tests (no real nmap is started):

bash / zsh:

```bash
uv run --extra dev pytest tests/test_nmap_tool.py
```

## Resolve-once

`run`/`build_argv` take an optional `hostname` keyword, set only by
`GatedToolbox` and only when `target` is the IP the gate resolved and pinned
for an originally-hostname action (see
[gate-rate-and-window.md](gate-rate-and-window.md#resolve-once)). nmap
never resolves anything itself: `-n` (disabling nmap's own forward *and*
reverse DNS) is always in `build_argv`'s output, for every profile, so a DNS
change after the gate's check cannot make nmap scan an address the gate never
saw.
`hostname`, when given, is only recorded in the result (`target_hostname`,
for the report); nmap has no vhost/SNI concept to preserve the way nuclei
does, so nothing else is done with it.

## Known limits

- **`tests/fixtures/nmap_service_scan.xml` is hand-written**, not captured
  from a live scan. It claims nmap 7.94 (`version="7.94"`), while the lab pins
  7.93, and its recorded command line predates `-n` and `--host-timeout`. The
  wrapper has been run against the pinned nmap 7.93 in the lab
  (`lab/RUNBOOK.md` Steps 8 and 9; the captures are in `lab/captures/`), and
  the three `tests/fixtures/nmap_http_title_*.xml` fixtures (redirect observation) are real
  nmap 7.93 captures with only the address (and port) rewritten.
- Some options (`-A`, OS detection, SYN scans) need root or administrator rights;
  without them nmap falls back or fails, and the failure comes back as a tool
  error.
- `tests/fixtures/nmap_host_timeout.xml` is hand-written in nmap 7.93's format
  (the live run's raw XML was not kept, only its hash).
- The secret-key pattern is name-based. A secret in a parameter with an innocuous
  name is not detected, which is why secrets must not be given to the planner.
- The wrapper is a plain Python `Tool` behind the toolbox; its output is plain text/XML.
