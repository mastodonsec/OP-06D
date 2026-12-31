# httpx tool plugin

Module: [`src/op06d/plugins/httpx.py`](../src/op06d/plugins/httpx.py) ·
Tests: [`tests/test_httpx_tool.py`](../tests/test_httpx_tool.py) ·
Fixtures (real httpx output from the lab): `tests/fixtures/httpx_*.jsonl`

## Purpose

httpx probes the open TCP ports nmap found and says, per port, whether it
answers HTTPS, HTTP or neither. For a port that answers, it records the status
code, page title, `Server` header, detected technologies and, over HTTPS, the
TLS version, cipher and certificate subject, issuer and expiry.

This is ProjectDiscovery's httpx (<https://github.com/projectdiscovery/httpx>),
not the Python HTTP library that installs a command of the same name.

It is the first tool added as a plugin only: the wrapper, its parser, its
normalizer and its `ToolPlugin` are all in `op06d/plugins/httpx.py`, and its one
line in `op06d.registry.SHIPPED_PLUGINS` is the only other place OP-06D names it.
Like every tool, it is built only by `op06d.registry.build_tools` and run only
through `GatedToolbox.execute`
([plugin-boundary.md](plugin-boundary.md)).

## Where it sits in the plan

The fixed plan runs httpx once per listed host name, after nmap and before
ffuf and nuclei:

```
plan: 2 nmap + 2 httpx + 2 ffuf + 2 nuclei
[1/8] nmap juice-shop.lab (172.31.77.10) profile=service risk=ACTIVE_RECON: allowed
[2/8] httpx juice-shop.lab (172.31.77.10) probe the open TCP ports nmap found for this address in this run risk=ACTIVE_RECON: allowed
[3/8] ffuf juice-shop.lab (172.31.77.10) discover GET paths on the HTTP(S) services httpx confirmed for this target in this run, wordlist SecLists web paths (7411 entries) risk=ACTIVE_RECON: allowed
[4/8] nuclei juice-shop.lab (172.31.77.10) template checks on the HTTP(S) services httpx confirmed for this target in this run, or on ports 80 and 443 when there are none risk=ACTIVE_RECON: allowed
```

The HTTP(S) services httpx confirms are what ffuf works on
([ffuf-tool.md](ffuf-tool.md)), through the plugin's `http_services` hook.

Every host name listed for an address gets its own httpx action, on the open ports
the address's one nmap scan found. A listed IP gets one too when no listed name
resolves to it, or always with `intensity.name_and_ip: both`. An address
inside a listed range still gets its own httpx action, on the open ports the
range scan found there; httpx never probes a range itself.

The plan, `op06d plan` and the run brief say where the ports come from
("probe the open TCP ports nmap found for this address in this run"), not which
ports: those are known only once nmap has run. So the plan and its
`plan_sha256` are the same whatever nmap finds. The ports httpx was given are
recorded when it runs: in the `action_executed` audit entry
(`open_tcp_ports=3000`) and on the activity stream's `start` line.

The LLM planner can propose httpx too. It cannot choose the ports: httpx
takes no parameters, and the toolbox refuses any.

## How a probe flows

```
planner or fixed plan: {"tool": "httpx", "target": "juice-shop.lab", "parameters": {}}
   |
   v  GatedToolbox.execute
   |- no parameters allowed; target_problem / validate_parameters
   |- open ports       -> the open TCP ports this run's port scans recorded for the
   |                      address the gate pins (Gate.preview_decision: no rate slot,
   |                      no audit entry); none -> refused: no_open_ports
   |- window_refusal   -> window_too_short, sized for those ports (before the gate)
   |- Gate.check       -> window / scope / rate
   |- HttpxTool.run    -> identity check (-version), then the probe: argv list, no shell
   |- parse JSON lines -> one result per probed port; anything off the approved
   |                      address or ports is dropped and flagged
   |- sanitize         -> wrapped for the planner
   `- audit record     -> status, risk, output sha256, raw sha256, open_tcp_ports=...
```

### No open ports: the action is skipped and the report says why

When nmap found no open TCP port on the address, or no port scan of it
completed in this run (nmap failed, timed out or was refused), the toolbox
refuses the httpx action before the gate, with one of:

- `deny: no_open_ports: nmap found no open TCP ports on 172.31.77.10 in this run, so httpx had nothing to probe there`
- `deny: no_open_ports: no port scan of 172.31.77.10 completed in this run, so httpx had no open TCP ports to probe there`

The refusal is a denied `gate_decision` audit entry; it takes no rate slot and
asks no one. The report lists the action as denied in Assessment Activity, and
Limitations has an `httpx_not_run` row: "httpx on juice-shop.lab did not run:
nmap found no open TCP ports on 172.31.77.10 in this run, so httpx had nothing
to probe there."

## The gate rules, for httpx

| Rule | What the wrapper does |
|---|---|
| Only the pinned address | The argv carries the IP the gate pinned: `-u <ip>`, and `-allow <ip>` limits httpx to it. httpx resolves nothing. A hostname target reaches httpx only as `-H "Host: <name>"` and `-sni <name>`, so the right virtual host answers; it is never a connection target. |
| Only this run's open ports | `-p` is the sorted list of open TCP ports earlier actions of this run found on that address. The planner cannot set it. |
| Rate | `-rl <max_rps>` from `intensity.max_rps`; `-t` (concurrent requests) is `min(max_rps, 10)`, at least 1, as for nuclei. `-timeout 10 -retries 1` per request. |
| Redirects | Never followed: no `-fr`/`-fhr`. The `Location` header is recorded (`-location`). |
| Environment | Only the tool-environment allowlist, with `HOME` and `XDG_CONFIG_HOME` set to a fresh per-run directory that is removed afterwards, and `-config` pointing at an empty file there, so no ambient httpx or ProjectDiscovery configuration or credentials are read. `-disable-update-check` always; `-no-stdin`. |
| Identity | Before the probe, `run` runs `httpx -version -disable-update-check -no-color` and refuses (status `httpx_not_projectdiscovery`) unless the output has a line that is exactly `projectdiscovery.io` and one `[INF] Current Version: v<x.y.z>` line. Text that only contains `projectdiscovery.io` inside another line or a URL does not count, and the Python library's `httpx` command fails this check. The image build and the lab harness apply the same rule (`op06d.plugins.httpx_identity`), with the pinned version. |
| Window | Refused before the gate when the probe would not finish in the time left, sized for the ports it would probe (below). The subprocess timeout is capped at the deadline. |
| Output | Treated as untrusted like every tool's: secrets are redacted and the planner sees only the sanitized findings. |

The argv for Juice Shop in the lab:

```
/usr/local/bin/httpx -config <run home>/config.yaml -u 172.31.77.10 -p 3000 -allow 172.31.77.10 -json -silent -no-color -no-stdin -disable-update-check -probe -sc -title -server -td -tls-grab -location -ct -cl -rl 50 -t 10 -timeout 10 -retries 1 -H Host: juice-shop.lab -sni juice-shop.lab
```

`-probe` makes httpx print a `failed: true` line for a port that answers
neither HTTPS nor HTTP, so every probed port has a result.

### The window bounds every call

The estimate is the worst case: each port answers neither scheme, so HTTPS and
then HTTP each time out twice (one retry), `-t` ports at a time, plus 15 s for
the version check and start-up: `15 + ceil(ports / t) x 40` seconds. One port
needs 55 s; 25 ports at `-t 10` need 135 s. With less time left than that,
the action is refused as `window_too_short` before the gate. The subprocess
timeout is twice the estimate, at most 600 s, capped at the time left; if it
fires at the deadline the status is `deadline_reached`.

## Where the binary comes from

The image installs ProjectDiscovery's httpx v1.13.1 at `/usr/local/bin/httpx`
from the release zip for its architecture (amd64 or arm64), verified against
the SHA-256 in the release's checksums file at build time; the build also
checks the binary's `-version` output. `OP06D_HTTPX` names that path, since the
image's Python environment comes first on `PATH`. The toolchain file records
`httpx`, so `op06d version` prints `httpx 1.13.1 (ProjectDiscovery)` and the
report lists the version that ran ([container.md](container.md)).

From source, OP-06D runs the `httpx` on `PATH`, or the path in `OP06D_HTTPX`;
`--httpx-version` records its version in the report.

## Output

`run` returns `ToolOutput(findings, raw, status)`. The raw output is httpx's
JSON lines, kept as evidence. `findings`:

```json
{
  "scanner": "httpx", "version": "1.13.1",
  "target": "172.31.77.10", "target_hostname": "juice-shop.lab",
  "ports": [3000],
  "results": [
    {"answered": true, "port": 3000, "url": "http://172.31.77.10:3000", "scheme": "http",
     "status_code": 200, "title": "OWASP Juice Shop", "server": "", "technologies": [],
     "content_type": "text/html", "content_length": 9984, "location": ""}
  ],
  "summary": {"ports": 1, "https": 0, "http": 1, "no_http": 0, "unparsed_lines": 0, "off_target": 0},
  "coverage": {"ports": [3000], "follows_redirects": false}
}
```

One result per probed port: an answer wins over a failure, HTTPS over HTTP. A
port with no answer is `{"answered": false, "port": 22, "error": "..."}`. Over
HTTPS a result also carries `tls`: `tls_version`, `cipher`, `subject_cn`,
`subject_dn`, `issuer_cn`, `issuer_dn`, `not_before`, `not_after`, `sni`,
`subject_an`, and `self_signed`, `mismatched`, `expired` when httpx reports
them. Strings are clipped.

A failed httpx record on the pinned address carries no response, so it is never
off-target: it belongs to the port its `input` names, else to its own port when
that was probed. httpx 1.13.1 names neither for port 80 (it reports
`https://<ip>:443`, the scheme's default port), so such a failure goes to every
probed port that has no record of its own. An answer from a port or host that
was not probed is still removed as off-target.

Statuses: `ok`, `invalid_input`, `httpx_not_found`, `httpx_not_projectdiscovery`,
`window_too_short`, `timeout`, `deadline_reached`, `exec_failed`,
`output_too_large` (over 5 MB), `httpx_failed` (non-zero exit; the message
quotes httpx's own fatal or error line), `malformed_output` (only non-JSON
lines), `off_target_activity` (results for another host or port were removed),
`wrapper_error`. `run` never raises.

## Findings

Each port that answered is one informational finding (category `service`),
for example `HTTP 200 on 3000/tcp - OWASP Juice Shop`. The report shows its
status, title, `Server` header, technologies, the redirect target (not
followed) and, over HTTPS, the TLS version and cipher and the certificate's
subject, issuer, expiry and whether it is self-signed or does not match the
name requested. A redirect is also described in the finding: "It redirects to
login.php; the redirect was recorded, not followed."

In the report, a port's finding (`HTTP <status> on <port>`) is never merged: it
states the service's response, not one product. When other tools' findings of a
product on the same host and port are merged, for example into `Apache HTTP Server
<version> detected` or `PHP <version> detected`, and httpx's technologies name that
product, the merged finding cites them under **Also seen by httpx** with the httpx
finding's id, and the httpx finding is still reported on its own
([Merged findings](operator-runbook.md#merged-findings)).

Limitations notes from httpx:

| Kind | When |
|---|---|
| `httpx_port_unreachable` | a probed port refused or reset httpx's connection, or the connection got no reply (no route to host, connect timeout), so it was not assessed |
| `httpx_no_answer` | a probed port sent httpx no answer before its timeout (`context deadline exceeded`: the address may be gone, or the service took the connection and never answered), so it was not assessed |
| `httpx_no_http` | a probed port answered, but neither as HTTPS nor as HTTP, so it was not assessed as a web service |
| `httpx_not_run` | the action was skipped: no open ports from this run (above) |
| `redirect_not_followed` | a port's base URL redirects on the same host; the pages behind it were not assessed (listed once per run, also when nmap's http-title saw the same redirect) |
| `redirect_target_not_assessed` | a redirect to a host outside the scope |
| `httpx_failed`, `httpx_unparsed_lines`, and the error statuses above | the probe failed or its output was not fully read |

The report's Assessment coverage line for an httpx action comes from the
plugin: "HTTPS and HTTP probe of 1 open TCP port(s) found by this run's port
scan (3000): status code, page title, Server header, technologies, and TLS
version, cipher and certificate over HTTPS. HTTP redirects are not followed."

## Default answers

httpx's status, page title and certificate subject on a port are what the report
reads to tell that a service gave only a default answer (`web_facts` in the
plugin, the rules in
[`default_answer.py`](../src/op06d/default_answer.py)). The root must have
answered 404 or 421, with ffuf having completed there without a path or with a
proxy's default certificate, or have a web server's known default page with ffuf
having completed there without a path. The known titles and certificate names are
one list in that module, each with its source, and are compared exactly. The
statement never prints the title or the certificate name a target sent; the httpx
finding still shows both. The report names the service in its Executive Summary and
in Limitations as `default_answer_only`
([operator-runbook.md](operator-runbook.md#read-limitations-before-calling-a-target-clean)).

## The cleartext-HTTP rule uses httpx

The severity mapping's rule for web services served over HTTP without TLS
([nmap-tool.md](nmap-tool.md#output)) rates nmap's port finding. httpx feeds it
in two ways, through the plugin's `http_observation`:

- **Identification.** A port nmap did not identify as HTTP counts when httpx got
  an HTTP answer there. Juice Shop on 3000 is the case: nmap guesses `ppp`
  from the port number; httpx gets the page. The finding's `HTTP` line says
  "identified as HTTP by httpx; nmap's service guess differs".
- **Redirect behaviour.** When nmap's http-title did not run, httpx's status
  and `Location` decide it: a redirect to an `https://` URL is not a cleartext
  finding; any other answer is content served over HTTP. nmap's http-title,
  when present, still decides.

An HTTPS answer from httpx on another port of the same host makes the
description say "Also served over HTTPS". The rule stays raise-only and
data-driven: httpx findings themselves stay informational. In the lab this
rates Juice Shop 3000 Medium (`cleartext-http-content`, content on a port
other than 80) and DVWA 80 Low (`cleartext-http-content-port-80`).

## Usage

```python
from op06d.tools import GatedToolbox, default_tools

tools = default_tools(eng)        # nmap, httpx and ffuf; nuclei with a template directory
toolbox = GatedToolbox(eng, gate, log, tools)
```

For tests, inject `runner`, `which` and `clock` into `HttpxTool`. Run the tests
(no real httpx is started):

bash / zsh:

```bash
uv run --extra dev pytest tests/test_httpx_tool.py
```

## Known limits

- httpx probes only the ports this run's port scans found open, so its
  coverage is nmap's: a web service on a port outside the nmap profile is not
  probed.
- An address that only a listed range covers, with no listed host or IP of
  its own, is not probed: the fixed plan runs httpx per listed address.
- The identity check reads the version banner; it shows which program is on the
  path, not that the binary is unmodified. The image's checksum verification
  is what pins the binary.
- Only listed host names are requested. Sites served on an address under names the
  scope does not list are not probed.
- The base URL of each port is requested once per scheme; httpx follows no
  links and requests no other paths.
