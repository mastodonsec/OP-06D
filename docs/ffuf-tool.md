# ffuf tool plugin

Module: [`src/op06d/plugins/ffuf.py`](../src/op06d/plugins/ffuf.py) ·
Identity rule: [`src/op06d/plugins/ffuf_identity.py`](../src/op06d/plugins/ffuf_identity.py) ·
Wordlist: [`src/op06d/plugins/ffuf_wordlists/`](../src/op06d/plugins/ffuf_wordlists/) ·
Tests: [`tests/test_ffuf_tool.py`](../tests/test_ffuf_tool.py) ·
Fixtures (real ffuf output from the lab): `tests/fixtures/ffuf_*.json`

## Purpose

ffuf (<https://github.com/ffuf/ffuf>) requests a fixed list of paths on a web
service and reports the ones that answer as something other than a missing
page. OP-06D uses it for GET path discovery on the HTTP(S) services httpx
confirmed in the same run: exposed directories, metrics and API description
endpoints, version-control and environment files, backups.

It is added as a plugin only: the wrapper, its parser, its normalizer and its
`ToolPlugin` are in `op06d/plugins/ffuf.py`, and its one line in
`op06d.registry.SHIPPED_PLUGINS` is the only other place OP-06D names it. Like
every tool, it is built only by `op06d.registry.build_tools` and run only
through `GatedToolbox.execute` ([plugin-boundary.md](plugin-boundary.md)).
Its risk is `ACTIVE_RECON`.

## Where it sits in the plan

The fixed plan runs ffuf once per listed host name, after httpx and before
nuclei:

```
plan: 2 nmap + 2 httpx + 2 ffuf + 2 nuclei
[1/8] nmap dvwa.lab (172.31.77.11) profile=service risk=ACTIVE_RECON: allowed
[2/8] httpx dvwa.lab (172.31.77.11) probe the open TCP ports nmap found for this address in this run risk=ACTIVE_RECON: allowed
[3/8] ffuf dvwa.lab (172.31.77.11) discover GET paths on the HTTP(S) services httpx confirmed for this target in this run, wordlist SecLists web paths (7411 entries) risk=ACTIVE_RECON: allowed
[4/8] nuclei dvwa.lab (172.31.77.11) template checks on the HTTP(S) services httpx confirmed for this target in this run, or on ports 80 and 443 when there are none risk=ACTIVE_RECON: allowed
```

A host listed by name and by IP gets one ffuf action, like nmap and httpx. An
address inside a listed range gets its own ffuf action; ffuf never works on a
range.

The plan, `op06d plan` and the run brief say where the services come from and
which wordlist is used, not which services: those are known only once httpx
has run. So the plan and its `plan_sha256` are the same whatever nmap and httpx
find. The services ffuf was given are recorded when it runs: in the
`action_executed` audit entry (`http_services=http://172.31.77.11:80`) and on
the activity stream's `start` line.

ffuf runs only in the fixed plan. Its plugin sets `fixed_plan_only`, so the LLM
planner is not offered it: `build_tools(planner="llm")` leaves it out, the
model's tool list and system prompt do not name it, and an ffuf action the model
proposes is refused as `deny: unknown tool`. ffuf takes no parameters, and the
toolbox refuses any.

## How a scan flows

```
fixed plan: {"tool": "ffuf", "target": "juice-shop.lab", "parameters": {}}
   |
   v  GatedToolbox.execute
   |- no parameters allowed; target_problem
   |- HTTP(S) services -> the (scheme, port) services this run's httpx confirmed for the
   |                      same host name on the address the gate pins, kept only on ports this run's port scans
   |                      found open there (Gate.preview_decision: no rate slot, no
   |                      audit entry); none -> refused: no_http_services
   |- window_refusal   -> window_too_short, sized for those services (before the gate)
   |- Gate.check       -> window / scope / rate
   |- FfufTool.run     -> identity check (-V), then one ffuf process per service, in
   |                      turn: argv list, no shell
   |- parse -o JSON    -> one result per path; anything off the approved address,
   |                      port or scheme is dropped and flagged
   |- sanitize         -> secrets redacted; wrapped like every tool's output
   `- audit record     -> status, risk, output sha256, raw sha256,
                          http_services=..., wordlist_entries=..., wordlist_files=...
```

### No HTTP(S) services: the action is skipped and the report says why

ffuf runs once per listed host name, on what httpx confirmed for that same name. When
httpx confirmed no HTTP(S) service for it, or no httpx probe of it completed in this
run (httpx failed, was refused or had no open ports to probe), the toolbox refuses the ffuf action before the gate, with one of:

- `deny: no_http_services: httpx confirmed no HTTP(S) service on juice-shop.lab (172.31.77.10) in this run, so ffuf had nothing to work on there`
- `deny: no_http_services: no HTTP(S) probe of juice-shop.lab (172.31.77.10) completed in this run, so ffuf had no HTTP(S) service to work on there`

For a target given as an IP, the text names the address alone.

The refusal is a denied `gate_decision` audit entry; it takes no rate slot and
asks no one. The report lists the action as denied in Assessment Activity, and
Limitations has an `ffuf_not_run` row with the same text.

## The gate rules, for ffuf

| Rule | What the wrapper does |
|---|---|
| Only the pinned address | The URL is `<scheme>://<pinned ip>:<port>/FUZZ`. ffuf resolves nothing. A hostname target reaches ffuf only as `-H "Host: <name>"` (and `-sni <name>` over HTTPS), so the right virtual host answers; it is never a connection target. |
| Only this run's services | One ffuf process per `(scheme, port)` httpx confirmed for that host name on that address in this run, on a port this run's port scans found open. The planner cannot set them. |
| GET only, path only | `-X GET`; `FUZZ` appears only in the URL path. No request body, no other header is varied. |
| Rate | `-rate <max_rps>` from `intensity.max_rps`; `-t` (concurrent requests) is `min(max_rps, 10)`, at least 1, as for httpx and nuclei. `-timeout 10` per request. |
| Matched statuses | `-mc 200-299,301,302,307,401,403,405`: ffuf's defaults without 500. A 500 says the server failed on the path, not that something is there. |
| Missing-page filter | `-ac`: ffuf's basic auto-calibration requests six random paths and filters responses that look like them (for example an application that answers every path with its start page). |
| Redirects | Never followed: no `-r`. The `Location` of a redirect is recorded on the finding. |
| No recursion, no extensions | No `-recursion`, no `-e`: each wordlist entry is requested once per service. |
| Request cap | At most `entries + 6` requests per service (the wordlist and the calibration), so `services x 7417` per action. |
| Window | Refused before the gate when the scan would not finish in the time left, sized for the services it would scan (below). `-maxtime` and the subprocess timeout are capped at the deadline. |
| Environment | Only the tool-environment allowlist, with `HOME` and `XDG_CONFIG_HOME` set to a fresh per-run directory that is removed afterwards. `-config` points at an empty `ffufrc` there, so no ambient `~/.ffufrc` or `$XDG_CONFIG_HOME/ffuf/ffufrc` is read. `-noninteractive`. |
| Identity | Before the scan, `run` runs `ffuf -V` and refuses (status `ffuf_not_identified`) unless the output is exactly one line `ffuf version: <x.y.z>`, with no suffix such as `-dev`. The image build and the lab harness apply the same rule (`op06d.plugins.ffuf_identity`), with the pinned version. |
| Output | Read from ffuf's `-o` JSON file, not from its terminal output. Treated as untrusted like every tool's: secrets are redacted and the planner sees only the sanitized findings. |

The argv for Juice Shop in the lab:

```
/usr/local/bin/ffuf -config <run home>/ffuf/ffufrc -u http://172.31.77.10:3000/FUZZ -w <run home>/wordlist.txt -X GET -mc 200-299,301,302,307,401,403,405 -ac -rate 50 -t 10 -timeout 10 -maxtime 318 -noninteractive -o <run home>/ffuf-http-3000.json -of json -H Host: juice-shop.lab
```

### The window bounds every call

The estimate is every request at `max_rps`, plus start-up: `15 + services x
(ceil((entries + 6) / max_rps) + 10)` seconds. At 50 per second, one service
needs 174 s and two need 333 s. With less time left than that, the action is
refused as `window_too_short` before the gate. Each service's `-maxtime` is
twice its share of the estimate, capped at the time left before the deadline
less 15 s, and the process is stopped 15 s after its `-maxtime`; if that stop
falls at the deadline the status is `deadline_reached`.

## The wordlist

ffuf uses one list, `SecLists web paths`, built when OP-06D loads it from three
SecLists files bundled unedited in the OP-06D package, in this order:

| File | SecLists source | Commit | SHA-256 | Entries |
|---|---|---|---|---|
| `common.txt` | `Discovery/Web-Content/common.txt` | `0c618cfc28d1e68811b95c61cc9ab05bc10b0a02` | `47fb86ca6fb3f97e5491161581900d6d99851fb16764eacddf16aa85617c956a` | 4752 |
| `quickhits.txt` | `Discovery/Web-Content/quickhits.txt` | `6d14a8226d649081e692f2529b30902d62c9e6a5` | `215bacfe96db21647fd18a762be51047901b16adb86a25d4a82c7c0dcd0c39ed` | 2571 |
| `api-endpoints.txt` | `Discovery/Web-Content/api/api-endpoints.txt` | `df3bd4f7903402e39b368a5c99b0fbba90d471b1` | `7860e451bec345a022018a4f76c820d2e7e130df480e31b80dc35dda06762a46` | 295 |

Each commit is the last SecLists commit that changed the file. Loading checks
each file's SHA-256 and entry count against these pins and refuses a file that
differs (status `wordlist_unavailable`; the image build fails the same way).
The files are stored byte for byte (`-text` in `.gitattributes`).

At load, a leading `/` is removed, an entry already in the list is dropped, and
an entry that is not a plain path is left out: one with a character outside
letters, digits and `._~!$&'()*+,;=:@/-`, or a `..` segment. The combined list
has 7,411 entries:

| File | Added | Duplicates | Left out |
|---|---|---|---|
| `common.txt` | 4745 | 1 | 6 |
| `quickhits.txt` | 2378 | 178 | 15 |
| `api-endpoints.txt` | 288 | 7 | 0 |

The list holds, among others, `ftp`, `metrics`, `api-docs`, `.git/HEAD` and
`.env`. No engagement field selects another list. The plugin, the
`action_executed` audit entry (`wordlist_entries=7411
wordlist_files=common.txt@SecLists:<commit>:sha256=<sha256>:entries=4752,...`)
and the report's coverage text all name each file's source, commit, SHA-256
and entry count, and the combined count. SecLists is MIT-licensed; its licence
is bundled as `ffuf_wordlists/SecLists-LICENSE` and listed in `NOTICE`.

## Where the binary comes from

The image installs ffuf v2.3.0 at `/usr/local/bin/ffuf` from the release
tarball for its architecture (amd64 or arm64), verified against the SHA-256 in
the release's checksums file at build time; the build also checks the binary's
`-V` line and reads the bundled wordlist. `OP06D_FFUF` names that path. The
toolchain file records `ffuf`, so `op06d version` prints `ffuf 2.3.0` and the
report's Methodology line says `ffuf 2.3.0 (wordlist SecLists web paths, 7411
entries)` ([container.md](container.md)).

From source, OP-06D runs the `ffuf` on `PATH`, or the path in `OP06D_FFUF`;
`--ffuf-version` records its version in the report.

## Output

`run` returns `ToolOutput(findings, raw, status)`. The raw output is ffuf's JSON
and the end of its stderr per service, kept as evidence. `findings`:

```json
{
  "scanner": "ffuf", "version": "2.3.0",
  "target": "172.31.77.10", "target_hostname": "juice-shop.lab",
  "services": [
    {"url": "http://172.31.77.10:3000/", "scheme": "http", "port": 3000,
     "requests": 7411, "planned_requests": 7417, "wordlist_entries": 7411, "errors": 0,
     "maxtime": 318, "stopped_at_maxtime": false, "stopped_at_deadline": false,
     "calibration": {"calibrated": true, "filters": ["size"]},
     "results": [
       {"url": "http://172.31.77.10:3000/ftp", "path": "/ftp", "status": 200, "size": 11318,
        "words": 1579, "lines": 358, "content_type": "text/html; charset=utf-8",
        "redirect_location": null},
       ...
     ],
     "results_truncated": false}
  ],
  "summary": {"services": 1, "paths": 17, "requests": 7411, "errors": 0, "off_target": 0},
  "coverage": {"services": [...], "wordlist": {...}, "rate": 50, "threads": 10, "method": "GET",
               "follows_redirects": false, "recursion": false, "extensions": [],
               "auto_calibration": true}
}
```

One result per path, 17 in all for Juice Shop. At most 1,000 results are kept per service. Strings are clipped.

Statuses: `ok`, `invalid_input`, `wordlist_unavailable`, `ffuf_not_found`,
`ffuf_not_identified`, `window_too_short`, `timeout`, `deadline_reached`,
`exec_failed`, `output_too_large` (over 5 MB per service), `ffuf_failed`
(non-zero exit; the message quotes ffuf's own error line), `malformed_output`
(the `-o` file is not ffuf JSON), `off_target_activity` (results for another
host, port or scheme were removed), `wrapper_error`. `run` never raises.

## Findings

Each path is one finding (category `exposure`), for example
`Web path /ftp (HTTP 200)`. It records the URL, status, size, words, lines,
content type and, for a redirect, its `Location` (not followed). It is Info
unless a path rule raises it.

### Path rules

The severity mapping ([`severity_mapping.json`](../src/op06d/severity_mapping.json))
holds raise-only rules for ffuf (`source_tool: ffuf`, condition
`path_matches`). A rule matches a finding when the lower-cased path, without a
trailing `/`, matches one of its `path_patterns` (shell-style globs) and the
status is in its `statuses`. The highest matching severity wins; a finding no
rule matches stays Info. A raised finding keeps `source_severity` (`info`) and
`severity_rule` (id and reason) in its evidence.

| Rule | Paths | Statuses | Severity |
|---|---|---|---|
| `exposed-vcs-or-env-file` | `/.git`, `/.git/*`, `/.env`, `/.env.*` | 200 | High |
| `exposed-metrics-endpoint` | `/metrics`, `/actuator/prometheus` | 200 | Medium |
| `exposed-backup-file` | `*.bak`, `*.old`, `*.orig`, `*~` | 200 | Medium |
| `exposed-api-docs` | `*/api-docs`, `*/api-docs/*`, `*/swagger*`, `*/openapi*` | 200, 301, 302, 307, 308 | Low |
| `exposed-file-share-directory` | `/ftp`, `/backup`, `/uploads` | 200, 301, 302, 307, 308 | Low |

In the lab, VAmPI's `/openapi.json` (200) is Low (`exposed-api-docs`), and its
`/console` (200) and `/me` (401) stay Info.
Juice Shop's `/metrics` (200) is Medium (`exposed-metrics-endpoint`),
its `/ftp` (200) Low (`exposed-file-share-directory`), and its `/api-docs` (301 to
`/api-docs/`) and `/api-docs/v1/openapi.json` (200) Low (`exposed-api-docs`); its
other 13 paths and DVWA's 15 stay Info.

A rule names only `path_patterns` and `statuses` besides the common keys; a
pattern is lower case, and a status is an HTTP status code. Any other key, or a
malformed one, makes the mapping fail to load.

Limitations notes from ffuf:

| Kind | When |
|---|---|
| `ffuf_not_run` | the action was skipped: no HTTP(S) service from this run (above) |
| `ffuf_stopped_at_maxtime` | a service's scan reached its `-maxtime` before the wordlist was done; the paths found so far are kept |
| `ffuf_calibration_filtered_all` | auto-calibration filtered every response on a service, so no path could be told apart from a missing page there |
| `ffuf_request_errors` | requests to a service failed (timeouts, resets); those paths were not assessed |
| `ffuf_results_truncated` | a service had more than 1,000 results; the rest were not kept |
| `redirect_target_not_assessed` | a path redirects to a host outside the scope |
| `ffuf_failed`, `ffuf_not_identified`, and the error statuses above | the scan failed or its output was not fully read |

The report's Assessment coverage line for an ffuf action comes from the plugin,
for example: "GET path discovery on http://172.31.77.10:3000/ with the wordlist
SecLists web paths (7411 entries, duplicates and entries that are not a plain
path left out; from SecLists Discovery/Web-Content/common.txt at commit
0c618cfc... (sha256 47fb86ca..., 4752 entries); ...): 7411 of up to 7417
requests sent, at most 50 per second. Auto-calibration filtered responses that
look like a missing page. HTTP redirects are not followed; no recursion and no
extensions; only the URL path varies." For each service where ffuf completed and
reported no path, the line adds "No path found on http://<ip>:<port>/: 7411
requests sent there.", with how many of them failed when some did. It is not said
of a service where ffuf stopped at its time limit or every request failed. For a target given
by name, the URL is followed by "(host name <name>)". The report's "Not performed" list names
web content and directory discovery only when no ffuf action completed in the
run.

### Default answers

A completed search that found no path, including one whose responses
auto-calibration filtered completely, is one of the signs that a service gave only
a default answer: a reverse proxy or a server with name-based sites that was not
asked for one of its names. With a root that answered 404 or 421, or a web
server's known default page, the report names the service in its Executive Summary
and in Limitations as `default_answer_only`
([operator-runbook.md](operator-runbook.md#read-limitations-before-calling-a-target-clean)).
Each requested host name is judged on its own: a path found for one name does not hide
another that got only a default answer.

## Usage

```python
from op06d.tools import GatedToolbox, default_tools

tools = default_tools(eng)        # the fixed planner's tools, ffuf included
toolbox = GatedToolbox(eng, gate, log, tools)
```

For tests, inject `runner`, `which` and `clock` into `FfufTool`. Run the tests
(no real ffuf is started):

bash / zsh:

```bash
uv run --extra dev pytest tests/test_ffuf_tool.py
```

## Known limits

- ffuf works only on the services httpx confirmed, so its coverage is httpx's,
  and through it nmap's: a web service on a port nmap did not find open is not
  scanned.
- The wordlist is fixed. A path that is not in it is not found, and no
  engagement field selects another list.
- Auto-calibration is ffuf's basic strategy at the root of each service. An
  application whose missing-page response differs below a prefix (for example
  an API that answers unknown paths under `/api/` with 401) is not calibrated
  there, so such paths can appear as findings.
- No recursion and no extensions: a directory found is not searched further,
  and `index` is not tried as `index.php`.
- The identity check reads the version line; it shows which program is on the
  path, not that the binary is unmodified. The image's checksum verification
  is what pins the binary.
