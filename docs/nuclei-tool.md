# nuclei tool wrapper

Modules: [`src/op06d/nuclei_tool.py`](../src/op06d/nuclei_tool.py) ·
[`src/op06d/tools.py`](../src/op06d/tools.py) ·
[`src/op06d/engagement.py`](../src/op06d/engagement.py) ·
Tests: [`tests/test_nuclei_tool.py`](../tests/test_nuclei_tool.py),
[`tests/test_nuclei_services.py`](../tests/test_nuclei_services.py) ·
Fixture: [`tests/fixtures/nuclei_findings.jsonl`](../tests/fixtures/nuclei_findings.jsonl)

## Purpose

The second real tool behind `GatedToolbox`, after nmap ([nmap-tool.md](nmap-tool.md)).
It runs templated web and service checks against a **gate-approved** target and
returns **structured findings**, with nuclei's raw JSONL kept separately as
evidence. It reuses the toolbox scaffolding built for the nmap wrapper: `ToolOutput`,
per-invocation risk, the parameter-validation hook and secret redaction.

Like nmap, it is imported only by its plugin, `op06d.plugins.nuclei`, and built
only by `op06d.registry.build_tools` through that plugin (tests assert both), so
nothing outside the toolbox can construct or call it.

## Scope of the wrapper

**In scope:** the nuclei `Tool`, argv construction, JSONL parsing, curated
template selection, risk derivation, the out-of-band and redirect controls,
template pinning, the shared helpers moved into `tools.py`, and the optional
`interactsh_server` engagement field.

**Not here:**

| Concern | Where |
|---|---|
| Normalizing findings into the report schema | the normalizer, `op06d.normalize` |
| Persisting raw output as evidence | the evidence store, `op06d.evidence` |
| A real lab, a real nuclei capture, verifying flags against the pinned version | [lab/RUNBOOK.md](../lab/RUNBOOK.md) |
| Repeatability tests across runs | `tests/integration/test_lab_repeatability.py` |
| Maintaining and updating the curated template set (an operator task, outside a run) | operator |

## How a scan flows

```
planner: {"type":"action","tool":"nuclei","target":"app.acme.com","parameters":{"tags":["tech","exposure"],"severity":["info","low","medium"]}}
   |
   v  GatedToolbox.execute
   |- allowed parameters only (severity, tags, template_ids, port, scheme); NucleiTool.validate_parameters
   |- risk_for(params) -> invocation risk;  destructive_for(params)
   |- services         -> the HTTP(S) services httpx confirmed for this address and host name
   |                      (skipped when the action sets port or scheme; none is not a refusal)
   |- window_refusal   -> window_too_short with less than 90 s left per service (before the gate)
   |- Gate.check       -> window / scope / rate
   |- approval         -> only if invocation risk >= threshold (default INTRUSIVE)
   |- NucleiTool.run   -> up to three nuclei processes, one after another: argv list, no shell,
   |                      -jsonl, -rate-limit <max_rps>, timeout capped at the time left before the deadline
   |- parse JSONL      -> structured findings; drop and flag anything off the approved target or its scanned ports
   |- false positives  -> mark results on the known false-positive list as suppressed
   |- sanitize         -> wrapped for the planner
   `- audit record     -> status, risk, output sha256, raw sha256
```

## Parameters

Five, none of which can carry a host, URL or path:

| Parameter | Values |
|---|---|
| `severity` | non-empty list from `info`, `low`, `medium`, `high`, `critical` (default: all) |
| `tags` | non-empty list from the curated vocabulary below (default: the low-impact detection tags) |
| `template_ids` | list of ids from the operator's curated manifest; refused unless a manifest is configured |
| `port` | a strict integer, 1-65535 (default: none - nuclei scans the services httpx confirmed) |
| `scheme` | `http` or `https` (default: `https` if `port` is given and `scheme` is not; otherwise none) |

The list of confirmed services is not a parameter: the planner can neither
set it nor see it in the tool's description.

### Targets

The toolbox gives nuclei the HTTP(S) services httpx confirmed in this run for
the same pinned address and the same requested host name, through the
`optional_http_services_from_run` hook
([plugin-boundary.md](plugin-boundary.md#tool-hooks-that-pass-data-between-actions)).
The fixed plan and an LLM planner's action without `port` or `scheme` both use
them. There are three cases:

| The action | nuclei's targets |
|---|---|
| no `port` or `scheme`, services confirmed | each confirmed service, and the bare address for the templates that are not HTTP ones |
| no `port` or `scheme`, none confirmed (httpx failed, was refused, did not run or confirmed nothing) | the bare address, in one process: for web templates nuclei tries only 80 and 443 |
| `port` or `scheme` set | the one URL they build, in one process |

With confirmed services, the action is up to three nuclei processes. They run
one after another, never at the same time, so `max_rps` holds for the whole
action:

| Process | Templates | Targets |
|---|---|---|
| web | `-pt http` | one `-u scheme://<pinned ip>:<port>` per confirmed service |
| network | `-ept http,headless`: network, JavaScript, SSL, DNS and the other types | the bare address |
| SSL | `-pt ssl`; only when an https service is confirmed on a port other than 443 | those https services |

The split follows how nuclei 3.11.1 picks the port of each template type:

| Template type | Bare address | `http://<ip>:5000` | `http://<ip>:80` |
|---|---|---|---|
| HTTP | 443 or 80, whichever nuclei finds | 5000 | 80 |
| network (`tcp`) | the template's own port (21, 22, 6379, ...) | 5000 | 80 |
| JavaScript | the template's own port | 5000 | the template's own port |
| SSL | 443 | 5000 | 80 |

Service URLs alone would therefore lose the network checks, and a bare address
in the web process would send HTTP requests to a port httpx did not confirm.

**Templates with a port of their own.** A few HTTP templates name the port
they request (`{{BaseURL}}:9091/healthz`), whatever the target. On confirmed
services such a template is left out (`-eid`) unless every port it names is
confirmed. `src/op06d/nuclei_fixed_port_templates.json` lists them for the
pinned template set; `op06d.nuclei_port_audit` finds them. Regenerate the file
whenever the template set is re-pinned:

bash / zsh:

```bash
python3 scripts/generate_nuclei_fixed_port_templates.py /opt/nuclei-templates <pin>
```

If the list cannot be loaded, every run is refused with status
`fixed_port_list_unavailable`. Operators with a custom template set pass
`fixed_ports_path=` to `NucleiTool`.

### `port` / `scheme`

The gate approves a bare host, IP or CIDR (never a port). `port` and `scheme`
let the planner aim nuclei at one web service, and replace the confirmed
services for that action, without opening a host-smuggling path: `port` is a
strict `int` (never a string, so it cannot carry `;` or a second host) and
`scheme` is the fixed two-value enum `http`/`https` (never a URL). The wrapper
builds the request URL itself, `scheme://target[:port]`, always from the
gate-approved `target` - neither parameter can ever supply the host part.
IPv6 targets are bracketed automatically (`https://[2001:db8::1]:3000`).
Every template type goes to that one URL, so network templates are sent to its
port instead of their own.

Tag vocabulary and risk:

| Risk | Tags |
|---|---|
| ACTIVE_RECON | `tech`, `detect`, `panel`, `exposure`, `misconfig`, `config`, `ssl`, `dns`, `waf`, `favicon` |
| INTRUSIVE (needs approval) | `cve`, `kev`, `vuln`, `default-login`, `bruteforce`, `fuzz`, `fuzzing`, `xss`, `sqli`, `lfi`, `rfi`, `ssrf`, `rce`, `ssti`, `redirect`, `takeover`, `auth-bypass`, `intrusive`, `oast` |
| EXPLOIT (needs approval **and** `destructive: true`) | `dos`, `exploit` |

The default selection (nothing chosen) is `tech, detect, panel, exposure,
misconfig, config`. Severity alone never escalates risk: a `critical` filter
with the default tags is still ACTIVE_RECON because the tags bound what runs.
The risk of a selection is the highest risk among its tags (and curated ids).

## The nuclei-specific controls

### 1. No arbitrary templates
A custom template can request any URL, carry out-of-band payloads, or target
other hosts, which routes around the gate's target check. Therefore:

- templates are chosen only by severity, a **fixed tag vocabulary**, or ids from
  an operator-supplied **curated manifest** (`curated_ids`, id to `Risk`;
  empty by default, so id selection is off);
- no parameter can hold a path or URL; `-w` workflows, template URLs, headers,
  variables, lists and `-config` are not reachable by the planner;
- the only `-t` in the command is the operator's **pinned template directory**.

When tags are used, the command also passes `-exclude-tags` with every
intrusive and exploit tag the planner did **not** explicitly request, so a
template that carries both a safe tag and, say, `fuzz`, will not run in a
low-impact scan.

### 2. Out-of-band (interactsh) is off by default
By default nuclei talks to a public interactsh server, which would send callback
data about the client's systems to a third party. This wrapper always passes
`-no-interactsh` unless the engagement sets a **self-hosted** server:

```yaml
interactsh_server: oast.lab.example-redteam.net   # optional; omit to keep out-of-band off
```

The engagement schema rejects public servers (`oast.pro`, `oast.live`,
`oast.site`, `oast.online`, `oast.fun`, `oast.me`, `interact.sh`,
`interactsh.com` and their subdomains), URLs, paths, wildcards and IP addresses;
the wrapper checks again. The server is operator infrastructure and is not
treated as a scan target. Results report `out_of_band: "off"` or `"self-hosted"`.

### 3. Redirects are never followed
`-disable-redirects` is always passed and there is no parameter to change it.
As a second layer, after parsing, every finding's `host` and `matched-at` must
be the approved target (an IP or hostname match, or an address inside the
approved CIDR) - with resolve-once DNS, `target` here is the gate-pinned IP for an
originally-hostname action, so this comparison is against that pinned IP, not
the hostname. A subdomain or look-alike host does not count. A web result (type
`http` or `headless`) must also be on a port that was scanned: a confirmed
service, the port of the action's URL, or, for a bare address, 80, 443 or the
port its template names itself. Results of the other types may be on any port of
the address, because their templates name their own. Anything else is
**removed from the findings** and the run returns status `off_target_activity`
with the host list. That is a tool error, so it is visible to the loop and in
the audit log; the raw JSONL keeps everything as evidence. Note the request to
that host has already happened by then, so this is a tripwire, not prevention.

The report's Assessment coverage section says, for every nuclei action, that
HTTP redirects are not followed. When nmap's `http-title` shows that a target's
base URL answers with a redirect to the same host, Limitations carries a
`redirect_not_followed` note for it (see
[nmap-tool.md](nmap-tool.md#redirect-observation)).

### 4. The ambient `~/.config/nuclei` config is never read
nuclei reads `~/.config/nuclei/config.yaml` (and `~/.config/nuclei/.nuclei-ignore`)
by default (RUNBOOK Step 11 replays this). A stray or hostile one would undermine
the controls above: a conflicting `follow-redirects: true` makes nuclei
**fatal** on every scan, a non-conflicting setting (an injected `header:`,
nothing in `build_argv` conflicts with it) would silently take effect, and a
hostile `.nuclei-ignore` could silently drop templates (a template-coverage
blind spot).

Two independent layers keep it out:

- `-config` is **always** passed - a wrapper-owned file, never the ambient
  one. If the operator set `config_path`, that file is used as-is; otherwise
  the wrapper writes a fresh, empty config into a per-run temporary directory
  (RUNBOOK Step 11 run C exercises it against a hostile config).
- `run` executes nuclei with `HOME` and `XDG_CONFIG_HOME` pointed at that same
  per-run temporary directory instead of the real ones, so nuclei cannot find
  the ambient config or ignore-file even if `-config` were somehow bypassed.

The directory is created fresh for each `run()` call and removed afterward
(`op06d.tools.tool_home`, cleaned up even on a timeout or exec error) -
nothing persists or leaks between runs.

nuclei's whole environment is built by `op06d.tools.tool_environment`, the same
builder nmap's uses: only `PATH`, `LANG`, `LC_ALL`, `LC_CTYPE`, `TZ`, `TMPDIR`,
`TEMP`, `TMP` and, on Windows, `SYSTEMROOT`, `WINDIR` and `PATHEXT` are copied
from OP-06D's environment (each only when set), plus `HOME` and
`XDG_CONFIG_HOME`. No API key, token or proxy variable (`HTTP_PROXY`,
`HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, in any case) reaches nuclei.
`op06d.tools.run_subprocess` requires the environment (`env=`); it never
inherits OP-06D's own.

Note: `build_argv` called directly (without going through `run`) points
`-config` at a deterministic placeholder path that does **not** exist on
disk - nuclei fatals on a missing `-config` file. That is intentional
(`build_argv` stays pure, no I/O); anything that wants to execute a
hand-built argv must pass `config_path=` pointing at a real file, as `run`
always does.

### 5. Active recon is read-oriented: no HTTP write methods, ever
The default active-recon pass sends `GET` and **read-only `POST`** only -
never `PUT`, `DELETE`, `PATCH` or `PURGE`. Against the pinned v10.5.1 set
(14,104 templates), 52 templates survive `-exclude-tags` and send a non-GET
request; all are query-style `POST` (GraphQL introspection, JSON-RPC reads,
SAP SOAP disclosure, API fingerprinting) - `POST` because the query protocol
needs it, not to change state - and they are deliberately kept.

In the pinned set every write-method template also carries a danger tag that
`-exclude-tags` drops, but that is an accident of tagging, not a guarantee: a
re-pin could add a write-method template without one. The exclusion is
therefore structural:

- **Detection** (`op06d.nuclei_method_audit`): a template declares a write
  method if an `http`/`requests` block has `method: PUT|DELETE|PATCH|PURGE`,
  **or** a `raw:` request's request line starts with one of those verbs.
  Both shapes are covered; `GET` and `POST` never match.
- **Enforcement**: `build_argv` always passes `-eid`/`-exclude-id` with every
  write-method template id in the pinned set, **regardless of tags or
  `template_ids`**. nuclei has no runtime exclude-by-method flag, and
  `-tc`/`-template-condition` is an *include* expression, so a pinned id list
  is the mechanism. `-eid` excludes a write-method template even when it is
  explicitly `-id`-included.
- **The list is a pinned artifact**, not a 14k-file scan per construction:
  `src/op06d/nuclei_write_method_exclusions.json` (69 ids for v10.5.1),
  tied to `templates_pin`. Regenerate it whenever the template set is
  re-pinned:

  bash / zsh:

  ```bash
  python3 scripts/generate_nuclei_write_method_exclusions.py /opt/nuclei-templates <pin>
  ```

  The script prints the ids added/removed versus the previous file, so a
  re-pin's effect on the backstop is visible in review. Operators with a
  custom template set pass `write_method_exclusions_path=` to `NucleiTool`.
- **Fail-closed**: if the list cannot be loaded (missing, not JSON, wrong
  shape), every run is refused with status `method_exclusions_unavailable` -
  never a silent run without the backstop.
- **Curated `template_ids` cannot bypass it**: a write-method id in
  `curated_ids` is refused at construction (`ValueError`), and `curated_ids`
  combined with an unloadable exclusion list also refuses construction - the
  floor holds for every selection path, not just the tag pass.
- **Drift guarantee**: `tests/test_nuclei_method_audit.py` (CI, default suite)
  proves the audit catches a selectable write-method template in a synthetic
  tree and passes a clean one - so it is not vacuous.
  `tests/integration/test_lab_nuclei_write_methods.py` (lab-gated) runs the same audit
  against the real pinned set with the bundled list and fails if any
  write-method template is uncovered - the check that breaks the day a
  re-pin introduces one without regenerating the list.

## Carried over from the nmap wrapper

| Property | In nuclei |
|---|---|
| argv, never a shell | `subprocess.run(argv, shell=False, stdin=DEVNULL, timeout=...)`; the target is the value after `-u`; targets that are URLs, contain `-` first, whitespace, metacharacters, commas or octet ranges are refused before nuclei runs |
| Rate propagation | `-rate-limit <max_rps>` always, from `intensity.max_rps`; `-c` is `min(max_rps, 10)` (at least 1) and `-bs 1` |
| Risk from the selection | see the tag table; the toolbox uses `risk_for`, so an intrusive selection trips operator approval |
| Secret redaction | done by the toolbox for every audit record, approval request and loop record, including refused actions |
| Errors do not crash the loop | `run` never raises; failures return a structured non-ok result |

Statuses: `invalid_input`, `nuclei_not_found`, `templates_not_found`, `timeout`
(partial output kept), `deadline_reached` and `window_too_short` (see
[The window bounds every call](#the-window-bounds-every-call)), `exec_failed`, `nuclei_failed` (non-zero exit),
`malformed_output` (only non-JSON lines), `output_too_large` (over 5 MB),
`off_target_activity`, `method_exclusions_unavailable` (the write-method
exclusion list could not be loaded - fail-closed), `fixed_port_list_unavailable`
(the same for the list of templates with a port of their own), `wrapper_error`. A
failure or a timeout in any of an action's processes is the action's status. No findings
with exit 0 is a normal `ok`
result with an empty list, unlike nmap where a down host is an error.

### The window bounds every call

Each call has a deadline: the authorization window end, or the LLM planner's
wall-clock end when that is earlier
([gate-rate-and-window.md](gate-rate-and-window.md#the-window-bounds-every-action)).
The time left is the time to the deadline less 3 s, the stop grace.

- **Minimum: 90 s per service.** An action needs 90 s for each confirmed service,
  and 90 s when there is one, none, or a `port` or `scheme`. With less left, the action is refused as
  `window_too_short` through the wrapper's `window_refusal` hook, before the
  gate: a denied `gate_decision`, no rate-limit slot, no approval prompt, and
  the same line in `op06d plan` and the run brief. `run` refuses it again
  (status `window_too_short`, nuclei not started). 90 s covers the
  default-tag selection against one host in the lab (median 49 s, 95th
  percentile 63 s); with less, most calls would be cut off.
- **Timeout capped.** The time limit is `run_timeout_s` (default 900 s) for each
  confirmed service (once without any), capped at the time left. The action's
  processes share it.
- **Out of time.** When the limit is reached, the action ends with status `timeout`
  and none of its services counts as scanned: the report lists it as incomplete
  coverage, never as a result without findings.
- **Cut off at the deadline.** If the capped timeout fires, or nuclei is still
  running at the deadline and is stopped there, the action ends with status
  `deadline_reached`; its partial output is not used as findings, and the
  report lists it as stopped at the authorization window end.

A `nuclei_failed` result's `error.message` is a plain sentence, the one the
planner sees and Limitations shows:
`nuclei on <target> (<pinned ip>) exited with code <N>: <cause>. No results from this action should be relied on.`
The cause is nuclei's own fatal (`[FTL]`) or error (`[ERR]`) line, without
colour codes and cut to one sentence, skipping the `Could not read nuclei-ignore
file` error nuclei prints on every run from the wrapper's fresh home (for a selection that matches no
template, nuclei 3.11.1 prints `Could not run nuclei: no templates provided for scan`);
else, when nuclei's stats show that no template matched the selection
(`"templates":"n/a"`),
`no templates matched the selected tags/severity/template ids`; else
`nuclei reported an error (details are kept in the evidence)`. The message never
contains nuclei's stats JSON. nuclei's stderr, clipped to 4000 characters,
travels only in the wrapper's raw output (`{"stdout": ..., "stderr": ...}`),
which the planner never sees. Normalization adds it as `stderr` to the
`nuclei_failed` issue's raw data in the evidence store (`issues.raw_json`),
which the report does not print.

## Resolve-once

nuclei has no `-n`-style flag to turn off its own DNS the way nmap does, so
instead the toolbox never gives it a hostname to resolve in the first place:
`target` is always a literal address - either the original target if it was
already an IP/CIDR, or the IP the gate resolved and pinned once for the whole
engagement, if it was a hostname (see
[gate-rate-and-window.md](gate-rate-and-window.md#resolve-once)). `-u`
is therefore always built from a literal address, so nuclei makes no
request-time lookup.

The one thing a literal-IP target loses is vhost/SNI routing - a name-based
vhost (the lab's `juice-shop.lab`/`dvwa.lab` included) would otherwise answer
as the wrong site, or TLS would hand back the default certificate. `run`/
`build_argv` take an optional `hostname` keyword, set by `GatedToolbox` only
when `target` is a pinned IP standing in for that hostname; when given, the
wrapper adds `-H "Host: <hostname>"` and `-sni <hostname>` so the request
still goes to the IP the gate approved, addressed - and TLS-negotiated - as
the right site. `hostname` is also recorded in the result (`target_hostname`,
for the report). It is never resolved and can never itself become the
connection target: it only ever reaches the fixed `-H`/`-sni` flags, never a
parameter the planner controls.

## Template pinning (repeatability)

Templates are never downloaded or updated by the tool: `-disable-update-check`
is always passed and no update flags exist. The operator supplies a template
directory (the guard refuses with a clear error if it does not exist) and an
optional label `templates_pin` that is recorded in every result's findings, so
two runs are comparable. Updating the community templates remains
possible, but as a separate operator step between engagements, not mid-run.

## Output

`run` returns `ToolOutput(findings, raw, status)`. `findings` (what the planner
sees, after sanitization):

```json
{"scanner": "nuclei", "templates_pin": "templates-2026-11-01",
 "selection": {"severity": ["info","low","medium","high","critical"], "tags": ["tech","detect","..."], "template_ids": []},
 "out_of_band": "off",
 "findings": [{"template_id": "git-config", "name": "Git Configuration - Detect", "severity": "medium",
               "tags": ["config","git","exposure"], "host": "203.0.113.5",
               "matched_at": "https://203.0.113.5:8443/.git/config", "ip": "203.0.113.5",
               "extracted": ["[core]"], "references": ["..."], "cve": "", "cvss_score": 5.3, "timestamp": "..."}],
 "summary": {"findings": 1, "off_target": 0, "unparsed_lines": 0, "templates_loaded": 2814,
             "requests": 5012, "errors": 163, "service_requests": 4844, "service_errors": 2},
 "coverage": {"templates_pin": "templates-2026-11-01",
              "urls": ["http://203.0.113.5:80", "https://203.0.113.5:8443"], "network_templates": 181,
              "tls_urls": ["https://203.0.113.5:8443"], "tags": ["tech","detect","..."],
              "excluded_tags": ["auth-bypass","bruteforce","..."], "template_ids": 0,
              "severity": ["info","low","medium","high","critical"], "templates_loaded": 2814,
              "follows_redirects": false}}
```

`coverage` is what the call assessed:

- on confirmed services, `urls` lists them, `network_templates` counts the templates
  of the network process, and `tls_urls` lists the targets of the SSL process;
- with `port` or `scheme`, `urls` holds the one URL and `url` repeats it;
- for a bare address, `url` is the address and `web_ports` is `[80, 443]`.

`summary.requests` and `summary.errors` add up all processes; `service_requests` and
`service_errors` count only the web process on confirmed services. Assessment
coverage names each service scanned
(`Web services scanned: http://203.0.113.5:80, https://203.0.113.5:8443.`), and for a
bare address says that nuclei tried only ports 80 and 443 for web services. The
evidence store keeps
`coverage` per action, and the report's Assessment coverage section and its
`redirect_not_followed` notes are written from it.

`raw` is the unmodified JSONL, kept in `ExecutionResult.raw_output`; the
execution audit record carries `raw_sha256`. Request and response bodies are not
requested from nuclei and are not copied into the findings.

Normalization takes a finding's port from `matched_at`: the port of a URL
(80 for `http` and 443 for `https` when the URL names none), or the port of a network template's
`host:port`, such as `app.acme.com:22`. A result with neither has no port. The port is part of the finding's
`finding_id`, and so is the requested host name when the target was a name and
the result's `type` is `http` or `headless` (without a type, when `matched_at` is an
`http` or `https` URL). Findings of the other types are about the address: the same
one seen through two names is one finding.

What identifies the check in the `finding_id` is the template id and, when a named
matcher matched, the matcher name. So a template that matches several matchers on one
service gives one finding per matcher, each naming its matcher in the title:
`Wappalyzer Technology Detection: php`, `Wappalyzer Technology Detection: apache`. A
matcher name in a title is one line of at most 80 characters; the evidence keeps it in
`matcher_name`.

The matched path and the extracted values are not part of the ID, because some
templates request random paths and versions change. Results of one action that differ
only in those are one finding:

- `matched_at` is the first of the matched URLs in sorted order, and `also_matched_at`
  lists the others (the field is there only when there are others);
- `extracted` holds every distinct extracted value;
- the severity is the highest of the results.

None of this depends on the order of nuclei's output. `summary.findings` counts
nuclei's results, so it can be higher than the number of findings in the action's
`done` line, which is the number stored for the action. Results marked as known false
positives are left out first ([Known false positives](#known-false-positives)).

In the report, `php-detect` and `tech-detect`'s `php` match merge with OpenVAS's
PHP findings on the same host and port into one `PHP <version> detected` finding; `apache-detect`,
`nginx-version`, `openssh-detect` and `tech-detect`'s `apache` and `nginx` matches
merge with nmap's and OpenVAS's findings of that product's CPE the same way. The
rule file maps each of these to a CPE; other templates are not merged
([Merged findings](operator-runbook.md#merged-findings)). A finding the
severity mapping raised, such as a banner that shows a version, stays its own.

### References in the report

A nuclei finding's references are the template author's reading list, not
evidence about the target. The report shows them as follows:

- A finding in category `technology` (a detection template; the bundled
  severity mapping puts templates tagged `detect` or `detection` there) shows
  no references. A detection template such as `openssh-detect` lists advisories
  about old OpenSSH versions, some naming no CVE, that say nothing about the
  version found.
- Any other nuclei finding (`vulnerability`, `misconfiguration`, `exposure`,
  `other`) shows its references labelled **Template references**, leaving out
  every reference that names a CVE id the finding does not itself claim in its
  `cve` list (case-insensitive). A CVE template keeps the references that name
  its own CVE.
- nmap findings keep **References**, shown as they are.

A finding with no references to show has no references line in any report
format. The evidence store keeps the template's full list.

### Template-coverage instrumentation

`summary.templates_loaded` is nuclei's own count of how many templates it
actually loaded for the scan, captured from `-stats -stats-json -si 1`
(always passed; stats are emitted as periodic JSON lines on **stderr** only -
findings on stdout stay pure JSONL, so `parse_nuclei_jsonl` is unaffected).
nuclei runs without `-silent`, so its log lines reach stderr too, among them the
max-host-error skip (`Skipped <host> from target list as found unresponsive`)
that target health reads ([orchestrator.md](orchestrator.md#target-health)).

nuclei's target health signals: each `host:port` it skipped as unresponsive is
that port's state (refused, reset or silent as the skip line names it, else no
answer), and counts only for a port the run saw open; a skip line that names no
port is the host unresponsive; a run stopped at nuclei's own run timeout is a
soft `tool_timeout`; a run that failed with a connection error is
`connection_failed`. On confirmed services, the requests of the web process and how
many of them failed are a `requests` signal, judged with the same request-error
thresholds as ffuf's. For a bare address, or a `port` or `scheme` the planner chose,
the counts are not a signal: they can cover ports the run never saw open. The
network process's counts never are, because its templates try ports that may be
closed.
`parse_templates_loaded` reads the last such line (nuclei reports `templates`
as a numeric string, e.g. `"templates":"2820"`; both that and a real integer
are accepted) and falls back to the plain-text `Templates loaded for scan: N`
line nuclei prints if `-stats-json` never ticked (a very short scan). Missing
or garbled stats parse to `None`, never a crash.

For an action on confirmed services, `templates_loaded` is the web process's count
plus the network process's. The SSL process is not added: its templates are in the
network process too.

If `templates_loaded` is `0` or `None`, the result also carries
`coverage_warning`, e.g.:

```json
"coverage_warning": "nuclei reported no templates loaded for this scan - any 'no findings' result here is NOT evidence of a clean scan."
```

This exists so a scan that quietly loaded nothing (a bad `-tags`/`-exclude-tags`
combination, a missing template directory for a given selection, a nuclei
version mismatch) can never be read as "ran clean, found nothing". It does not
change `status`/`ToolOutput.status` on its own (a loaded-but-empty default scan
is not itself a tool failure); `off_target_activity` and other existing error
statuses still take precedence when they also apply.

The warning reaches the report the same way nmap's degradation does:

1. `normalize_nuclei` turns `coverage_warning` into a
   `nuclei_low_template_coverage` issue. Its raw data holds the target, the
   scanned IP, `templates_loaded` (`null` when the count could not be read) and
   the wrapper's warning text.
2. The evidence store keeps it in the `issues` table with the action it came
   from, so `op06d report --db` rebuilds it from the store alone.
3. The report lists it under Limitations, for example:

```
nuclei_low_template_coverage: nuclei on dvwa.lab (172.31.77.11) loaded 0 templates. "No findings" from this action does not mean the target is clean.
```

When the count could not be read, the entry says the number of templates
loaded could not be read, so it is not known what the scan checked.

On confirmed services, a selection with no template for one of the processes (only
`favicon`, say, which has no network template) is no failure: the others count.
A selection that matches no template at all does not get this far: nuclei
3.11.1 exits 1 (its stats report `"templates":"n/a"`), the wrapper returns
`nuclei_failed`, the action counts as a tool error, and Limitations lists the
`nuclei_failed` issue, for example:

```
nuclei_failed: nuclei on dvwa.lab (172.31.77.11) exited with code 1: Could not run nuclei: no templates provided for scan. No results from this action should be relied on.
```

The audit log's `action_executed` entry for every nuclei action carries the
count in its reason, `templates_loaded=<N>` (`unknown` when it could not be
read), followed by `coverage_warning` when the warning was set.

### Known false positives

Some template matchers fire on targets that do not have what the template
reports. `src/op06d/nuclei_false_positives.json`, shipped next to the wrapper,
lists them. Each entry has a `template_id`, a `matcher_name` and a one-line
`reason`:

| template_id | matcher_name | reason |
|---|---|---|
| `waf-detect` | `apachegeneric` | this matcher keys on generic Apache response traits, so it matches plain Apache servers and does not show a WAF |

The rule:

1. nuclei emits one result per matched matcher. A result whose `template_id`
   and `matcher_name` both equal a listed entry is marked in the wrapper's
   output with `"suppressed": {"reason": "<reason>"}`. Every other result,
   including another matcher of the same template on the same target (a
   `waf-detect` result with `matcher_name` `cloudflare`, say), becomes a
   finding as usual.
2. `normalize_nuclei` turns a marked result into a `nuclei_known_false_positive`
   issue instead of a finding. Its raw data holds `"suppressed": true`, the
   reason, the template id, the matcher, the target and the whole result.
3. The evidence store keeps the issue in the `issues` table with the action it
   came from; the wrapper's raw JSONL is stored unchanged as for any action.
4. The report lists no finding for it and notes it under Limitations & Notes,
   once per run for the same template, matcher and target, for example:

```
nuclei_known_false_positive: waf-detect matched apachegeneric on dvwa.lab (http://172.31.77.11:80); not reported as a finding (known false positive: this matcher keys on generic Apache response traits, so it matches plain Apache servers and does not show a WAF).
```

The bracketed part is the URL nuclei matched at. A run scans the pinned
address with the hostname in the `Host` header, so it is usually the address;
it is left out when it is just `http://` or `https://` followed by the target.

Loading the list is fail-closed in the same way as the write-method list: if
it is missing, not JSON, has no `suppressions` list, or has an entry without a
non-empty `template_id`, `matcher_name` and `reason`, every nuclei run is
refused with status `false_positive_list_unavailable`. Operators with their
own list pass `false_positives_path=` to `NucleiTool`; it replaces the bundled
one.

### Severity mapping

nuclei rates most hardening findings `info`. `src/op06d/severity_mapping.json`,
shipped with the package, raises a few of them to the severity they are
usually reported at, and maps two more nuclei tags to a category.
Normalization applies it (`op06d.normalize`), after the false-positive list:
a suppressed result is never mapped. The same file holds the nmap rules that
rate web services served over HTTP without TLS; they also read httpx and
nuclei results and are described in
[nmap-tool.md](nmap-tool.md#output) under "Web services served over HTTP
without TLS".

Each nuclei rule has:

| Field | Meaning |
|---|---|
| `id` | the rule's name, unique in the file |
| `source_tool` | `nuclei` (`nmap` for an nmap rule) |
| `template_ids` | the template ids the rule covers, each spelled out exactly (no wildcards); a template id belongs to one rule at most |
| `condition` | `always`; `extracted_contains` with a `value`: one of the result's extracted values contains `value` as a whole word (letters and digits, case-insensitive); `extracted_has_version`: an extracted value contains a dotted version number, an SSH protocol prefix such as `SSH-2.0-` not counted |
| `severity` | `low`, `medium`, `high` or `critical` |
| `category` | optional: the finding's category when the rule applies |
| `reason` | one plain sentence for the client, shown in the report |

An nmap rule has `id`, `source_tool` (`nmap`), `condition`, `severity`,
`category` and `reason` as above, and no `template_ids` or `value`. Its
`condition` is `cleartext_http_content`, `cleartext_http_panel` or
`cleartext_http_unchecked`; it may limit itself to `ports` or to every port
but `excluded_ports` (a list of port numbers, not both); its `severity` may
be `info`, which sets the category and finding text without raising.

The bundled nuclei rules:

| Rule | Templates | Condition | Severity | Category |
|---|---|---|---|---|
| `version-disclosing-banner` | `apache-detect`, `nginx-version`, `microsoft-iis-version`, `lighttpd-detect`, `openresty-detect`, `php-detect`, `openssh-detect`, `sshd-dropbear-detect` | `extracted_has_version` | low | unchanged (technology) |
| `ssh-password-authentication` | `ssh-auth-methods` | `extracted_contains` `password` | low | misconfiguration |
| `ssh-sha1-hmac` | `ssh-sha1-hmac-algo` | `always` | low | misconfiguration |

The rules:

1. A rule only raises. It applies when its severity is above nuclei's; a
   finding nuclei already rates at or above the rule's severity is left as
   nuclei rated it, category included.
2. Each rule raises at most one finding per host and port in an action. A URL
   without a port counts as port 80 (`http`) or 443 (`https`). When several
   results qualify, for example `apache-detect` and `php-detect` on the same
   web server, the one whose template comes first in the rule's
   `template_ids`, then the lowest `finding_id`, is raised and the others stay as nuclei rated them. Each
   action is normalized on its own, so two actions in one run that both find
   the same banner each raise one.
3. These rules map only nuclei findings. nmap's open-port and service
   findings stay `info`, except a web service served over HTTP without TLS,
   which the nmap rules rate.
4. A raised finding keeps nuclei's rating in its evidence as
   `source_severity`, and the rule as `severity_rule` (`id` and `reason`). A
   category change changes the finding's `finding_id`, which stays
   deterministic.
5. The report counts and groups findings by the raised severity. Its
   Severity line names nuclei's rating and the reason, for example:

```
- **Severity:** Low (nuclei rated info; raised by OP-06D severity mapping: The SSH server accepts password logins, which exposes it to password guessing; allow key-based logins only.)
```

The HTML report shows the same text after the severity badge. Neither lists
`source_severity` and `severity_rule` again under Evidence. A finding no rule
raised is shown with nuclei's severity alone.

`tag_categories` maps nuclei tags to a category. It is checked after the
built-in tag mapping (`cve`, `kev`, `vuln` -> vulnerability; `exposure` ->
exposure; `misconfig`, `config` -> misconfiguration; `tech` -> technology) and
before `other`. The bundled table maps `detect` and `detection` to
technology.

Loading is fail-closed. If the file is missing, unreadable or not JSON, has
keys other than `description`, `rules` and `tag_categories`, or has a rule
with an unknown key, condition, severity or category, an empty or wildcard
`template_ids`, a missing `value` for `extracted_contains`, or no `reason`,
or an nmap rule with `template_ids` or `value`, both `ports` and
`excluded_ports`, or a port that is not a number from 1 to 65535,
`op06d run` refuses to start: it prints `error: ...` naming the file and the
problem and exits with status 2, before anything is written to the output
directory.

## Usage

```python
from op06d.tools import GatedToolbox, default_tools

tools = default_tools(
    eng,
    nuclei_template_dir="/opt/op06d/nuclei-templates",   # pinned, curated set
    nuclei_templates_pin="templates-2026-11-01",
    nuclei_curated_ids=None,                                # or {"my-check": Risk.ACTIVE_RECON}
)
toolbox = GatedToolbox(eng, gate, log, tools, approver=my_approver)
```

nuclei is registered only when `nuclei_template_dir` is given. For tests, inject
`runner`, `which` and `isdir`. Run the tests (no real nuclei is started):

bash / zsh:

```bash
uv run --extra dev pytest tests/test_nuclei_tool.py tests/test_nuclei_services.py
```

## Known limits

- **The default tag selection does not cover every template its tags imply**
  (investigated live in the lab against the pinned v10.5.1 set).
  `http-missing-security-headers` and `cors-misconfig` - both legitimately
  `misconfig`/`exposure` checks - are excluded from the default run because
  they are ALSO tagged `vuln` upstream, and this wrapper's `-exclude-tags`
  (every intrusive/exploit tag not explicitly selected) always wins over
  `-tags` in nuclei, regardless of a template's other tags. Dropping `vuln`
  from the exclude list to recover these two was tested and rejected: against
  the pinned set it pulls in ~1,479 additional templates, including malware
  C2-panel fingerprints and ~100 templates that use POST/fuzzing/redirects -
  an unreviewed, unacceptable widening of what "low-impact default" means.
  **This is an accepted, documented coverage limit, not a bug to route
  around with a blanket tag change.** An operator who specifically wants
  these two (or other individually-audited `vuln`-tagged-but-safe) checks
  can add them to `curated_ids` and have the planner select them by
  `template_ids` - that path does not touch the default tag selection at
  all. See `lab/PLANTED_VULNS.md` correction C-2 for the full investigation.
  The report's Assessment coverage section states this for every nuclei action
  that ran with a tag selection excluding `vuln`: the template pin, the tags,
  the templates-loaded count, and that templates tagged `vuln` and the other
  intrusive and exploit tags were excluded.
- **`summary.templates_loaded` can legitimately be `None`** for a very short
  scan if nuclei's `-stats-json` never ticks before the scan ends and the
  plain-text fallback line also wasn't printed (see Template-coverage instrumentation above) - treat a
  `coverage_warning` as "look closer", not necessarily as "nothing ran."
- **`tests/fixtures/nuclei_findings.jsonl` is hand-written** in nuclei v3
  format, not captured from a live run. Real nuclei v3.11.1 output from the
  lab is in `lab/captures/nuclei_*.jsonl` (`lab/RUNBOOK.md` Step 8), and
  Step 9 checks the parser against it.
- **Flags were verified against the pinned binary** (nuclei v3.11.1) in the
  lab: `lab/RUNBOOK.md` Step 7 prints the argv the wrapper builds and
  cross-checks each flag against `nuclei -h`, Step 8 runs them in real scans,
  and Step 11 confirmed that redirects stay off and that a hostile ambient
  config is ignored. Step 11's out-of-band sub-check is still
  INCONCLUSIVE (the lab has no local interactsh server that nuclei can
  register with), so `-no-interactsh` is shown to be accepted but a blocked callback is
  not demonstrated. The lab has no egress, so no public interactsh server
  can be reached from it. Re-run Steps 7, 8 and 11 after any change to the
  nuclei pin.
- The curated set is as safe as its contents: a template can still do more than
  its tags suggest. Review what goes in the pinned directory; the tag mapping is
  a classification, not a sandbox.
- The off-target check detects after the fact; it cannot stop a request.
- Without a service confirmed by httpx, a web application on a port other than 80 or
  443 is not scanned. Assessment coverage says so.
- On confirmed services, network templates try only the ports they name themselves,
  not every open port.
- The 90 s minimum per service is measured for the default-tag selection on the lab
  targets. A larger selection, or a slower target, can still be cut off at
  the deadline; plan the window with margin.
