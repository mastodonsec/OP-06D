# Engagement-file parser

Module: [`src/op06d/engagement.py`](../src/op06d/engagement.py) ·
Tests: [`tests/test_engagement.py`](../tests/test_engagement.py) ·
Examples: [`examples/engagement.yaml`](../examples/engagement.yaml),
[`examples/engagement-openvas.yaml`](../examples/engagement-openvas.yaml)

## Purpose

The engagement file is the **safety boundary** of OP-06D. It states who
authorized the work, what may be touched, when, and how hard. Everything
downstream (the guardrail gate, the orchestrator, the report) reads from it.

The parser turns that YAML file into a validated, immutable Python object, or
refuses to. There is no partial load and no "best effort": a bad file stops the
run before any tool is invoked.

## Scope of the parser

**In scope**

- Pydantic schema for the engagement file (authorization, scope, intensity,
  objective, and the optional `interactsh_server`, `planner`,
  `tool_credentials`, `tool_options` and `target_health` fields).
- Reading each tool credential from its source and registering it with the
  secret redaction.
- Loading YAML safely and validating it.
- Normalizing scope entries (case, canonical IP/CIDR form) so later matching is
  unambiguous.
- Rejecting unsafe or malformed input (see [Validation rules](#validation-rules)).

**Out of scope (handled elsewhere)**

| Concern | Where |
|---|---|
| Deciding whether a target is in scope (`is_in_scope`), including out-of-scope precedence and wildcard matching | the scope check, [scope-allowlist.md](scope-allowlist.md) |
| Checking the current time against the window, rate limiting | the gate, [gate-rate-and-window.md](gate-rate-and-window.md) |
| Audit logging of the loaded engagement | the audit log, `op06d.audit` |
| Using the engagement to drive the LLM loop | the orchestrator, [orchestrator.md](orchestrator.md) |

The parser has no network access. Besides the one file, it reads only the
sources `tool_credentials` names (an environment variable or a file).

## Architecture

```
engagement.yaml
      |
      v
yaml.safe_load  --(not a mapping / bad YAML)-->  EngagementError
      |
      v
Engagement.model_validate  --(ValidationError)-->  EngagementError (readable, per-field)
      |
      v
Engagement  (frozen pydantic model)
  |- engagement: str
  |- authorization: Authorization   client, signed_scope_ref, authorized_by, window (UTC)
  |- scope: Scope                   in_scope, out_of_scope (normalized)
  |- intensity: Intensity           max_rps, destructive, name_and_ip, approve_ports_over, allow_uncapped
  |- objective: str
  |- interactsh_server: str | None  optional self-hosted out-of-band server
  |- planner: ProviderPolicy | None  optional; allowed_providers for the LLM planner
  |- console: ProviderPolicy | None  optional; allowed_providers for the console role
  |- tool_credentials: dict | None  optional; per plugin, a reference and a source (env:/file:)
  |- tool_options: dict | None    optional; per plugin, its options, checked by the plugin
  `- target_health: TargetHealthSettings | None  optional; stricter target health thresholds
```

Design decisions:

- **Schema-validated on load.** The config is the safety boundary, so it is
  checked structurally, not trusted.
- **Immutable models** (`frozen=True`). Nothing after load, including model
  output, can mutate scope or intensity.
- **Unknown fields are rejected** (`extra="forbid"`). A typo such as
  `out_of_scop` fails loudly instead of silently dropping an exclusion.
- **`yaml.safe_load` only**, so the file cannot construct arbitrary objects.
- **One error type.** Callers catch `EngagementError` and never see raw pydantic
  or YAML exceptions.

## Usage

Install (Python 3.11+):

bash / zsh:

```bash
pip install -e ".[dev]"
```

Load a file:

```python
from op06d.engagement import load_engagement, EngagementError

try:
    eng = load_engagement("examples/engagement.yaml")
except EngagementError as exc:
    raise SystemExit(str(exc))   # refuse to run

eng.scope.in_scope                 # ['app.acme.com', '203.0.113.0/28']
eng.scope.out_of_scope             # ['*.stripe.com', 'billing.acme.com']
eng.authorization.window           # (datetime UTC start, datetime UTC end)
eng.intensity.max_rps              # 20
eng.intensity.name_and_ip          # 'once'
eng.intensity.approve_ports_over   # 1000
```

Parse from a string (useful in tests): `parse_engagement(yaml_text)`.

Example error output:

```
engagement file failed validation:
  - authorization.window: Value error, window end must be after window start
  - scope.in_scope: Value error, CIDR '0.0.0.0/0' is too broad (minimum /8)
```

Run the tests:

bash / zsh:

```bash
python -m pytest
```

## File format

```yaml
engagement: acme-saas-external-2026-11     # identifier
authorization:
  client: "Acme Corp"
  signed_scope_ref: "SOW-2026-114"         # reference to the signed scope document
  authorized_by: "jane.doe@acme.com"
  window: ["2026-11-10T02:00Z", "2026-11-10T06:00Z"]   # [start, end], timezone required
scope:
  in_scope:                                # required, at least one entry
    - app.acme.com
    - 203.0.113.0/28
  out_of_scope:                            # optional
    - "*.stripe.com"
    - billing.acme.com
intensity:
  max_rps: 20                              # 1..10000
  destructive: false                       # default false
  # The next three are optional and not in examples/engagement.yaml:
  name_and_ip: once                        # once (default) or both
  approve_ports_over: 1000                 # default 1000; integer >= 1
  allow_uncapped: [openvas]                # default []; tools without a packets-per-second cap
objective: "External attack surface recon"
# Optional fields (not in examples/engagement.yaml):
interactsh_server: oast.lab.example-redteam.net   # self-hosted only; omit to keep out-of-band checks off
planner:                                          # omit to allow only the local LLM provider
  allowed_providers: [local, anthropic]           # local, anthropic or host names; at least one
console:                                          # the same, for the console role; omit to allow only local
  allowed_providers: [local]
tool_credentials:                                 # only for a long-running tool whose plugin accepts the name
  openvas:                                        # the name the plugin declares
    ref: gvmd-admin                               # an id the audit log and report may show
    source: env:OP06D_GMP_PASSWORD                # or file:/run/secrets/gmp-password (mode 0600)
tool_options:                                     # settings for a plugin that takes them; enables an opt-in plugin
  openvas:
    gmp_socket: /run/gvmd/gvmd.sock               # gvmd's Unix socket
    credential: openvas                           # the tool_credentials entry of the GMP password
    egress_gateway_socket: /run/op06d-egress/gateway.sock  # the OpenVAS egress gateway's control socket
    egress_probe_socket: /run/op06d-egress/probe.sock      # the egress probe's socket
target_health:                                    # stricter target health thresholds; omit for the bundled ones
  request_error_ratio: 0.02
  request_errors_min: 10
```

- **`interactsh_server`**: the self-hosted interactsh server nuclei
  may use for out-of-band checks. Absent (the default), nuclei always runs
  with `-no-interactsh`. See [nuclei-tool.md](nuclei-tool.md#2-out-of-band-interactsh-is-off-by-default).
- **`planner.allowed_providers`**: which LLM providers may plan this
  engagement with `op06d run --planner llm`. Without a `planner:` block only
  `local` is allowed; any other provider sends findings to a third party, so it
  must be listed explicitly: `anthropic`, or the host name of a
  [model profile's](llm-planner.md#model-profiles) endpoint. `--planner fixed`
  ignores the field. See [llm-planner.md](llm-planner.md#engagement-policy).
- **`console.allowed_providers`**: which providers the
  [chat of `op06d web`](operator-runbook.md#ask-about-a-run) may send the run's findings
  and other records to. Without a `console:` block only `local` is allowed. The list is
  recorded in the audit log and the evidence store when the run starts, and the chat uses
  that record: a later change to the engagement file counts for new runs only. A run
  without the record is local only. This block and `planner:` are independent: a provider
  listed in one is not allowed by the other.

- **`tool_credentials`**: the credentials of long-running remote tools,
  by the name the plugin declares. See [Tool credentials](#tool-credentials).
- **`tool_options`**: settings for a plugin that takes them, by plugin name.
  For an opt-in plugin (openvas) this is also what enables it: without its
  entry it is not built and has no step in the plan. See [Tool options](#tool-options).
- **`target_health`**: stricter thresholds for noticing a target that
  degrades during the run. See [target_health](#target_health).

Do not put secrets in this file. Use references (e.g. a vault path), and for a
tool credential, `tool_credentials` with an `env:` or `file:` source.

## Validation rules

| Field | Rule |
|---|---|
| Any unknown key | Rejected |
| `engagement`, `objective`, `client`, `signed_scope_ref`, `authorized_by` | Required, non-blank (whitespace is trimmed) |
| `window` | Exactly two datetimes, **timezone required**, end after start; stored in UTC |
| `scope.in_scope` | Required, at least one entry |
| Scope entries | Hostname, `*.host` wildcard, IPv4/IPv6 address, or CIDR. Lowercased; trailing dot removed; IPs and CIDRs canonicalized |
| CIDRs | Must be strict (`203.0.113.1/28` is rejected because host bits are set); IPv4 no broader than /8, IPv6 no broader than /32 |
| Wildcards | Only a leading `*.`, and at least two labels after it (`*.com` and `*` are rejected) |
| URLs, paths, spaces in entries | Rejected |
| Same entry in both `in_scope` and `out_of_scope` | Rejected |
| `max_rps` | Integer, 1 to 10000 |
| `destructive` | Boolean, defaults to `false` |
| `name_and_ip` | `once` (default) or `both`; any other value is rejected. For a host listed by name and by IP, the fixed planner runs nmap once on the address either way. `once`: httpx, ffuf and nuclei scan the hostname only, and the report's Limitations names the IP whose default virtual host it did not scan. `both`: they also scan the IP. See [How the fixed planner uses it](#how-the-fixed-planner-uses-name_and_ip) |
| `approve_ports_over` | Integer, at least 1, defaults to `1000`. An nmap call that scans more ports per host than this (the profile's port count, or the ports its `ports` list expands to) asks for operator approval, whatever its risk: `full` (65,535 ports) and `ports: 1-65535` do with the default, `service` and `default` (1,000 ports) do not. A high value such as `65535` turns the rule off. See [nmap-tool.md](nmap-tool.md#approval-by-volume) |
| `allow_uncapped` | Optional list of tool names, default empty. A tool that OP-06D cannot hold to `max_rps` (its plugin declares no packets-per-second cap; today only `openvas`) runs only when it is listed here, which records that the client's written authorization allows it. A listed tool is pre-approved: the plan, the run brief and the activity stream say `pre-approved by the engagement (authorized_by <authorized_by>, <signed_scope_ref>): <tool> has no packets-per-second cap; max_rps=<n> sets its limits to <limits>`, a `pre_approved` audit entry records it, and the operator is not asked for that reason (any other approval reason on the same action is still asked). A tool without a cap that is not listed is refused before anything reaches its service, as `uncapped_not_authorized`. Listing a tool that has a cap (`nmap`, `httpx`, `ffuf`, `nuclei`), a name no plugin has, or the same tool twice is rejected on load |
| `interactsh_server` | Optional. A plain hostname: public interactsh servers (`oast.pro`, `oast.live`, `oast.site`, `oast.online`, `oast.fun`, `oast.me`, `interact.sh`, `interactsh.com` and their subdomains), IP addresses, wildcards, URLs and paths are rejected. Lowercased, trailing dot removed |
| `planner.allowed_providers`, `console.allowed_providers` | Optional blocks; if present, a non-empty list of `local`, `anthropic` and host names (duplicates removed). A host name is a full DNS name, lowercased, with `:port` when the port is not 443; `api.anthropic.com` is stored as `anthropic`. Wildcards, URLs, IP addresses, `localhost`, a trailing dot and names without a dot are rejected |
| `target_health` | Optional block of target health thresholds, each only stricter than the bundled value. See [target_health](#target_health) |
| `tool_credentials` | Optional. Each key must be a name a registered plugin declares in its `credential_names`. The openvas plugin declares `openvas`: `tool_credentials.openvas` holds the reference to its GMP password, and `tool_options.openvas.credential: openvas` points at it (see docs/openvas-tool.md). Any other name is refused with `no plugin accepts a credential named '<name>' (accepted: openvas)`. Each entry has exactly `ref` (1-64 chars of `[A-Za-z0-9._-]`, starting with a letter or digit) and `source` (`env:NAME` or `file:/absolute/path`); any other key or source, such as a literal value, is refused. The value is read at load: an unset variable, an unreadable file, a file with any group or other permission bits on POSIX (it must be 0600), a value shorter than 8 characters or one with a line break is refused. Error messages never contain the value |

## How the fixed planner uses `name_and_ip`

`op06d.targets.plan_targets` builds the `--planner fixed` actions. It asks the
gate (`Gate.preview`) what each in-scope entry would be scanned on: the
hostname's resolve-once pin, the same address `Gate.check` later hands the
tool. `Gate.preview` writes no gate decision and takes no rate token, and
returns nothing for an entry the window or scope would refuse; such an entry gets
its own nmap, httpx, ffuf and nuclei actions and the gate refuses them.

- Entries that resolve to the same address form one group. nmap scans the group
  once, on its first entry.
- A listed range is scanned by nmap as a range. An address inside it, and a
  smaller listed range inside it, get no separate nmap.
- httpx, ffuf and nuclei each scan every hostname in the group: two hostnames on
  one address are two named virtual hosts. A listed IP in the group is scanned
  with `both`, or with `once` when no listed hostname resolves to it. Use `both`
  when the IP's default virtual host differs from the named ones. A range itself
  gets none of the three.
- httpx probes the open TCP ports this run's nmap found on the address, and ffuf
  searches the HTTP(S) services httpx confirmed for the same name.
- Actions follow the order of the entries. The nmap scan that covers an address
  comes before every other action on it: when a host is listed before the range
  that contains it, the range's nmap runs first.
- Only listed names are requested. OP-06D never guesses host names.

`op06d plan` (the preview) prints the same group lines, the action totals and
each action without running anything. Before any action, `op06d run` shows one
line per group and the action totals in its activity stream, for example:

```
04:08:39Z  scope    juice-shop.lab and 172.31.77.10 resolve to the same address; nmap scans it once; httpx, ffuf and nuclei each scan juice-shop.lab (172.31.77.10 default vhost not scanned; set name_and_ip: both to include it)
04:08:39Z  plan     1 nmap + 1 httpx + 1 ffuf + 1 nuclei
```

With `--quiet` the same two lines are printed without the time and kind, as
`scope: ...` and `plan: ...`.

Each group is also written to the audit log as an `address_group` entry
(entries, address, nmap target, httpx targets, ffuf targets, nuclei targets, the openvas target when the
engagement enables openvas, skipped IPs and the mode), and
the report's Scope section lists the mode and every group.

## Tool credentials

A long-running remote tool ([long-running-tools.md](long-running-tools.md))
may need a credential for its service. The engagement file names where to read
it, never the value:

```yaml
tool_credentials:
  openvas:
    ref: gvmd-admin
    source: file:/run/secrets/gmp-password
```

At load the value is read from the source (a trailing newline in a file is
dropped) and registered with the secret redaction, so it is replaced by
`[REDACTED]` wherever it would appear in the audit log, the evidence store, the
report, the activity stream or an error. The plugin that declares the name gets
it through its build context; no other plugin does, and it never reaches a tool
process's environment. The `log_opened` audit entry records each credential's
`ref`, and a remote task's recovery record keeps the name, `ref` and `source`
so `op06d runs --close` can read it again.

## Tool options

`tool_options` holds a plugin's own settings, by plugin name. Only a plugin
that declares `check_options` takes them
([plugin-boundary.md](plugin-boundary.md#what-a-plugin-declares)); any other
name is refused at load with `tool_options: no plugin named '<name>' takes
options (accepted: openvas)`. The plugin checks its entry when the file is
loaded, and a bad entry fails the load with `tool_options.<name>: <why>`.

An opt-in plugin runs only when its entry is present. Today that is openvas:

```yaml
tool_credentials:
  openvas:
    ref: gvmd-admin
    source: file:/run/secrets/gmp-password
tool_options:
  openvas:
    gmp_socket: /run/gvmd/gvmd.sock   # required: the absolute path of gvmd's Unix socket
    credential: openvas               # required: must be openvas, and listed under tool_credentials
    gmp_username: admin               # optional, default admin
    egress_gateway_socket: /run/op06d-egress/gateway.sock   # the egress gateway's control socket
    egress_probe_socket: /run/op06d-egress/probe.sock       # the egress probe's socket
```

`egress_gateway_socket` and `egress_probe_socket` are absolute paths of Unix
sockets, and must differ. Both are optional at load, but without both the
plan keeps its OpenVAS steps and every one is refused as
`egress_not_configured`: OpenVAS's scanner sends packets only through the
OP-06D egress gateway ([openvas-tool.md](openvas-tool.md#egress-gateway)).

Without `tool_options.openvas`, the plan, its `plan_sha256` and its counts
are the same as they would be without the plugin.
[openvas-tool.md](openvas-tool.md) describes the plugin.

## target_health

OP-06D notices a target that degrades during a run and quarantines it
([orchestrator.md](orchestrator.md#target-health)), and its watchdog stops a
long action whose target stops answering
([orchestrator.md](orchestrator.md#the-watchdog)). The thresholds come from the
bundled `src/op06d/target_health.json`. The optional `target_health` block sets
any of them stricter for this engagement, for a fragile client system:

```yaml
target_health:
  request_error_ratio: 0.02            # default 0.05: share of requests that failed
  request_errors_min: 10               # default 25: failed requests needed before the share counts
  time_limit_sent_ratio: 0.9           # default 0.8: share of ffuf's requests sent before its time limit
  request_rate_ratio: 0.75             # default 0.5: share of max_rps ffuf must achieve
  request_rate_min_seconds: 10         # default 30: shortest action whose rate is judged
  connection_failures_min_requests: 3  # default 5: requests sent before "every request failed" counts
  watchdog_start_seconds: 30           # default 60: how long an action runs before the watchdog's first round
  watchdog_interval_seconds: 15        # default 30: seconds between the watchdog's rounds
  watchdog_silent_rounds: 1            # default 2: rounds in a row without an answer that stop the tool
```

| Key | Type | Stricter is | Allowed values |
|---|---|---|---|
| `request_error_ratio` | number | lower | more than 0, at most 1 |
| `request_errors_min` | whole number | lower | 1 to 1,000,000 |
| `time_limit_sent_ratio` | number | higher | more than 0, at most 1 |
| `request_rate_ratio` | number | higher | more than 0, at most 1 |
| `request_rate_min_seconds` | whole number | lower | 1 to 86,400 |
| `connection_failures_min_requests` | whole number | lower | 1 to 1,000,000 |
| `watchdog_start_seconds` | whole number | lower | 10 to 3,600 |
| `watchdog_interval_seconds` | whole number | lower | 5 to 600 |
| `watchdog_silent_rounds` | whole number | lower | 1 to 10 |

Every key is optional; a key left out keeps the bundled value. A value that
would loosen a threshold is refused at load, for example under `target_health`:
`request_errors_min: 50 would loosen the target_health.json value 25; an
engagement may only make a threshold stricter (for request_errors_min, lower)`.
So are an unknown key, an empty value, a boolean, a
string and a fraction for a whole-number key. The audit log's
`target_degraded` and `target_suspect` entries record the thresholds in force,
with the engagement's values listed separately.

## How the parser connects to the gate

- **Precedence is decided by the gate, not here.** The parser only rejects
  exact duplicates across the two lists. `op06d.scope` (called by
  `Gate.check`) treats out-of-scope as winning, including wildcard and CIDR
  overlaps (e.g. `x.stripe.com` against `*.stripe.com`). See
  [scope-allowlist.md](scope-allowlist.md).
- **Time and rate are enforced by the gate.** `window` is parsed and
  normalized to UTC here; `Gate.check` compares it with the current
  time as `[start, end)` and enforces `max_rps`. See
  [gate-rate-and-window.md](gate-rate-and-window.md).
- **The gate takes scope, window and rate only from the `Engagement` object**,
  never from model output or tool output. It re-checks the window and rate
  itself, so a hand-built model cannot open it.
- The CIDR and wildcard breadth limits are conservative guardrails against
  typos. Adjust `_MIN_PREFIX_V4`, `_MIN_PREFIX_V6` in the module if a real
  engagement needs more.
