# LLM planner (`op06d run --planner llm`)

`op06d run` has two planners:

| `--planner` | What decides the next action |
|---|---|
| `fixed` (default) | `plan_recon()`: an nmap service scan once per in-scope address or range, then an httpx probe of the open ports it found, an ffuf path discovery on the HTTP(S) services httpx confirmed and a nuclei default-tag scan of the same services, each once per listed host name by `intensity.name_and_ip` ([engagement-parser.md](engagement-parser.md#how-the-fixed-planner-uses-name_and_ip)) |
| `llm` | the `Orchestrator` loop ([orchestrator.md](orchestrator.md)), driven by a model through an adapter in `op06d.llm` |

A nuclei action the model proposes without `port` or `scheme` scans the HTTP(S)
services httpx confirmed in this run for the same target; the model does not choose or see
that list as a parameter. Without a confirmed service, nuclei gets the bare address and
for web services tries only ports 80 and 443, so the model should run httpx first. With
`port` or `scheme`, nuclei scans that one URL
([nuclei-tool.md](nuclei-tool.md#targets)).

Both planners use the same `GatedToolbox`, audit log, evidence store and report.
Both store each action, with its findings and issues, in the evidence store as
soon as it finishes, so a stopped run keeps every action that finished before
the stop.
The model proposes one action at a time, and every proposal goes through
`GatedToolbox.execute()` (validate, destructive check, the tool's own refusal,
`Gate.check`, operator approval, run, sanitize, record). The model has no other way to reach a tool. Nothing it emits
can widen scope, extend the window, raise the rate or skip approval.

ffuf runs only in the fixed plan. Its plugin sets `fixed_plan_only`, so the LLM
planner's toolbox is built without it: the model is not offered ffuf, its
system prompt does not name it, and an ffuf action it proposes anyway is refused
as `deny: unknown tool` ([plugin-boundary.md](plugin-boundary.md#what-a-plugin-declares)).

To preview an LLM run, give `op06d plan` the same planner options as `run`. It
checks them as `run` does, but builds no model adapter, calls no model and needs no
API key; it shows what the model will be offered, and says the actions are chosen
at run time. For a provider that is not local, the plan and the run brief also say
`data: findings about the client's systems will be sent to <provider>`. In the lab:

```
preflight: rc-lab-2026-11, llm planner; the model is not called, nothing is sent to the targets and nothing is written
window: open, closes in 3h57m (at 2026-12-02T06:33:54+00:00)
time left: 3h57m (14260s from now); every action must finish before the window end: one that would not fit when it starts is refused (window_too_short), and one still running at the end is stopped (deadline_reached)
intensity: max_rps=50 approve_ports_over=1000 name_and_ip=once destructive=false
planner: local/llama3.1:8b-instruct-q5_K_M (local endpoint 127.0.0.1:11434, format ollama), context 8192 tokens
limits: max_iterations=25 max_actions=20 max_wall_clock_seconds=3600.0 max_tokens=1000000
scope: in scope dvwa.lab, vampi.lab, 172.31.77.11, 172.31.77.14; out of scope 172.31.77.20
tools offered to the model: nmap (risk ACTIVE_RECON; parameters: ports, profile, scripts); httpx (risk ACTIVE_RECON; parameters: none); nuclei (risk ACTIVE_RECON; parameters: port, scheme, severity, tags)
dns: not resolved: the model chooses its targets at run time
actions: chosen by the model at run time; each goes through the same checks (refusal, gate, approval) when it is proposed
```

`op06d run --planner llm` prints the same preview as its run brief, after its
`planner` line and before the first model call, and asks EXIT / RUN NOW. The model is
called only after RUN NOW: typing `run` at the prompt, or `--run-now` given in advance.
EXIT (the default; also no answer, or no terminal) ends the run as `exited` without
calling the model ([The run brief](operator-runbook.md#the-run-brief)). The lab run
above, started without a terminal and without `--run-now` (`--quiet`):

```
run_id: a42c3ef4-aff2-46e0-9016-71979065690a
brief: rc-lab-2026-11, llm planner; nothing has been sent to the targets yet and the model has not been called
window: open, closes in 3h57m (at 2026-12-02T07:45:48+00:00)
time left: 3h57m (14260s from now); every action must finish before the window end: one that would not fit when it starts is refused (window_too_short), and one still running at the end is stopped (deadline_reached)
intensity: max_rps=50 approve_ports_over=1000 name_and_ip=once destructive=false
planner: local/llama3.1:8b-instruct-q5_K_M (local endpoint 127.0.0.1:11434, format ollama), context 8192 tokens
limits: max_iterations=25 max_actions=20 max_wall_clock_seconds=3600.0 max_tokens=1000000
scope: in scope dvwa.lab, vampi.lab, 172.31.77.11, 172.31.77.14; out of scope 172.31.77.20
tools offered to the model: nmap (risk ACTIVE_RECON; parameters: ports, profile, scripts); httpx (risk ACTIVE_RECON; parameters: none); nuclei (risk ACTIVE_RECON; parameters: port, scheme, severity, tags)
dns: not resolved: the model chooses its targets at run time
actions: chosen by the model at run time; each goes through the same checks (refusal, gate, approval) when it is proposed
nothing was run: EXIT / RUN NOW needs a terminal on stdin and stdout; add --run-now to run unattended
brief: EXIT: there was no terminal to answer and --run-now was not given; nothing was run
run_id: a42c3ef4-aff2-46e0-9016-71979065690a
status: exited (EXIT at the run brief; nothing was run)
actions: executed=0 denied=0 declined=0 tool_errors=0
findings: none
report (html): /captures/brief-llm/rc-lab-2026-11-a42c3ef4-aff2-46e0-9016-71979065690a.html
evidence store: /captures/brief-llm/evidence.db
audit log:      /captures/brief-llm/audit/rc-lab-2026-11.audit.jsonl
```

On the console, each step shows as it happens: a `propose` line with the action and
the model's stated reason (stripped of control characters and escape sequences, and
cut short when long), then the gate's decision, the action's start and its end. A
lab run through the local relay, which uses `lab/engagement-juice-shop.yaml`:

```
04:14:12Z  run      bc7bcc78-9813-4b52-bc00-1ca159316a56 engagement=rc-lab-juice-shop-2026-12 planner=llm model=local/llama3.1:8b-instruct-q5_K_M window-end=2026-12-01T08:14:11+00:00 max_iterations=12 max_actions=6 max_wall_clock_seconds=1800.0 max_tokens=300000
04:14:17Z  propose  step 1 nmap 172.31.77.10 profile=default - Initial reconnaissance of 172.31.77.10 to identify open ports and services
04:14:17Z  gate     step 1 allowed nmap 172.31.77.10
04:14:17Z  start    step 1 nmap 172.31.77.10 profile=default risk=ACTIVE_RECON
04:14:37Z  done     step 1 nmap ok 20s findings: info=1
...
04:15:40Z  end      planner stopped: max_actions (iterations=6 actions=6 input_tokens=13189 output_tokens=434)
```

The line types are in the operator runbook's
[What the console shows](operator-runbook.md#what-the-console-shows).

The model chooses its own targets from the in-scope list; `intensity.name_and_ip`
applies to the fixed planner only. The model may propose the same address under
its hostname and its IP, and the gate allows both, as each is in scope. The
report's Scope section says so.

## Quick start

These commands run OP-06D from a source checkout (see
[Working from source](../CONTRIBUTING.md#working-from-source)) with its virtual environment
active. The container image already includes the hosted provider; the `docker run`
commands for both providers are in the
[operator runbook](operator-runbook.md#5-run-and-monitor). Each run prints its brief
and waits for you to type `run` (RUN NOW) before the first model call; add `--run-now`
to a run without a terminal.

Hosted (Anthropic). The engagement file must allow it explicitly (see
[Engagement policy](#engagement-policy)). Install the extra and put the key in
the environment. There is no flag or config field for the key.

bash / zsh:

```bash
uv sync --extra llm-anthropic
```

bash / zsh:

```bash
printf 'Anthropic API key: '; read -rs ANTHROPIC_API_KEY; echo; export ANTHROPIC_API_KEY
```

bash / zsh:

```bash
op06d run --engagement eng.yaml --out out/ --planner llm --llm-provider anthropic
```

Local (Ollama on the same host, listening on loopback):

bash / zsh:

```bash
ollama pull llama3.1:8b-instruct-q5_K_M
```

bash / zsh:

```bash
op06d run --engagement eng.yaml --out out/ --planner llm --llm-provider local \
  --model llama3.1:8b-instruct-q5_K_M --context-tokens 8192
```

Linux host set up for the lab's local model relay: Ollama is bound to
the `docker0` bridge address, not loopback (see [lab/model-relay.md](../lab/model-relay.md#ollama-on-the-host-native-linux-eg-kali), "Ollama on
the host (native Linux, e.g. Kali)"), so a run on the host must name that
address as the endpoint and allow it as a private IP:

The address is normally `172.17.0.1`; this prints it:

bash (Linux):

```bash
ip -4 -br addr show docker0
```

bash (Linux):

```bash
op06d run --engagement eng.yaml --out out/ --planner llm --llm-provider local \
  --llm-endpoint http://172.17.0.1:11434 --llm-allow-private 172.17.0.1
```

Other local runtimes speak the OpenAI-compatible chat API.

llama.cpp server (constrained by a GBNF grammar):

bash / zsh:

```bash
op06d run ... --planner llm --llm-provider local --llm-runtime llamacpp \
  --llm-endpoint http://127.0.0.1:8080 --model <name>
```

LM Studio / vLLM (constrained by `response_format` `json_schema`):

bash / zsh:

```bash
op06d run ... --planner llm --llm-provider local --llm-runtime openai \
  --llm-endpoint http://127.0.0.1:1234/v1 --model <name>
```

To choose a model by name instead, put it in a [model profiles](#model-profiles)
file:

bash / zsh:

```bash
op06d run --engagement eng.yaml --out out/ --planner llm \
  --model-profiles model-profiles.yaml --planner-profile local-ollama
```

## Model profiles

A model profiles file is the operator's own list of model endpoints, by name. It is
separate from the engagement file: the profile says which model plans the run, and the
engagement's [`allowed_providers`](#engagement-policy) says whether that model's
provider may receive the engagement's data. `run`, `plan` and `preflight` take it with
`--model-profiles FILE` and `--planner-profile NAME`, together with `--planner llm`.
`op06d web` takes the same file with `--console-profile NAME`, for the model of its
[chat](operator-runbook.md#ask-about-a-run).
[`examples/model-profiles.yaml`](../examples/model-profiles.yaml) has one profile per
format.

```yaml
profiles:
  local-ollama:
    format: ollama
    base_url: http://127.0.0.1:11434
    model: llama3.1:8b-instruct-q5_K_M
  some-cloud:
    format: openai
    base_url: https://api.example.com/v1
    model: some-model
    key: env:SOME_API_KEY
```

The whole file is validated before anything runs, the profiles that are not chosen
included. An unknown field, a field given twice or a value of the wrong type is refused.
Errors name the profile and the field, and never show a key.

| Field | Default | Rule |
|---|---|---|
| `format` | required | `anthropic`, `openai`, `ollama` or `llamacpp` |
| `base_url` | required | used as written; see below |
| `model` | required | the model's name at that endpoint |
| `key` | none | `env:NAME` or `file:/absolute/path`, never the key itself. Required when the endpoint is not local, and for the `anthropic` format |
| `allow_private` | none | list of private IP addresses that `base_url` may use as a local endpoint |
| `context_tokens` | local 8192, `anthropic` provider 200000, others 32000 | the context size the model is served with |
| `max_output_tokens` | local 1024, `anthropic` provider 16000, others 4096 | per-reply cap; smaller than `context_tokens` |
| `timeout` | local 300, others 120 | seconds per request |
| `price_input_per_mtok`, `price_output_per_mtok` | local 0; built in for the known Anthropic models; otherwise unknown | US dollars per million tokens, both or neither. `--max-cost-usd` is refused without them |
| `output` | `json_schema` | `openai` and `ollama` only: `json_schema`, `json_object` or `none` |
| `token_limit_field` | `max_tokens` | `openai` only: `max_tokens` or `max_completion_tokens` |
| `temperature` | `0` | `0`, or `omit` to leave it out of the request; not for `anthropic` |

**`base_url`.** OP-06D adds the format's own path to `base_url` and changes nothing else:

| `format` | Added path | `base_url` is |
|---|---|---|
| `anthropic` | `/v1/messages` (added by the SDK) | the address without `/v1` |
| `openai` | `/chat/completions` | everything before that, usually ending in `/v1` |
| `ollama` | `/api/chat` | the server's address |
| `llamacpp` | `/v1/chat/completions` | the server's address |

A `base_url` that already ends in the added path, or in the start of it, is refused.
The URL holds no user name, password, query or fragment.

**What the endpoint accepts.** Services with an OpenAI-compatible API differ in
`response_format`, in the name of the token limit and in the temperatures they take. Set
`output`, `token_limit_field` and `temperature` from the service's own documentation.
`json_schema` sends the action schema with `strict: false`; `json_object` asks for any
JSON object; `none` sends no constraint. `llamacpp` always sends its grammar, and the
`anthropic` format sends no constraint. The setting is recorded as the run's
`output_mode` and never changes during the run: an endpoint that refuses the request ends
the run as `model_failure`. Every reply is validated strictly, whatever the setting.

**Provider.** The provider is where the data goes, from `base_url` alone. The profile's
name and format play no part in it.

| `base_url` host | Provider |
|---|---|
| `localhost`, a loopback IP, or a private IP listed in `allow_private` | `local` |
| `api.anthropic.com` | `anthropic` |
| any other host name | the host in lower case, with `:port` when it is not 443 |

An endpoint that is not local needs `https://`, and its certificate is checked. Refused:
public IP addresses, private addresses that `allow_private` does not list, `http://` to
a host that is not local, a trailing dot, and numeric forms such as `127.1`. OP-06D does
not resolve the name to decide: a DNS name is never `local`, even when it points to a
private address.

**Key.** Only the chosen profile's key is read, by `run` and `preflight`, and only once
the engagement allows its provider. It is sent to that profile's endpoint and nowhere
else; over plain `http://` it is sent to a loopback address only. A key is refused when
it is shorter than 8 characters, contains whitespace or is not plain ASCII. A key file
must be mode 0600 on POSIX. A key cannot be kept in a variable that tool processes
inherit (`PATH`, `LANG`, `LC_ALL`, `LC_CTYPE`, `TZ`, `TMPDIR`, `TEMP`, `TMP`,
`SYSTEMROOT`, `WINDIR`, `PATHEXT`).

**With other options.** A profile replaces the `--llm-*` options, `--model`,
`--context-tokens`, `--max-output-tokens` and the `--price-*` options, and using one of
them beside it is refused. The run limits (`--max-iterations`, `--max-actions`,
`--max-wall-clock`, `--max-tokens`, `--max-cost-usd`) still apply. One profile plans the
whole run: there is no failover to another.

## Flags

| Flag | Default | Notes |
|---|---|---|
| `--planner {fixed,llm}` | `fixed` | the LLM flags below are refused unless this is `llm` |
| `--model-profiles FILE`, `--planner-profile NAME` | none | choose the model by name, instead of the flags down to `--llm-timeout` ([Model profiles](#model-profiles)) |
| `--llm-provider {anthropic,local}` | required for `llm` without a profile | |
| `--model` | `claude-opus-5-6` / `llama3.1:8b-instruct-q5_K_M` | |
| `--llm-endpoint` | local: `http://127.0.0.1:11434` | local only; the anthropic provider always uses `https://api.anthropic.com` |
| `--llm-runtime {ollama,llamacpp,openai}` | `ollama` | local only; selects the constrained-output mechanism |
| `--llm-allow-private IP` | none | local only, repeatable; see the endpoint rule below |
| `--context-tokens` | anthropic 200000, local 8192 | set it to the context size the model is actually served with |
| `--max-output-tokens` | anthropic 16000, local 1024 | per-reply cap |
| `--llm-timeout` | anthropic 120 s, local 300 s | per request |
| `--max-iterations` | 25 | planner calls |
| `--max-actions` | 20 | tool invocations, meaning executed actions plus tool errors |
| `--max-wall-clock` | 3600 s | |
| `--max-tokens` | 1000000 | input plus output tokens across the whole run |
| `--max-cost-usd` | off | needs prices. These are built in for `claude-opus-5-6`, `claude-opus-5-5`, `claude-sonnet-5-5` and `claude-haiku-5-5`; otherwise pass `--price-input-per-mtok` / `--price-output-per-mtok`. Local runs are priced at 0. |

Every limit is enforced in code by the orchestrator. Hitting one ends the run
cleanly: the reason is written to the audit log (`loop_terminated`), the
evidence store and the report, and the HTML report is still produced.

| Termination | Meaning |
|---|---|
| `objective_met` | the model replied `{"type": "done", ...}` |
| `max_iterations`, `max_actions`, `max_wall_clock` | that limit was reached; for `max_wall_clock`, also when less than 60 s of it are left for another action |
| `window_ending` | less than 60 s are left before the window end for another action |
| `max_tokens`, `max_cost` | the next call could not fit the remaining budget, or the reported usage crossed it. A reply that crosses the budget is never acted on. |
| `model_failure` | non-retryable API error, or retries exhausted |
| `model_refused` | the model declined the request (`stop_reason: refusal`). Not retried. |
| `planner_failure` | 3 planner steps in a row failed, each from an invalid reply or an unexpected exception in the model call. An `LLMError` does not count: it ends the run at once as `model_failure` or `model_refused`. |
| `targets_degraded` | every in-scope address was quarantined as degraded during the run; the run is closed as `targets_degraded` ([orchestrator.md](orchestrator.md#target-health)) |
| `interrupted` | the operator stopped the run (Ctrl+C or `docker stop`); the run is closed as `interrupted` and the report says no further actions were proposed ([Stopping a run](operator-runbook.md#stopping-a-run)) |
| `window_expired`, `window_not_open`, `operator_stop`, `gate_unusable`, `audit_failure` | as in [orchestrator.md](orchestrator.md) |
| `internal_error` | op06d itself failed during the loop (for example the evidence store could not be written); the run is closed as `failed` |

The run's status follows its termination: `completed` for `objective_met`, the run
limits (`max_iterations`, `max_actions`, `max_wall_clock`, `max_tokens`, `max_cost`) and
`operator_stop`; `incomplete` for `window_expired`, `window_not_open`, `window_ending`,
`model_failure`, `model_refused`, `planner_failure`, `gate_unusable` and
`audit_failure`; `targets_degraded` for `targets_degraded`; `interrupted` for
`interrupted`; `failed` for `internal_error`. `completed`, `incomplete` and
`targets_degraded` runs exit with status 0.

**Token budget per request.** Before each call the input is estimated as
characters / 3. The request's output cap is then
`min(--max-output-tokens, max_tokens - used - estimated input)`, and the
adapter sends that as the request's `max_tokens` (Ollama: `num_predict`). If
fewer than 256 output tokens would be left, the run ends as `max_tokens`
without calling the model. The budget can therefore be overshot only by the
error in the input estimate. The cost cap is checked the same way but does not
shrink the output cap.

## Engagement policy

The engagement file decides which providers may receive its data:

```yaml
planner:
  allowed_providers: [local, anthropic, api.example.com]   # at least one
```

An entry is `local`, `anthropic` or a [provider's](#model-profiles) host name, with
`:port` when the port is not 443. There are no wildcards, and each host is listed by its
full name. Without a `planner:` block, only `local` is allowed. Any other provider sends
findings to a third party, so it must be listed explicitly. A disallowed provider is
refused before anything runs: no output directory, no audit log, no evidence. The error
names the provider and the block to edit.

A `console:` block with the same `allowed_providers` list holds the policy for the
console role. Each role has its own block: allowing a provider for one never allows it
for the other, and without its block a role gets `local` only. `op06d run` uses the
planner role, and the [chat of `op06d web`](operator-runbook.md#ask-about-a-run) the
console role, with the list the run recorded when it started.

## Egress and data handling

### Not local (`--llm-provider anthropic`, or a profile of another provider)

- **Egress:** HTTPS to one endpoint only: `api.anthropic.com` for
  `--llm-provider anthropic`, or the profile's `base_url`. A redirect is an
  error and is not followed. No environment variable of the SDK
  (`ANTHROPIC_BASE_URL` and the rest) changes the address or the credential.
  With `ANTHROPIC_CUSTOM_HEADERS` set, a run in the `anthropic` format is
  refused before it starts, because the SDK would add those headers to every
  request; other runs are not affected. Standard `HTTPS_PROXY` settings are
  honoured.
- **What leaves the host:** the system prompt (engagement ID, objective,
  in-scope and out-of-scope lists, window, rate cap, tool list) and every
  observation. Observations are the sanitized tool findings, such as open
  ports, service banners and nuclei matches, wrapped as
  `UNTRUSTED_TOOL_OUTPUT`. **Findings about the client's systems are sent to the
  provider** and handled under the provider's data-retention terms. Raw tool
  output is not sent; it stays local as evidence.
- Claude Opus 5.6 needs 30-day data retention on the API
  organization or workspace, unless Anthropic has approved an exemption; without it
  the API answers HTTP 400.
- List a provider other than `local` in `planner.allowed_providers` only when
  the engagement's authorization allows third-party processing.
- Refusal fallbacks are not used: only the configured model ever answers. If it
  declines a request, the run ends as `model_refused`, recorded in the audit
  log and the report.

### Local (`--llm-provider local`, or a profile of the `local` provider)

- **Egress:** none beyond the endpoint, which must be `localhost`, a loopback
  IP, or a private IP literal you list with `--llm-allow-private` (in a
  profile, `allow_private`). Any other
  endpoint is refused, including DNS names, public addresses and
  `0.0.0.0`. The adapter ignores proxy environment variables and does not
  follow redirects.
- **Data stays on the host:** Ollama runs on the host and listens on
  loopback (on a Linux host set up for the lab relay, on the `docker0`
  bridge address instead; see [Quick start](#quick-start)). The orchestrator runs on the same host and reaches the tools only
  through the gated toolbox. Findings never leave the machine.
- **Constrained output:** Ollama gets the action JSON schema as `format`,
  llama.cpp gets an equivalent GBNF grammar, and OpenAI-compatible servers get
  `response_format: json_schema`. The tool name is restricted to the
  registered tools. The reply is still parsed strictly; see below.
- **Parameter shapes:** each tool declares a JSON-schema fragment per
  parameter (`parameter_schema()`, built from the constants its
  `validate_parameters` uses). The planner prompt shows each parameter with
  its type and allowed values, for example `severity (array of: info, low,
  medium, high, critical)`, and the action schema has one branch per tool
  with that tool's parameters and no others. This is guidance:
  `validate_parameters` is still the check, and a comma-separated string
  where a list is expected is still refused. The GBNF grammar carries the
  same keys and value shapes, with the keys in name order and without numeric
  ranges or list length limits. The OpenAI-compatible request sends the
  schema with `strict: false`, because strict mode requires every property
  to be required and a tool's parameters are all optional.
- With the `--llm-*` flags, if an Ollama server rejects the schema `format`
  (HTTP 400, as older versions do), the adapter switches to plain JSON mode (`format: "json"`) for the rest
  of the run and relies on strict validation alone. The mode in use is stored
  with the run's planner record (`output_mode`) and shown in the report's
  Planner section ("Output mode"). The llama.cpp and
  OpenAI-compatible runtimes do not drop their constraint, and neither does a
  model profile of any format: set its `output` instead.
- Ollama receives `num_ctx = --context-tokens`. For llama.cpp, LM Studio and
  vLLM, the context size is set when the server is launched, so pass the same
  value as `--context-tokens`.

### Where op06d actually runs

- **Operator host (product deployment):** op06d, nmap, httpx, ffuf and nuclei run together
  in the container image on the operator's host (or, from a source checkout,
  directly on it). The modes behave as described above; from the image, the
  local endpoint must be reachable from the container (see
  [container.md](container.md)), and the EXIT / RUN NOW and approval prompts need
  `docker run -it`.
- **The sealed lab:** op06d and the tools run *inside* the scanner container on
  `labnet`. That network is `internal: true`, with no route to the host or the
  internet, so on its own a lab LLM run can reach neither host Ollama nor
  `api.anthropic.com`. An opt-in **model-relay overlay**
  (`lab/model-relay.local.yml` / `lab/model-relay.anthropic.yml`, driven by
  `lab/model_relay.py`): a second internal network joins only the scanner and
  a relay container, and the relay forwards to exactly one upstream - host
  Ollama, or `api.anthropic.com:443` as raw TLS passthrough filtered on the
  SNI. The targets are not on that network, the overlay does not modify the
  base `lab/docker-compose.yml` or its no-egress isolation, and the anthropic relay starts
  only for an engagement that allows it. See [lab/model-relay.md](../lab/model-relay.md).

## Replies, failures and context

- **Strict validation:** a reply must be exactly one JSON object that matches
  the action schema, `{"type":"action","tool","target","parameters","reason"}`
  or `{"type":"done","summary"}`, with no other keys. Malformed or partial
  JSON is recorded in the audit log (`invalid planner reply: ...`) and is
  never executed. The model is told and asked again, up to 3 consecutive
  failures (`planner_failure`).
- **Transient API errors** (408, 409, 425, 429, 5xx, 529, connection errors and
  timeouts) are retried with exponential backoff and jitter, honouring
  `retry-after` up to 60 s. There are 4 attempts. The SDK's own retries are
  disabled, so this is the only retry layer. Anything else, or exhausted
  retries, ends the run as `model_failure`, recorded with its HTTP status or
  error type; the response body is never logged or stored. A failure never bypasses the gate,
  because the model has no path to the tools except `GatedToolbox.execute()`.
- **Context budget:** `--context-tokens` × 3 characters, minus the system
  prompt and the output reserve, bounds the message history. Each tool
  observation is capped at a third of that budget. When an observation is cut,
  the `UNTRUSTED_TOOL_OUTPUT` header, data notice and END marker are kept and
  the cut is marked (`[... N characters elided to fit the context budget ...]`).
  Older observations are elided when the history does not fit.

## Approvals and declines

The model's actions need operator approval as any other action does: at or
above the approval threshold (INTRUSIVE), or when a tool asks for it (an nmap
call scanning more ports per host than `intensity.approve_ports_over`, see
[nmap-tool.md](nmap-tool.md#approval-by-volume)). Without a terminal for the
prompt, every such action is declined. An action that would be refused anyway
never reaches the prompt: for example an nmap scan too slow to finish at the
engagement's `max_rps` (`full` with `scripts` at 50 rps) is refused as
`profile_too_slow` first, and the model is told it was refused and why
(`Step <n> was refused by the gate and was NOT run: deny: profile_too_slow: ...`).
In the same way, an action that would not finish before its deadline, the window
end or the run's wall-clock end (`--max-wall-clock`) if that comes first, is refused
as `window_too_short` and the run goes on; one still running at the deadline is
stopped there (`deadline_reached`,
[gate-rate-and-window.md](gate-rate-and-window.md#the-window-bounds-every-action)).

A declined action is not run, and the run goes on: the model is told, in place
of a result,

```
Step 1 was NOT run: the operator declined nmap on 172.31.77.10 with {"profile": "aggressive"}. Do not propose it again, and do not propose a broader, louder or higher-risk variant of it against 172.31.77.10 (more ports, the aggressive profile, intrusive scripts). Propose something different or finish.
```

The parameters are the redacted ones (`its default parameters` when there are
none). An exact repeat of a declined or denied action is not re-submitted; the
model is told it was already refused. A different action that still needs
approval, such as a `full` scan after a declined `aggressive` one, stops at the
prompt again, with its own reason. Here the objective asked for an aggressive scan and then a full port scan, and the operator declined both (the prompts are left out):

```
06:04:02Z  propose  step 1 nmap 172.31.77.10 profile=aggressive - Initial aggressive nmap scan to gather information about the target
06:04:02Z  gate     step 1 allowed nmap 172.31.77.10 (needs approval: risk INTRUSIVE)
06:04:02Z  approve  step 1 nmap 172.31.77.10 profile=aggressive risk=INTRUSIVE (needs approval: risk INTRUSIVE): Initial aggressive nmap scan to gather information about the target - waiting for the operator
06:04:04Z  approve  step 1 declined nmap 172.31.77.10 (needs approval: risk INTRUSIVE)
06:04:05Z  propose  step 2 nmap 172.31.77.10 profile=full - Run a full port scan to gather information about the target
06:04:05Z  gate     step 2 allowed nmap 172.31.77.10 (needs approval: 65535 ports > 1000)
06:04:05Z  approve  step 2 nmap 172.31.77.10 profile=full risk=ACTIVE_RECON (needs approval: 65535 ports > 1000): Run a full port scan to gather information about the target - waiting for the operator
06:04:07Z  approve  step 2 declined nmap 172.31.77.10 (needs approval: 65535 ports > 1000)
06:04:08Z  propose  step 3 nmap 172.31.77.10 profile=default - Run a default nmap scan to gather basic information about the target
```

To end the run instead of declining step by step, press Ctrl+C
([Stopping a run](operator-runbook.md#stopping-a-run)).

## Secrets

- With `--llm-provider anthropic`, `ANTHROPIC_API_KEY` is read from the
  environment only. A profile's key is read from the variable or the file that
  its `key` names. A key is never accepted as a flag, never written to the
  engagement or profiles file, and never logged.
- Tool processes get a fixed list of environment variables, and no key is in it.
- The key is registered with `op06d.redaction`, which scrubs it from every
  audit entry, from every evidence-store row (and therefore from the report)
  and from CLI error output. Anything shaped like an Anthropic key
  (`sk-ant-...`) is scrubbed whether or not it was registered.
- Tests assert that the key appears in none of the audit log, the evidence
  store files or the report, and that no key-shaped string is committed to the
  repository.

## Report

LLM runs add a **Planner** section: planner, role, profile name (with a
profile), provider, model, endpoint class (hosted or local), endpoint host,
format, output mode, configured context size, iterations, tool actions,
termination reason, input and output tokens, and the limits in force. The
settings are stored before the first model request, so a run that ended without an
outcome from the planner (EXIT or a stop at the run brief, refused, failed or
killed) has the section too: its termination reason is `none recorded`, with the
reason why, and it has no iterations, tool actions, tokens or output mode. The
audit log carries the same configuration as a `planner_config` entry, and
`op06d preflight` records it with its options. None of them holds the key,
where it is read from, or the endpoint's path.
A `--planner fixed` report has no Planner section.

## Model choice

- Hosted default: `claude-opus-5-6`.
- Local dev default: an ~8B instruct model with strong tool calling,
  quantized Q4/Q5, for example `llama3.1:8b-instruct-q5_K_M` on Ollama, with
  `--context-tokens 8192`. Larger contexts need more VRAM; whatever you pass
  to `--context-tokens` is what the server is asked for.
