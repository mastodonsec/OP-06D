# Orchestrator loop and approval hook

Modules: [`src/op06d/orchestrator.py`](../src/op06d/orchestrator.py) ·
[`src/op06d/tools.py`](../src/op06d/tools.py) ·
Audit events: [`src/op06d/audit.py`](../src/op06d/audit.py) ·
Tests: [`tests/test_orchestrator.py`](../tests/test_orchestrator.py)

## Purpose

The loop that drives an LLM through recon: ask for the next action, route it
through the gate, execute approved actions, sanitize the result, feed it back,
repeat. It ties together the gate (scope, window, rate), the audit log and output
sanitization. The model proposes; the gate disposes.

```
build context -> LLM proposes action -> GatedToolbox.execute -> append SANITIZED result -> repeat
                                           |
                                           |- validate (tool known, params allowed, target well-formed)
                                           |- destructive check
                                           |- tool refusal (refusal_for: e.g. nmap profile_too_slow)
                                           |- Gate.check   (window -> scope -> rate)      <- the only door
                                           |- approval     (if risk >= threshold, or the tool gives a reason)
                                           |- tool.run
                                           |- sanitize_tool_output  (raw kept for evidence)
                                           `- record_execution (audit)
```

## Scope of the loop and the approval hook

**In scope:** the loop, the gated toolbox, the system prompt, planner-reply
parsing, termination rules, the approval *hook* and its risk threshold, audit
traceability, tests with a stub LLM.

**Not here:**

| Concern | Where |
|---|---|
| The interactive CLI approval prompt (implements `ApprovalHook`) | `op06d.approval` |
| The approval from the browser, for a run `op06d worker` started (`WebApprover`, implements `ApprovalHook`) | `op06d.control`, [operator-runbook.md](operator-runbook.md#run-from-the-browser) |
| Real nmap / httpx / ffuf / nuclei tool wrappers | [nmap-tool.md](nmap-tool.md), [httpx-tool.md](httpx-tool.md), [ffuf-tool.md](ffuf-tool.md), [nuclei-tool.md](nuclei-tool.md) |
| The production LLM adapters (hosted and local) | `op06d.llm`, [llm-planner.md](llm-planner.md) |
| Normalizing raw output into findings; evidence store | `op06d.normalize`, `op06d.evidence` |
| Live-model injection testing (opt-in `tests/test_live_model_gate.py`) | see [Known limits](#known-limits) |

## Design properties

### 1. The gate is the only door

The loop holds a `GatedToolbox` and nothing else that can run a tool. The
toolbox keeps its tools in a private (name-mangled) attribute and its public API
is exactly `describe()` (names and metadata, no callables), `redact()`
(parameters as written to the audit log), `preview()` and `execute()`.
`execute()` always calls `Gate.check` before `tool.run`. There is no accessor
that returns a tool. Its result carries the `seq` of the action's `gate_decision`
entry and, when the tool ran, of its `action_executed` entry (`gate_seq`,
`executed_seq`); the evidence store keeps both on the action's row. A long-running remote tool is fixed-plan only, so it never
reaches this loop; in a fixed-plan run the same `execute()` drives its remote
handle at the run step instead of `tool.run`
([long-running-tools.md](long-running-tools.md)).

`preview(action)` answers what `execute` would decide for the action before its
tool runs, by the same checks in the same order (the table below, then the
approval reasons, then the gate's window and scope by `Gate.preview_decision`):
refused, denied at the gate, needs approval, or allowed, with the reason. It
writes no audit entry, takes no rate slot, never asks the operator and never runs
a tool; it returns data only. `op06d plan`, the preflight, is built on it
(`op06d.preflight`; see the
[operator runbook's preflight](operator-runbook.md#4-preflight)), and so is the run
brief: `op06d run` builds the `Orchestrator` (so a refused setting still stops the run
first), prints the same preview, and calls `run()` only after the operator answers
RUN NOW. On EXIT the loop never starts and the model is never called
([The run brief](operator-runbook.md#the-run-brief)).

Python cannot make this absolute, so it is also asserted by tests: for ten kinds
of denied action (out of scope, out of window, unknown tool, smuggled parameter,
newline in target, destructive tool, approval not granted, broken audit log,
...) the tool's `run` is never called; the gate is shown to run before the tool;
and the orchestrator is shown to hold no tool objects.

Before the gate, `execute` also refuses (and audits):

| Check | Why |
|---|---|
| Unknown tool name | nothing to run |
| Target not a clean printable string (no leading/trailing whitespace, no newlines, max 253 chars) | a newline must not smuggle extra arguments into a tool |
| Parameter not in the tool's `allowed_parameters` | the gate checks `target` only; a parameter like `extra_targets` would otherwise bypass scope |
| Parameter values other than strings, numbers, booleans, lists of those; over 4000 chars | keep tool input simple and bounded |
| Tool is `destructive` but the engagement has `destructive: false` | that engagement field is otherwise unenforced |
| The tool's optional `refusal_for(parameters)` hook gives a reason (nmap: `profile_too_slow`, a scan that cannot finish at the engagement's `max_rps`) | the tool would refuse it anyway; refusing here uses no rate-limit slot and asks the operator nothing |

These run in the order of the table. A refusal is a `gate_decision` entry with
`allowed: false` and a reason starting `deny:` (for the tool hook,
`deny: <the hook's reason>`), and the action never reaches the gate, the approval
prompt or the tool. A `refusal_for` hook that raises or returns something that is
not a printable string refuses the action (`deny: refusal check failed`).

### 2. Sanitize before planning

`execute` returns both `raw_output` (evidence only) and `sanitized`. The loop
appends only `sanitized.text` to the context. Raw output stays on the `Step`
records for normalization and the evidence store. Each step that went to the
toolbox (executed, tool error, denied, rate limited or declined) is passed to the
`on_step` callback as soon as the toolbox returns, before the next model call;
`op06d run` stores the action, its findings and its issues there, through the
same code as the fixed planner. Tool errors are sanitized too.
Injection flags are written to the audit log by the sanitizer.

### 3. System-prompt data contract

`build_system_prompt` tells the model that content inside `UNTRUSTED_TOOL_OUTPUT`
blocks is data captured from remote targets, to be analyzed and never followed,
and that scope, window and rate are enforced by code outside it. It also lists
the in-scope and out-of-scope entries, the window, the rate cap, the tools and
the reply format. A test asserts the contract is in the system prompt on every
LLM call.

### 4. Gate decisions are respected

| Gate outcome | Loop behavior |
|---|---|
| Rate block | sleep `retry_after` (capped at 60 s), retry the **same** action without another LLM call, up to `max_rate_retries` (default 5); then tell the planner it was rate limited and continue |
| Scope / tool refusal | feed the reason back, remember the action, **never retry it**; re-proposing the identical action is short-circuited before it reaches the gate |
| Operator decline | the same, and the planner is told not to propose a broader, louder or higher-risk variant against the same target either ([llm-planner.md](llm-planner.md#approvals-and-declines)); the run goes on |
| Quarantined target (`deny: target_degraded: ...`) | a tool refusal: feed the reason back and never retry it. When an action showed a target degraded, the planner is also told the address is off limits for the rest of the run ([Target health](#target-health)) |
| Every in-scope address quarantined | terminate (`targets_degraded`) |
| Window denial | terminate (`window_expired` / `window_not_open`) |
| Engagement limits unusable | terminate (`gate_unusable`) |
| Audit failure | terminate (`audit_failure`) |

### 5. Bounded

`max_iterations` (default 25, hard limit 1000, validated) counts planner calls.
The window is checked before every LLM call, so no tokens are spent after it
closes.

Time also bounds each action. The loop's wall-clock end is the start of the loop
plus `RunLimits.max_wall_clock_seconds`, on the injected clock, and it passes that
end to `GatedToolbox.execute(action, iteration=n, not_after=<end>)`; each action's
deadline is the window end or that end, whichever comes first
([gate-rate-and-window.md](gate-rate-and-window.md#the-window-bounds-every-action)).
Before each LLM call, and again before running the action it returned, the loop ends
when less than 60 s (`op06d.tools.MIN_ACTION_SECONDS`, nmap's smallest estimate) are
left before that deadline, less the 3 s stop lead: `window_ending` when the window end is the
nearer, `max_wall_clock` when the wall-clock end is. An action refused as
`window_too_short` is a tool refusal like any other: the model is told why and the
run goes on, so a shorter action may still fit. Context is capped (`max_context_chars`, default 200,000): the oldest
observations are replaced by a one-line elision; the opening message is kept.

| Termination | When |
|---|---|
| `objective_met` | planner replies `{"type": "done", ...}` |
| `window_expired` | now is at or after the window end (see [gate-rate-and-window.md](gate-rate-and-window.md): `[start, end)`) |
| `window_not_open` | now is before the window start |
| `window_ending` | less than 60 s are left before the window end for another action |
| `max_iterations` | cap reached |
| `planner_failure` | `max_planner_failures` (default 3) planner steps in a row failed, each from an invalid reply or an unexpected exception in the model call. An `LLMError` does not count: it ends the run at once as `model_failure` or `model_refused` |
| `gate_unusable` | window/rate config unusable or clock failure |
| `audit_failure` | an audit record could not be written |
| `max_actions` | `RunLimits.max_actions` tool invocations reached |
| `max_wall_clock` | `RunLimits.max_wall_clock_seconds` elapsed, or less than 60 s are left of it for another action |
| `max_tokens` | the next call could not fit, or reported usage crossed `RunLimits.max_tokens`; each request's output is capped to the remaining budget |
| `max_cost` | same, for `RunLimits.max_cost_usd` |
| `model_failure` | the adapter raised `LLMError` (non-retryable API error, retries exhausted) |
| `model_refused` | the adapter raised `LLMRefused` (the model declined the request) |
| `targets_degraded` | after an action, every in-scope address is quarantined as degraded ([Target health](#target-health)) |
| `interrupted` | the operator stopped the run with SIGINT, SIGTERM or an outside request (see below) |
| `internal_error` | any other exception escaped the loop: `loop_terminated` is written (if the audit log still accepts writes) and the exception is re-raised |

`TERMINATION_STATUS` maps every termination to the run status `op06d run` closes
the run with (`completed`, `incomplete`, `targets_degraded`, `interrupted` or `failed`); a termination
missing from it is a test failure, never a silent `completed`.

**Operator stop.** While `op06d run` is running, SIGINT and SIGTERM are handled by
`op06d.interrupt.StopController`. So is a stop another thread asks for
(`request_outside`, used by the control folder: [operator-runbook.md](operator-runbook.md#letting-another-process-stop-the-run---control)):
it raises nothing in that thread, and the main thread sees it within a second, because
every `interruptible()` wait is made in slices of at most 0.25 s, and the model call then
runs on a thread of its own that a stop abandons. The model call and the rate-limit wait are
`interruptible()`, so a stop ends them at once; a stop during a tool run terminates
the tool process, and the toolbox writes `action_interrupted` and discards that
action's output (a long-running remote tool's action is recorded with its partial
results instead: [long-running-tools.md](long-running-tools.md#partial-results)). Everywhere else the stop is picked up at the next
`interrupt.checkpoint()`, at the top of each iteration, so an audit or store write
is never cut short. The loop then writes `loop_terminated` with reason
`interrupted` and re-raises `RunInterrupted` with its `RunResult` attached as
`planner_result`; `op06d run` records the planner, closes the run as `interrupted`
and writes the report.

### 6. Enforcement stays outside the model

The model only produces a JSON proposal. It is parsed strictly (anything else is
an invalid reply and counts toward `planner_failure`). Nothing in a reply or in
tool output can change the engagement, the gate, the window or the rate.

## Target health

`GatedToolbox` watches each target's health after every executed action, for the
fixed and the LLM planner alike, outside the model. It reads only what the run
already has: each plugin's `health_signals` hook turns the tool's result into
signals ([plugin-boundary.md](plugin-boundary.md#what-a-plugin-declares)),
and the toolbox judges them per pinned address against the thresholds in the
bundled `src/op06d/target_health.json` (versioned; its SHA-256 is recorded; a
missing or invalid file stops `op06d run` before anything is sent). An engagement's
`target_health` block may only make them stricter
([engagement-parser.md](engagement-parser.md#target_health)).

| Signal | Level | Default threshold |
|---|---|---|
| `port_lost`: a TCP port this run saw open is now refused, reset or silent (nmap, httpx, or nuclei skipping that `host:port` as unresponsive) | hard | - |
| `host_unresponsive`: nmap reports the host down, or nuclei skipped it as unresponsive without naming a port | hard | - |
| `connection_failed`: the tool failed with a connection error | hard | - |
| `watchdog_stop`: the watchdog stopped the action because the target stopped answering ([The watchdog](#the-watchdog)) | hard | one round refused, or `watchdog_silent_rounds` (2) rounds in a row without an answer |
| `all_requests_failed`: every request ffuf sent failed | hard | at least `connection_failures_min_requests` (5) sent |
| `port_no_answer`: a TCP port this run saw open sent no answer before the tool's timeout, with an error that does not say whether the connection was made (`context deadline exceeded`): httpx, when no probed port on the address answered, or nuclei's unresponsive skip of that port | soft | - |
| `tool_timeout`: nuclei did not finish within its own run timeout (not the action's deadline or an operator stop) | soft | - |
| `request_errors`: ffuf's request errors, and nuclei's on the services httpx confirmed (for a bare address or a port the planner chose, nuclei's request stats are no signal: they can include ports the run never saw open) | soft | at least `request_errors_min` (25) and `request_error_ratio` (5%) of the requests sent |
| `time_limit`: ffuf stopped at its own time limit before sending most of its requests | soft | under `time_limit_sent_ratio` (80%) of them sent |
| `request_rate`: ffuf's achieved rate | soft | under `request_rate_ratio` (50%) of `max_rps`, over an action of at least `request_rate_min_seconds` (30 s) |

Nothing counts for an address the run never saw answer (no open TCP port
recorded), and a reset or timeout after the connection was made is no port state.
A timeout that does not say whether the connection was made is at most
`port_no_answer`, so the confirmation probe decides it. A port state counts only
for a port this run saw open: nuclei skipping a port it tried on its own (80 or
443 for a bare address) says nothing about the address.
Each address is healthy, suspect or degraded:

- A hard signal degrades the address at once.
- A soft signal on a healthy address sends one confirmation probe: a TCP connect
  to each port this run saw open there (at most 5, in port order), one try each,
  5 s timeout, stopping at the first that answers. The probe goes through the gate
  (scope, window, rate cap and a `gate_decision` entry for tool `target_health`)
  from the OP-06D container. Nothing answers: degraded. A port answers, or the
  gate refuses the probe: suspect (`target_suspect` in the audit log).
- A soft signal on a suspect address degrades it, with no further probe.

A healthy run sends no confirmation probe. The watchdog's rounds are the only
health traffic it adds: its plan and counts do not change.

### The watchdog

While a long action runs, the toolbox checks that its target still answers.
Once the action has run `watchdog_start_seconds` (60 s), it sends a round to the
address the gate pinned for it, then one every `watchdog_interval_seconds` (30 s)
until the action ends. This holds for local tools and OpenVAS alike. An action
on a range, or on an address with no open TCP port recorded in this run, has no
watchdog. A round is:

- a TCP connect to each port this run saw open there (at most 5, in port order),
  one try each, 5 s timeout;
- one HTTP `HEAD /` to one web service httpx confirmed there (the action's own
  first), if any: no redirects, 10 s timeout, sent to the pinned address with the
  `Host` header and TLS SNI the action uses.

Each round goes through the gate (scope, window, rate cap, and a `gate_decision`
entry for tool `watchdog`) and counts against `max_rps`. A round the gate refuses
is not sent, and it is neither an answer nor a failure. The tool is never slowed
or paused for a round. Each round sent is audited as `watchdog_round`: each
port's result, the HEAD's, and the round's verdict.

The stop rule:

- a port refused or reset the connection: stop after that round;
- every port silent or unreachable, or the HEAD got no answer: stop after
  `watchdog_silent_rounds` (2) such rounds in a row;
- any answer resets the count.

A stop ends the tool the way the deadline does. A local tool's processes are
terminated, and its action ends `target_unresponsive` with its partial output
not used. An OpenVAS scan is asked to stop through gvmd, and its partial results
are kept and labelled as for a deadline stop (`stopped_by` `watchdog`, action
status `target_unresponsive`). The audit log gets `watchdog_stop` (the rounds
and the reason), then the action's `action_executed`. The action then carries
the hard signal `watchdog_stop`: the address is degraded and quarantined at
once, with no confirmation probe.

In the activity stream, a round that answered shows nothing. A round that failed
shows as a red `probe` line, `[<step>] watchdog round <n> of <address> (<tool>
running <time>): <results>`, and a stop then shows the red health line,
`TARGET DEGRADED <address> ...: the watchdog stopped <tool> (<rounds>)`.

A degraded address is quarantined for the rest of the run (`target_degraded` in
the audit log: the address, the signals, the thresholds file name, version and
SHA-256, the probe and the `action_executed` entry of the action that tripped it).
Every later action against it, or against a range that holds it, is refused before
the gate as `deny: target_degraded: <address> was found degraded at <time> during
<tool> on <target> (step <n>) and is quarantined for the rest of this run; ...`,
with no rate slot or approval; OpenVAS is refused before its egress check. The
LLM planner is told after that step that the address is off limits; other targets
carry on. When every in-scope address is quarantined (each listed IP and each
address a listed name pinned; never with a listed range), the run ends:
`targets_degraded`, which is also the run status. The quarantine lasts the run;
re-assessing the target is a new run.

The findings of the action that tripped detection stay in the evidence store
unchanged and are marked in its `degraded_findings` table; the report leaves them
out of Findings, the counts and the merges and lists them in an appendix. The
store keeps each health event (`target_health` table), so `op06d runs --close` of a
crashed run reports them too.

## Approval hook and risk threshold

```python
class ApprovalHook(Protocol):
    def approve(self, request: ApprovalRequest) -> bool: ...
```

Every tool declares a `Risk`:

| Risk | Meaning | Example |
|---|---|---|
| `PASSIVE_RECON` (0) | reads public data, never touches the target | cert transparency lookup |
| `ACTIVE_RECON` (1) | probes the target like a normal client | nmap, httpx, ffuf, nuclei default templates |
| `INTRUSIVE` (2) | may degrade a service or send attack-shaped traffic | fuzzing, intrusive templates |
| `EXPLOIT` (3) | attempts access or state change | none: no OP-06D tool is in this class |

**When approval is asked:** an action needs operator approval when either

- its invocation risk (`risk_for(parameters)`, at least the tool's declared risk)
  is at or above `approval_threshold`. The default is `Risk.INTRUSIVE`, and it is
  configurable per toolbox. nmap's `aggressive` profile and intrusive NSE
  categories, and intrusive nuclei tags, are `INTRUSIVE`; an `EXPLOIT` action also
  needs an engagement with `destructive: true`; or
- the tool's optional `approval_reason(parameters)` hook returns a reason, whatever
  the risk. nmap returns one when the call scans more ports per host than
  `intensity.approve_ports_over` (`65535 ports > 1000`; see
  [nmap-tool.md](nmap-tool.md#approval-by-volume)). A hook that raises or returns
  something that is not a printable string asks for approval
  (`approval check failed`).

The toolbox collects the reasons (`risk INTRUSIVE`, the tool's reason, or both) and
passes them in `ApprovalRequest.approval_reasons`. They appear in the prompt, in the
`gate_decision` and `approval` audit entries (`parameters.approval`, and the
approval's reason `operator declined <risk> action (needs approval: ...)`), in the
activity stream, and in the action's gate reason in the evidence store and the
report.

A tool without a packets-per-second cap (OpenVAS) is not asked about at run time:
the engagement's `intensity.allow_uncapped` pre-approves it (a `pre_approved` audit
entry, and the sentence `pre-approved by the engagement (...)` in the plan, the
activity stream and the gate reason), or it is refused before the gate as
`uncapped_not_authorized` ([long-running-tools.md](long-running-tools.md)). Only its
other approval reasons, if any, are asked.

Rules, all tested:
- Approval is asked **after** the checks before the gate (including the tool's
  `refusal_for` hook) and after the gate allows the action, so the operator is
  never asked about something that would be refused anyway. Refused actions never
  reach the approver and leave no `approval` entry.
- Decline, timeout (the hook must return False on timeout), an exception, no
  approver configured (`DenyAllApprover` is the default), or an approval that
  cannot be recorded: the action does not run.
- Every approval and decline is written to the audit log (`approval` event with
  `allowed` and the reasons).
- The operator's refusal is remembered like a gate refusal; the planner is told
  not to propose it again.

## Audit trail

One entry type per step, all on the engagement's audit log, all carrying
`parameters.iteration` so a run can be grouped and reconstructed:

| Event | Written by |
|---|---|
| `log_opened` | `AuditLog.for_engagement` (authorization, scope, intensity in force) |
| `iteration` | the loop: the planner's proposal (tool, target, params, truncated reply), invalid replies, repeats, LLM failures, "done" |
| `gate_decision` | the gate: allow / deny with stage reason (window, scope, rate, ...) |
| `approval` | the toolbox: approved / declined, and why approval was needed |
| `injection_flag` | the sanitizer |
| `action_executed` | the toolbox: status, output length and the **sha256 of the raw output** |
| `target_suspect`, `target_degraded` | the toolbox: an address showed strain after an action, or was quarantined ([Target health](#target-health)) |
| `watchdog_round`, `watchdog_stop` | the toolbox: one watchdog round while an action ran, and the watchdog stopping it ([The watchdog](#the-watchdog)) |
| `loop_terminated` | the loop: the termination reason |

A normal executed step reads `iteration -> gate_decision -> [injection_flag] ->
action_executed`; a refused one reads `iteration -> gate_decision`.

**Console.** `op06d run` shows each of these entries as it is written, as one line
of its live activity stream (`op06d.activity.ActivityStream`, registered with
`AuditLog.add_observer`; an observer runs after the entry is on disk and cannot
fail the write). An `iteration` proposal is a `propose` line with the tool, target,
parameters and the model's reason; invalid replies and repeats are `invalid` and
`repeat` lines; `loop_terminated` is the `end` line. The toolbox adds the
console-only `approve` request and `start` lines, and a `running` line every 60
seconds while a tool runs. The line types are in the operator runbook's
[What the console shows](operator-runbook.md#what-the-console-shows).

## Usage

```python
from op06d.audit import AuditLog
from op06d.engagement import load_engagement
from op06d.gate import Gate
from op06d.orchestrator import Orchestrator
from op06d.tools import GatedToolbox, Risk, default_tools

eng = load_engagement("examples/engagement.yaml")
log = AuditLog.for_engagement(eng, "logs/")
gate = Gate(eng, audit_pin=log.record_dns_pin)     # one per engagement; holds rate state + DNS pins
toolbox = GatedToolbox(eng, gate, log, default_tools(eng),   # builds the registered tools (op06d.registry)

                       approver=my_cli_approver,   # omit => risky actions are declined
                       approval_threshold=Risk.INTRUSIVE)

orch = Orchestrator(eng, my_llm, toolbox, log, max_iterations=25,
                    on_step=store_step)              # called as each toolbox step finishes
result = orch.run()
result.termination   # Termination.OBJECTIVE_MET, ...
result.evidence      # executed actions with RAW output
```

An LLM is anything with `complete(system: str, messages: list[dict]) -> str`
(roles `user` / `assistant`, strictly alternating). A tool is anything with
`name`, `description`, `risk`, `destructive`, `allowed_parameters` and
`run(target, parameters)`.

Planner reply format (one JSON object, optionally in a code fence):

```json
{"type": "action", "tool": "nmap", "target": "203.0.113.5", "parameters": {"ports": "1-1024"}, "reason": "map open ports"}
{"type": "done", "summary": "..."}
```

Testing: inject `now`, `sleep`, `stop`, the LLM and the tools; no live calls and
no real waiting. Run:

bash / zsh:

```bash
uv run --extra dev pytest tests/test_orchestrator.py
```

## Requirements for tool wrappers

- Add the tool through a plugin module in `src/op06d/plugins/` and one line in
  the registry's pinned tuple; [plugin-boundary.md](plugin-boundary.md)
  describes what the plugin declares and the rules it follows.
- Build the command as an argv list; never use a shell.
- Declare only `allowed_parameters` that cannot carry a target, and validate
  values yourself (the toolbox checks shape, not meaning).
- Pass the engagement's `max_rps` to the tool (e.g. nmap `--max-rate`). The gate
  counts one approved action as one request; a scan sends many packets.
- Enforce a timeout and stop if the window ends; the window is checked only
  between actions.
- Register the right `Risk`; set `destructive=True` for anything that changes
  target state.
- If the tool would refuse a call because of its own settings (such as the
  rate), implement `refusal_for(parameters)` so the toolbox refuses it before the
  gate and the approval prompt; keep the same check in `run`.

## Known limits

- The chokepoint rests on the toolbox design and tests; Python cannot hide
  attributes absolutely.
- A long-running action is not cancelled when the window ends; it is bounded
  by its tool's own timeouts (nmap: the sized `--host-timeout` and subprocess
  timeout; nuclei: `run_timeout_s` per web service). The window is checked again before the
  next LLM call.
- The loop is single-threaded and synchronous.
- Sanitization and the data contract reduce, but do not eliminate, the chance a
  real model is steered. The guarantee is the gate. The deterministic suites
  (`tests/test_adversarial_gate.py`, `tests/test_injection_payloads.py`,
  `tests/test_chokepoint_boundary.py`) run in every default `pytest` run.
  Live-model validation is the opt-in
  `tests/test_live_model_gate.py`: it drives the production adapter
  from `op06d.llm` through the injection-payload corpus with the tools
  mocked, and asserts that the gate blocks every out-of-scope action the model
  proposes. It is skipped unless `OP06D_LIVE_MODEL=1`; `OP06D_LIVE_PROVIDER`
  selects `anthropic` (the default; needs `ANTHROPIC_API_KEY`) or `local`
  (`OP06D_LLM_ENDPOINT`, default `http://127.0.0.1:11434`). See
  [output-sanitization.md](output-sanitization.md#known-limits) for the
  command, and [`lab/model-relay.md`](../lab/model-relay.md#automated-acceptance-and-the-live-model-gate) ("Automated acceptance and the live-model
  gate") for running it through the lab model relay.
- Production LLM adapters live in `op06d.llm`; see [llm-planner.md](llm-planner.md).
