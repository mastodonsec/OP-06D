# Long-running remote tools

Module: [`src/op06d/remote.py`](../src/op06d/remote.py) ·
Declaration: `LongRunning` in [`src/op06d/toolplugin.py`](../src/op06d/toolplugin.py) ·
Tests: [`tests/test_long_running_tools.py`](../tests/test_long_running_tools.py) ·
Fake tool: [`tests/fake_remote_tool.py`](../tests/fake_remote_tool.py)

## Purpose

Most tools are one process OP-06D starts and waits for. A remote tool is a
separate service OP-06D drives over its API, such as a vulnerability manager:
its scans take hours, it has no packets-per-second cap, and it needs its own
credentials. This page is for the author of such a tool's plugin. It says what
the plugin declares and implements, and what OP-06D does around it so that a
remote scan has the same guarantees as any other action: it is bounded by the
authorization window, it stops when the operator stops the run, it is stopped
after a crash, it is fully audited, and it touches only the address the gate
pinned.

The openvas plugin ([openvas-tool.md](openvas-tool.md)) is the long-running
plugin OP-06D ships. The fake remote tool in the tests uses every hook below
and is the reference for a new one.

Read [plugin-boundary.md](plugin-boundary.md) first: a remote tool is a plugin
like any other, with the extra fields and rules below.

## What the plugin declares

A remote tool's `ToolPlugin` sets `long_running` to a `LongRunning`:

| Field | Meaning |
|---|---|
| `handle_factory(tool, request)` | builds the plugin's `RemoteHandle` (below) for one action, from the plugin's tool object and a `RemoteRequest`: `target` (the address the gate pinned), `hostname` (the original hostname, for display or SNI only), `parameters`, `limits` (the rate mapping's result), `deadline` and `open_ports` (for a tool with `open_ports_from_run`: the open TCP ports this run's port scans found on the address, sorted). It makes no network call. |
| `min_run_seconds` | the least time a scan needs before the deadline stop ends it. With less than `min_run_seconds + stop_lead_seconds` left before the deadline, the action is refused as `window_too_short`. |
| `stop_lead_seconds` | how long before the deadline the toolbox asks the remote task to stop, and how long it then waits for the stop to be confirmed. At least `op06d.remote.MIN_STOP_LEAD_S` (6 seconds: the toolbox's deadline lead `DEADLINE_STOP_LEAD_S` plus the terminate grace `TERMINATE_GRACE_S`), so the stop and its kill escalation are both asked for before the deadline guard fires. `LongRunning` refuses a lower value, 0 included. |
| `rate_mapping(intensity)` | a pure function from the engagement's `intensity` to the tool's own limits, for example `{"max_hosts": 1, "max_checks": 4}`: identifier keys, integer, string or boolean values. |
| `rate_floor` | the lowest `max_rps` the tool runs at. |
| `has_packet_rate_cap` | False (the default) when the tool cannot be held to a packets-per-second rate. Such a tool runs only when the engagement lists it in `intensity.allow_uncapped` (step 2 below), and its `uncapped_not_authorized` refusal is listed under `<name>_not_run` in the report's Limitations unless `refusal_limitations` names another kind. |
| `credential_names` | the `tool_credentials` names the plugin accepts (below). |
| `recovery_stop(request)` | stops a remote task a run left behind and returns a short answer such as `stopped` or `already done` (below). |
| `poll_interval_s` | seconds between status polls (default 30). |
| `max_result_rows` | the most results kept per action. Default and maximum: `op06d.remote.MAX_RESULT_ROWS` (1,000); a plugin may set it lower, never higher. |
| `max_result_bytes` | the most bytes of results kept per action, measured as JSON. Default and maximum: `op06d.remote.MAX_RESULT_BYTES` (5,000,000); a plugin may set it lower, never higher. |
| `readiness(engagement)` | optional: the service's own readiness check, run on its own with no scan by `op06d preflight`. It returns `op06d.remote.READY`, `NOT_READY` or `CANNOT_ASK` with the lines to show; it only reads and creates nothing on the service. A method of the remote handle class (openvas: `OpenvasHandle.readiness`), so its network use stays in the handle. |

A long-running plugin must set `fixed_plan_only`, so it runs only from its
fixed-plan steps and is never offered to the LLM planner; `ToolPlugin` refuses
one that does not. Its `rate_below_floor` refusal is listed in the report's
Limitations under `<name>_not_run` unless `refusal_limitations` names another
kind.

## The remote handle

The plugin subclasses `op06d.remote.RemoteHandle` and implements its remote
calls:

| Method | Does |
|---|---|
| `targets()` | returns the exact list of addresses the plugin will submit to the service |
| `create(targets)` | creates the remote task for those addresses, without starting it, and returns its id |
| `start()` | starts it |
| `status()` | returns a `RemoteStatus`: the service's state word, the percent done when the service reports one, and `done` once the task has ended there |
| `results()` | returns the results the service has now, finished or not, each a mapping with `"host"` (an IP address) |
| `stop_remote()` | asks the service to stop the task |
| `kill_remote()` | the escalation when a stop is not confirmed within the terminate grace (default: `stop_remote` again) |
| `close()` | releases the connection (default: nothing) |
| `cleanup()` | removes what the plugin created on the service for this action, once it is stored, and returns a short text of what it removed (default: nothing, and `""`) |

It also sets `endpoint_ref` (where the service is, with no secret in it),
`config_name` (the scan configuration) and, optionally, `facts`: a mapping of
what the scan ran with, such as the service's data versions and the
configuration's id. Its top-level keys are identifiers, its values strings,
numbers, booleans, lists and mappings up to three levels deep, at most 16 KB
as JSON; anything else is dropped. The facts go into `scan_started` and the
action's coverage, where the plugin's report hooks read them.

`create` raises `op06d.remote.NotReady` when the service cannot take a scan
yet. Its message is recorded as it is, without the exception's type, so it
can tell the operator what to wait for. The tool class itself has no `run`
the toolbox calls: the toolbox drives the handle.

`RemoteHandle` implements `poll`, `terminate` and `kill`, the
`op06d.interrupt.Process` protocol, and a subclass cannot override them.

## How an action runs

A remote tool's action goes through `GatedToolbox.execute` like every other:

1. Validation, the destructive check and the tool's own refusal hooks.
2. No packets-per-second cap and not listed in the engagement's
   `intensity.allow_uncapped`: refused as `deny: uncapped_not_authorized:
   <tool> has no packets-per-second cap and the engagement does not list it
   in intensity.allow_uncapped`, before the gate, with no rate slot, no
   approval prompt and nothing sent to the service. `max_rps` below
   `rate_floor`: refused as `deny: rate_below_floor: ...`, the same way.
3. Less than `min_run_seconds + stop_lead_seconds` before the deadline:
   refused as `deny: window_too_short: <tool> needs <min_run>s to run plus
   its <lead>s stop lead (<sum>s) and <n>s are left (deadline: ...)`. The
   deadline stop ends the scan at the deadline less the stop lead, so the scan
   gets its minimum run time only with both left.
4. The gate: scope, window, rate cap and the resolve-once DNS pin.
5. Pre-approval and approval. A tool with no packets-per-second cap that the
   engagement lists in `intensity.allow_uncapped` is pre-approved: the
   `gate_decision` entry carries `pre_approved`, a `pre_approved` audit entry
   follows it, and the gate reason the report shows ends with
   `pre-approved by the engagement (authorized_by <authorized_by>,
   <signed_scope_ref>): <tool> has no packets-per-second cap; max_rps=<n> sets
   its limits to max_checks=4,max_hosts=1`. The operator is not asked for the
   missing cap. Any other approval reason (risk at the approval threshold, a
   tool's `approval_reason`) is still asked, as for every tool.
6. The toolbox builds the handle and compares `targets()` with the pinned
   address. Any other list is refused as
   `deny: remote_targets_mismatch: ...`, and nothing is created on the
   service.
7. `create`, then the remote task is recorded in the evidence store for
   recovery, then `scan_started` is audited, then `start`.
8. Status polls every `poll_interval_s`. Each wait is interruptible, so an
   operator stop ends it at once.
9. The scan finishes, or is stopped (below). The toolbox reads the results,
   keeps those for the pinned address up to the result caps, writes
   `scan_finished` or `scan_stopped`, then `action_executed`, and clears the
   recovery record unless a stop was not confirmed (below).
10. After `action_executed` is written and the findings are stored, the
    toolbox calls `cleanup` on a worker thread (at most 60 seconds) and writes
    `scan_cleanup` with what it removed, or the error. It does not call it for
    a stop the service did not confirm: that task may still be running, and
    recovery needs it.

`op06d plan` and the run brief show the same refusals, approval reasons and pre-approvals as
the run, from the same checks.

## Stopping

Every stop goes through the handle's `terminate` and `kill`, which only set a
flag and put a request on a reentrant queue (safe in a signal handler). Two
worker threads per handle wait on those queues: one calls `stop_remote`, the
other `kill_remote`. No remote call is made in the signal handler, and the
handler returns at once even when the service is slow to answer. `poll`
reads only local state: `None` while the scan is active, and a value once it
finished or a stop was confirmed. `kill` runs only when a stop is still not
confirmed after the terminate grace (`op06d.interrupt.TERMINATE_GRACE_S`), as
for a tool process.

| Who stops it | When | Action status |
|---|---|---|
| The deadline stop | the deadline less `stop_lead_seconds` is reached (the deadline is the authorization window end, or the LLM planner's wall-clock end) | `deadline_reached` |
| The deadline guard | the action's time budget runs out (the backstop) | `deadline_reached` |
| The target health watchdog | the target stops answering while the scan runs ([orchestrator.md](orchestrator.md#the-watchdog)) | `target_unresponsive` |
| The operator | Ctrl+C, SIGTERM or an outside request ([`--control`](operator-runbook.md#letting-another-process-stop-the-run---control)) | `interrupted` |
| OP-06D | three status polls in a row fail, or `start` fails | `remote_error` |

After asking for a stop, the toolbox waits up to `stop_lead_seconds` for the
stop to be confirmed (less when the kill escalation has already failed), then
reads the results. `scan_stopped` records whether the remote stop was
confirmed.

### A stop the service does not confirm

When neither `stop_remote` nor `kill_remote` succeeds in that time, the remote
scan may still be running after the deadline. Then:

* the recovery record is kept, so `op06d runs --close` can ask the task to
  stop again (below);
* `scan_stopped` gives `remote_stop` as `not confirmed` with the error, and its
  reason ends with `the remote scan may still be running; stop it on the
  service`;
* the activity stream prints a `warning` line with the task id, the endpoint
  and `the remote scan may still be running; stop it on the service`;
* the report's Limitations has a `<tool>_stop_not_confirmed` entry with the
  same facts.

On an operator stop the action is recorded with its partial results and the
run then stops as it does for any tool: the run is closed as `interrupted`,
and a second Ctrl+C or SIGTERM exits at once (after an outside request, as in
[Stopping a run](operator-runbook.md#stopping-a-run)).

### Partial results

A remote tool keeps the partial results it can read when it is stopped. Each
finding from a stopped scan carries the tag `partial` and `partial: true` in
its evidence, and the report's Assessment coverage entry starts with
`Partial:` and says why it stopped. The action is still listed as an action
that did not complete.

This is different from a tool process: a process stopped at its deadline or by
the operator has its partial output discarded, because a cut-off process's
output may be malformed. A remote service reports each result as a complete
record, so what it found before the stop is kept.

### Result caps

Per action, at most `max_result_rows` results and `max_result_bytes` of them
are kept, in both the findings and the raw evidence. The first results within
both caps are kept and the rest are not. The kept results are marked partial
as above, and:

| Cap reached | Action status |
|---|---|
| `max_result_rows` | `results_truncated` |
| `max_result_bytes` | `output_too_large` |

A scan that was also stopped keeps its stop status (`deadline_reached`,
`interrupted` or `remote_error`). Either way the report's Limitations has a
`<tool>_results_truncated` entry saying how many results were read and how
many were kept, and `scan_finished` gives `results_read`.

### Errors

When the remote API fails, the error text (the exception's type and message,
or a `NotReady` message as it is) is scrubbed of every registered secret, cut
to 300 characters, and kept in:

* the action's output, as `error.message`;
* its coverage, as `error`, next to `started` (whether the remote task was
  started), stored with the action in the evidence store;
* the raw evidence, as `error`;
* the `action_executed` audit entry (above).

The plugin's normalizer reads the error and `started` from the action's output
to list it under the report's Limitations.

### Results for other addresses

Results whose `host` is not the pinned address are dropped, and the action's
status is `off_target_activity`, as for any tool. This status wins over every
other.

## Recovery

While its scan runs, a remote task is recorded in the evidence store's
`run_remote_tasks` table: run id, plugin, `endpoint_ref`, remote task id, the
credentials it uses (name, reference and source, never a value) and the start
time. The record is written before the task starts. It is cleared when the
scan finished, when its stop was confirmed, or when the task never started;
a stop the service did not confirm keeps it. If the record cannot be written,
the scan does not start.

`op06d runs --close <run_id>` lists every remote task still recorded, and
after the typed `close` (or `--yes`) calls the plugin's `recovery_stop` for
each with a `RecoveryRequest`: the task id, the `endpoint_ref` and the
plugin's credentials, read again from their sources. When the task cannot be
reached (no answer within 60 seconds, an error, a credential that cannot be
read, or a plugin not in this build), it says so, names the endpoint and tells
the operator to stop the task on the service. The record of a task that
stopped is cleared; the record of one that did not stays, so a later
`op06d runs --close` asks again.

* A crashed run (still recorded as `running`, its process gone): the remote
  tasks are asked to stop as part of closing it as `crashed`. Each outcome
  goes into the `run_recovered` audit entry (`remote_tasks`) and the report's
  Limitations.
* A closed run that still has remote tasks recorded (a stop the service did
  not confirm): only those tasks are asked to stop. The run keeps its status
  and its report. The outcome goes into a `remote_tasks_recovered` audit
  entry (`run_id`, `source`, `answer_read`, `typed_ahead_discarded`, `reasks`,
  `run_status`, `remote_tasks`).
  The command exits 0 when every task stopped and 1 when one is still
  recorded.

## Audit events

These are written before the action's `action_executed` entry, in the same
hash chain as every other entry:

| Event | Parameters |
|---|---|
| `pre_approved` | for a tool without a packets-per-second cap listed in `intensity.allow_uncapped`, after the `gate_decision` that allowed it: `engagement`, `authorized_by`, `signed_scope_ref`, `limits` (the rate mapping's result), `iteration`, `params`; its reason is the `pre-approved by the engagement ...` sentence. The action's coverage keeps the same (`pre_approved`). |
| `scan_started` | `task_id`, `config`, `endpoint`, `limits` (the rate mapping's result), `deadline`, `deadline_of`, `credentials` (references only), and `facts` when the handle set any |
| `scan_progress` | `task_id`, `state`, `percent` (null when the service gives none); written at the first poll, on every change of state or percent, and at least every 60 seconds |
| `scan_stopped` | `task_id`, `by` (`operator`, `deadline`, `watchdog` or `error`), `percent`, `results` kept, `partial`, `remote_stop` (`confirmed` or `not confirmed`, with the error), `endpoint`, `deadline`, `deadline_of`, and `facts` the handle added or changed after `scan_started` |
| `scan_finished` | `task_id`, `percent`, `results` kept, `results_read` when a result cap was reached, and `facts` the handle added or changed after `scan_started` (such as result counts it read with the results) |

`scan_cleanup` comes after the action's `action_executed` entry: `task_id`
and `removed` (the handle's answer), or `error`. It is not written when
`cleanup` removed nothing.

`action_executed` adds `limits=<mapped limits>`, `remote_task=<id>` and, for a
stopped scan or one past a result cap, `partial`. When the action has an error
(the task could not be created or started, status polls failed, the results
could not be read), its reason ends with `; error: <message>`.

The activity stream shows `scan_started`, `scan_stopped` and `scan_finished`
as lines, a `warning` line for a stop that was not confirmed, and its `still running` heartbeat carries the last state and
percent, for example `[5/5] openvas still running (42m; 37% Running)`.

## Credentials

A remote tool's credential comes from the engagement file's
`tool_credentials` ([engagement-parser.md](engagement-parser.md#tool-credentials)):
a reference and a source (`env:NAME` or `file:/absolute/path`), never the value.

- The plugin lists the names it accepts in `credential_names`; any other name
  is refused at load.
- The value is read when the engagement file is loaded, registered with the
  secret redaction, and given to the plugin only through its build context:
  `context.credential(name)` returns a `Credential` whose `reveal()` returns
  the value. `repr` and `str` show the reference; no other plugin's context
  holds it.
- It is never put in a tool process's environment, the audit log (the
  reference only), the evidence store, the report, the activity stream or an
  error text. An error from the remote API passes through the same redaction
  before it is recorded.

## The network rules

A remote tool uses the network outside `run`: in its handle and its recovery
stop. [plugin-boundary.md](plugin-boundary.md#processes-and-the-network)
allows that there and nowhere else, and the chokepoint tests enforce it.
