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

No plugin OP-06D ships is long-running. The fake remote tool in the tests uses
every hook below and is the reference for a new one.

Read [plugin-boundary.md](plugin-boundary.md) first: a remote tool is a plugin
like any other, with the extra fields and rules below.

## What the plugin declares

A remote tool's `ToolPlugin` sets `long_running` to a `LongRunning`:

| Field | Meaning |
|---|---|
| `handle_factory(tool, request)` | builds the plugin's `RemoteHandle` (below) for one action, from the plugin's tool object and a `RemoteRequest`: `target` (the address the gate pinned), `hostname` (the original hostname, for display or SNI only), `parameters`, `limits` (the rate mapping's result) and `deadline`. It makes no network call. |
| `min_run_seconds` | the least time a scan needs. With less left before the deadline, the action is refused as `window_too_short`. |
| `stop_lead_seconds` | how long before the deadline the toolbox asks the remote task to stop, and how long it then waits for the stop to be confirmed. |
| `rate_mapping(intensity)` | a pure function from the engagement's `intensity` to the tool's own limits, for example `{"max_hosts": 1, "max_checks": 4}`: identifier keys, integer, string or boolean values. |
| `rate_floor` | the lowest `max_rps` the tool runs at. |
| `has_packet_rate_cap` | False (the default) when the tool cannot be held to a packets-per-second rate. |
| `credential_names` | the `tool_credentials` names the plugin accepts (below). |
| `recovery_stop(request)` | stops a remote task a crashed run left behind and returns a short answer such as `stopped` or `already done` (below). |
| `poll_interval_s` | seconds between status polls (default 30). |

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

It also sets `endpoint_ref` (where the service is, with no secret in it) and
`config_name` (the scan configuration). The tool class itself has no `run`
the toolbox calls: the toolbox drives the handle.

`RemoteHandle` implements `poll`, `terminate` and `kill`, the
`op06d.interrupt.Process` protocol, and a subclass cannot override them.

## How an action runs

A remote tool's action goes through `GatedToolbox.execute` like every other:

1. Validation, the destructive check and the tool's own refusal hooks.
2. `max_rps` below `rate_floor`: refused as `deny: rate_below_floor: ...`
   before the gate, with no rate slot and no approval prompt.
3. Less than `min_run_seconds` before the deadline: refused as
   `deny: window_too_short: ...`.
4. The gate: scope, window, rate cap and the resolve-once DNS pin.
5. Approval. A tool with no packets-per-second cap always asks the operator,
   whatever its risk; the prompt and the `approval` audit entry say
   `<tool> has no packets-per-second cap; max_rps=<n> sets its limits to
   max_checks=4,max_hosts=1`.
6. The toolbox builds the handle and compares `targets()` with the pinned
   address. Any other list is refused as
   `deny: remote_targets_mismatch: ...`, and nothing is created on the
   service.
7. `create`, then the remote task is recorded in the evidence store for
   recovery, then `scan_started` is audited, then `start`.
8. Status polls every `poll_interval_s`. Each wait is interruptible, so an
   operator stop ends it at once.
9. The scan finishes, or is stopped (below). The toolbox reads the results,
   keeps those for the pinned address, clears the recovery record and writes
   `scan_finished` or `scan_stopped`, then `action_executed`.

`op06d plan` and the run brief show the same refusals and approval reasons as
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
| The plugin's watchdog | the deadline less `stop_lead_seconds` is reached (the deadline is the authorization window end, or the LLM planner's wall-clock end) | `deadline_reached` |
| The deadline guard | the action's time budget runs out (the backstop) | `deadline_reached` |
| The operator | Ctrl+C or SIGTERM | `interrupted` |
| OP-06D | three status polls in a row fail, or `start` fails | `remote_error` |

After asking for a stop, the toolbox waits up to `stop_lead_seconds` for the
stop to be confirmed, then reads the results. `scan_stopped` records whether
the remote stop was confirmed.

On an operator stop the action is recorded with its partial results and the
run then stops as it does for any tool: the run is closed as `interrupted`,
and a second Ctrl+C or SIGTERM exits at once.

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

### Results for other addresses

Results whose `host` is not the pinned address are dropped, and the action's
status is `off_target_activity`, as for any tool.

## Recovery after a crash

While its scan runs, a remote task is recorded in the evidence store's
`run_remote_tasks` table: run id, plugin, `endpoint_ref`, remote task id, the
credentials it uses (name, reference and source, never a value) and the start
time. The record is written before the task starts and cleared when the scan
ends. If the record cannot be written, the scan does not start.

When OP-06D's process dies, the record stays. `op06d runs --close <run_id>`
lists every remote task left, and after the typed `close` (or `--yes`) calls
the plugin's `recovery_stop` for each with a `RecoveryRequest`: the task id,
the `endpoint_ref` and the plugin's credentials, read again from their
sources. Each outcome goes into the `run_recovered` audit entry
(`remote_tasks`) and the report's Limitations for the crashed run. When the
task cannot be reached (no answer within 60 seconds, an error, a credential
that cannot be read, or a plugin not in this build), the close says so, names
the endpoint, tells the operator to stop the task on the service, and still
closes the run.

## Audit events

All are written before the action's `action_executed` entry, in the same hash
chain as every other entry:

| Event | Parameters |
|---|---|
| `scan_started` | `task_id`, `config`, `endpoint`, `limits` (the rate mapping's result), `deadline`, `deadline_of`, `credentials` (references only) |
| `scan_progress` | `task_id`, `state`, `percent` (null when the service gives none); written at the first poll, on every change of state or percent, and at least every 60 seconds |
| `scan_stopped` | `task_id`, `by` (`operator`, `deadline` or `error`), `percent`, `results` kept, `partial`, `remote_stop` (`confirmed` or `not confirmed`, with the error), `deadline`, `deadline_of` |
| `scan_finished` | `task_id`, `percent`, `results` |

`action_executed` adds `limits=<mapped limits>`, `remote_task=<id>` and, for a
stopped scan, `partial`.

The activity stream shows `scan_started`, `scan_stopped` and `scan_finished`
as lines, and its `still running` heartbeat carries the last state and
percent, for example `[2/4] vulnscan still running (42m; 37% Running)`.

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
