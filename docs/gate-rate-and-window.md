# Gate: rate cap and time window

Modules: [`src/op06d/gate.py`](../src/op06d/gate.py) ·
[`src/op06d/limits.py`](../src/op06d/limits.py) ·
Tests: [`tests/test_gate.py`](../tests/test_gate.py)

## Purpose

The scope check ([scope-allowlist.md](scope-allowlist.md)) enforces **where** the tool
may act. The gate adds **when** (the authorized window) and **how fast** (`max_rps`).
Both limits come from the validated engagement file; nothing is hard-coded. The model is asked; the gate decides.

## Scope of the window and rate checks

**In scope:** window check, rate limiter, the `Gate` that combines window,
scope and rate into one decision with one audit entry, tests.

**Not here:**

| Concern | Where |
|---|---|
| Making every tool call go through `Gate.check` (no bypass) | `GatedToolbox`, [orchestrator.md](orchestrator.md) |
| Passing `max_rps` to the tools themselves (e.g. nmap `--max-rate`) | the tool wrappers, [nmap-tool.md](nmap-tool.md), [httpx-tool.md](httpx-tool.md), [ffuf-tool.md](ffuf-tool.md), [nuclei-tool.md](nuclei-tool.md) |
| Output sanitization | [output-sanitization.md](output-sanitization.md) |

## Architecture

```
Gate.check(target, audit=sink)
   |
   |- engagement window/rate usable?   no -> DENY (stage "limits")
   |- window: now in [start, end)?     no -> DENY (stage "window")   no DNS, no rate used
   |- scope:  check_scope              no -> DENY (stage "scope")    no rate used
   |- rate:   RateLimiter.try_acquire  no -> DENY (stage "rate")     retry_after set
   v
GateDecision(target, allowed, reason, stage, resolved_ips, retry_after)
   |
   `- exactly one audit(target, allowed, reason) call (audit sink); failure -> DENY (stage "audit")
```

- **Order:** cheapest and most fundamental first, side effects last. Outside the
  window nothing else is evaluated (no DNS). Rate is consumed last, so refused
  actions never spend capacity.
- **One audit entry per check**, written through the existing
  `AuditSink(target, allowed, reason)`; there is no second logging path. The
  gate passes `check_scope` a no-op sink and writes the final decision itself,
  so an action does not produce a scope "allow" followed by a rate "deny".
- The audit event name is `gate_decision`, since the sink records window and
  rate decisions as well as scope.
- `Gate.check` never raises. Any unexpected error is a deny.

## Resolve-once

**Why.** If the gate resolved a hostname to decide scope and the tool
(nmap/nuclei) resolved it again when it ran, a DNS change in between -
attacker-controlled rebinding, a short-TTL failover, ordinary drift - would let
the tool scan an address the gate never saw, let alone approved: a
time-of-check/time-of-use bypass of the scope control. Resolve-once makes the
gate's answer the only one.

**How.** Each `Gate` owns one `DnsPinner` ([`src/op06d/resolve.py`](../src/op06d/resolve.py))
for its whole life - one `Gate` per engagement run, so one pinner per
engagement. The first scope check of a hostname resolves and pins it; every
later check of that same hostname, no matter how much later or how many other
actions ran in between, reuses the identical address(es) without touching DNS
again. `nmap_tool.py`/`nuclei_tool.py` never resolve anything themselves -
`resolve.py` is the only place in OP-06D DNS happens.

`GateDecision.resolved_ips` carries the pinned address(es); `GatedToolbox`
hands the tool that address to scan, not the hostname -
see [`tools.py`](../src/op06d/tools.py), `__execute`. A multi-address
hostname where *any* address is out of scope denies the whole action (no
"scan the in-scope subset" fallback); a resolution failure denies, fail-closed,
same as any other scope error.

Pass `audit_pin` to record each hostname's first (and only) pin as a
`dns_pinned` audit entry - `AuditLog.record_dns_pin` matches the shape `Gate`
expects, so it is normally wired straight through:

```python
gate = Gate(eng, audit_pin=log.record_dns_pin)
```

If `audit_pin` raises (e.g. the audit log has already failed), that failure
propagates out of the resolution as "resolution failed", so an unrecorded pin
denies the action instead of silently proceeding - the same fail-closed
guarantee the rest of the gate already gives every other audit write.

## Window semantics

The authorized window is the half-open interval **[start, end)**.

| Moment | Result |
|---|---|
| `start - 1µs` | denied |
| exactly `start` | **allowed** |
| `end - 1µs` | allowed |
| exactly `end` | **denied** |

Exclusive end is the conservative side: the instant the booking ends, the tool
is out of bounds.

Times are compared as timezone-aware instants. The engagement loader already normalized the
file's window to UTC, and the clock may use any offset. A naive clock value, a clock
that raises, or a non-datetime result denies.

## The window bounds every action

The gate decides when an action starts; the window end also bounds how long it
runs. No tool sends traffic at or after `end`.

- **Deadline.** Each action's deadline is the window end. With the LLM
  planner it is capped by the run's wall-clock end (`--max-wall-clock` from the
  start of the planner loop). `GatedToolbox` reads the time on the gate's
  clock and gives the tool a budget: the time to the deadline less 3 s, so
  stopping a tool (terminate, then kill after 3 s) is over by the deadline.
- **Refused if it would not fit.** Before the gate, a tool may refuse an
  action that would not finish in that budget: `window_too_short`. nmap
  refuses when its estimate is longer than the budget; httpx and ffuf refuse
  when their estimate for the ports or web services this run found is longer;
  nuclei refuses with less than 90 s left per web service it would scan. Like `profile_too_slow`, the refusal is audited as a
  denied `gate_decision`, takes no rate slot, asks for no approval, and is
  shown by `op06d plan` and the run brief. An action that waited for operator
  approval is checked again before it runs. Once the window has closed, the
  gate's own window denial applies (`outside authorized window`).
- **Timeouts capped.** The wrappers cap their timeouts at the budget (see
  [nmap-tool.md](nmap-tool.md#host-timeouts-and-timeout-sizing),
  [httpx-tool.md](httpx-tool.md#the-window-bounds-every-call),
  [ffuf-tool.md](ffuf-tool.md#the-window-bounds-every-call) and
  [nuclei-tool.md](nuclei-tool.md#the-window-bounds-every-call)).
- **Stopped at the deadline.** If a tool is still running when the budget runs
  out, its processes are terminated at once, through the same path an operator
  stop uses. The action ends with status `deadline_reached`: a
  `deadline_reached` audit entry, then `action_executed`, and its partial output
  is not used. The report lists it in Assessment coverage and Limitations, and
  the Executive Summary counts it as incomplete coverage.
- **Long-running remote tools.** A remote tool stops its own remote task once
  the deadline less its stop lead is reached, with the deadline guard as the
  backstop; it is refused as `window_too_short` with less than its minimum run
  time plus its stop lead left, and it keeps the partial results it read, labelled partial. See
  [long-running-tools.md](long-running-tools.md).
- **Audit.** Every executed action's `action_executed` detail carries
  `deadline=<time> seconds_left=<n>`.

Plan the window with margin: an action has to fit in the time left when it
starts, so the last minutes of a window run only short actions, or none.

## Rate semantics

A sliding one-second log: at most `max_rps` actions are admitted in **any**
rolling one-second period. An action admitted at `t` stops counting at exactly
`t + 1s`.

- **Blocked, not delayed.** Over-cap actions are denied immediately with a
  `retry_after` (seconds until the oldest slot frees). The orchestrator decides
  whether to wait and retry; the gate never sleeps.
- Blocked actions do not consume capacity.
- The limiter uses a monotonic clock, so wall-clock changes cannot grant extra
  budget. A clock that goes backwards is treated as a deny.
- The cap is engagement-wide: one budget across all tools and targets.
- Thread-safe.

## Fail closed

If the engagement's window or `max_rps` is missing or malformed, **every**
`check` is denied with `deny: engagement window/rate unusable (...)` and the
reason is audited. Malformed means: window not a pair, naive or non-datetime
times, end not after start, `max_rps` not a positive integer (booleans, floats,
strings, `None`, 0 and negatives are rejected), or an object that is not an
`Engagement`. The engagement loader already rejects these; the gate re-checks so a
bypassed or hand-built model cannot open it.

## Usage

```python
from op06d.audit import AuditLog
from op06d.engagement import load_engagement
from op06d.gate import Gate

eng = load_engagement("examples/engagement.yaml")
log = AuditLog.for_engagement(eng, "logs/")
gate = Gate(eng, audit_pin=log.record_dns_pin)   # one Gate per engagement; holds rate state + DNS pins

d = gate.check("203.0.113.5", audit=log.sink(tool="nmap", parameters={"ports": "1-1024"}))
if d.allowed:
    ...                               # run the tool, then log.record_execution(...)
elif d.stage == "rate":
    wait(d.retry_after)               # then try again
else:
    ...                               # window / scope / limits / audit: do not retry blindly
```

Testing with controllable time (no sleeping):

```python
Gate(eng, now=lambda: some_aware_datetime, monotonic=lambda: some_float,
     resolver=lambda host: ["198.51.100.7"])
```

Run the tests:

bash / zsh:

```bash
uv run --extra dev pytest tests/test_gate.py
```

## Known limits

- **One action = one request.** The gate counts each approved action once. A
  tool such as nmap sends many packets per action, so tools must also be given
  `max_rps` (the nmap, httpx, ffuf and nuclei wrappers do). Otherwise the cap limits how often scans start, not
  packets per second. A `cost` parameter could be added if needed. A
  long-running remote tool with no packets-per-second cap gets its own limits
  mapped from `max_rps`, is refused below its rate floor
  (`rate_below_floor`), and runs only when the engagement lists it in
  `intensity.allow_uncapped` (pre-approved); otherwise it is refused as
  `uncapped_not_authorized` ([long-running-tools.md](long-running-tools.md)).
- Gate state is in memory: restarting the process resets the rate history.
- The hard stop at the deadline reaches tool processes started through the
  shared runner (`op06d.tools.run_subprocess`) and long-running remote tasks
  (through their remote handle). A tool that sends traffic any other way must
  stop itself by the `deadline` it is given.
- Single process; no cross-process rate sharing.
