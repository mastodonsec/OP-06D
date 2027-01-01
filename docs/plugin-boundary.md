# Tool plugin boundary

Tests: [`tests/test_gate_chokepoint.py`](../tests/test_gate_chokepoint.py) ·
[`tests/test_chokepoint_boundary.py`](../tests/test_chokepoint_boundary.py) ·
[`tests/test_container_image.py`](../tests/test_container_image.py) ·
Fixtures: [`tests/fixtures/chokepoint/`](../tests/fixtures/chokepoint/)

## Purpose

OP-06D has one gate guarantee: `GatedToolbox.execute()` in
[`src/op06d/tools.py`](../src/op06d/tools.py) is the only path from anything in
OP-06D to a tool. Every action goes through validation, the destructive check,
the tool's refusal hooks, `Gate.check`, approval when the risk asks for it, and
only then the tool's `run`. This page says what a tool plugin may and may not
do so that the guarantee holds for it too, and how the tests enforce it.

A tool has two parts:

- **The tool class** implements the `Tool` protocol in `tools.py`: `name`,
  `description`, `risk`, `destructive`, `allowed_parameters`, `run`, and the
  optional hooks the protocol lists. It can wrap a local binary (such as httpx
  or ffuf) or talk to a service over the network (such as a vulnerability
  manager over its management protocol). nmap's is `NmapTool` in
  `nmap_tool.py`; nuclei's is `NucleiTool` in `nuclei_tool.py`; httpx's and
  ffuf's are `HttpxTool` and `FfufTool` in their plugin modules,
  `plugins/httpx.py` and `plugins/ffuf.py`.
- **The plugin** is a `ToolPlugin` (in
  [`src/op06d/toolplugin.py`](../src/op06d/toolplugin.py)) declared as
  `PLUGIN` in a module in `src/op06d/plugins/`. It describes the tool to the
  rest of OP-06D and is the only way the tool class is built.

## Where a plugin lives

- Plugin modules live in `src/op06d/plugins/`. A module counts as a plugin
  because it lives there; nothing else makes it one.
- `src/op06d` is otherwise flat, except for `web/`, the web UI. Its modules are
  ordinary modules, and may import only the read API (`reader.py`), the live view
  of a run (`live.py`), the chat (`console.py`), the control folder's client side
  (`control.py`), `report_process.py` and the version from the rest of OP-06D. A subpackage with any other name fails the layout check.
- The web process loads no tool code. `entry.py`, where the `op06d` command
  starts, runs `op06d web` without `cli.py`. A report needs the plugins'
  wording, so `report_process.py` builds it in a child process that runs
  `run_report.py` and gets only the environment variables listed in `tool_env.py`.
- The web UI starts no run. A click becomes a request in the control folder, and
  `op06d worker`, another process, calls `run_engagement`. The chat imports neither
  `control.py` nor the pages with those buttons (`web/runs.py`).
- The chat reads a run only through `reader.py`, and takes the report's statement on
  default answers from `report_process.py`. It refuses to work in a process
  that holds an output folder's writer lock, which is a process that runs a scan.
- The tool modules are `tools.py`, `nmap_tool.py`, `nuclei_tool.py` and every
  module in `plugins/`. The rules below that mention a tool module apply to all
  of them.

## The registry

[`src/op06d/registry.py`](../src/op06d/registry.py) holds the pinned tuple
`SHIPPED_PLUGINS`, which is `nmap.PLUGIN`, `httpx.PLUGIN`, `ffuf.PLUGIN`, `nuclei.PLUGIN` and `openvas.PLUGIN`, imported
statically from `op06d.plugins`. `REGISTRY` is built from that tuple once, at
import:

- It orders the plugins by `plan_order` and refuses two plugins with the same
  name or the same `plan_order`.
- It is frozen: setting or deleting any attribute raises
  `FrozenRegistryError`, and it has no method that adds, removes or replaces a
  plugin.
- It holds `ToolPlugin` descriptions, never tool instances.

Core modules reach the plugins through `op06d.toolplugin.active_registry()`,
which returns `REGISTRY` at call time; no core module imports a plugin module.
In `src/op06d`, `REGISTRY` is bound only in `registry.py` and `active_registry`
only in `toolplugin.py`, each once at module level; no module rebinds
`op06d.registry.REGISTRY` or replaces `active_registry`, by assignment,
`setattr`, `vars()` or `__dict__`, an import alias or a definition of the same
name. A test that needs another set of plugins replaces
`op06d.registry.REGISTRY` with its own `Registry` for the length of the test.

`registry.build_tools(engagement, ...)` is the only function that builds
tools. It calls each plugin's `build` in plugin order and returns the tools,
leaving out a plugin whose `build` returns None (nuclei without a pinned
template directory) and an opt-in plugin the engagement does not enable
(below). Its `planner` argument is `"fixed"` (the default) or
`"llm"`; for `"llm"` it also leaves out every plugin with `fixed_plan_only`
set (below). `tools.default_tools` only delegates to it, and `op06d plan` and
`op06d run` pass the run's planner. The tools go to `GatedToolbox` and live
only there.

## What a plugin declares

A `ToolPlugin` carries everything the core needs to know about its tool:

| Field | Used by |
|---|---|
| `name` | the action's `tool`, and the key every other lookup uses |
| `plan_order` | the order of the plugins: their steps in the fixed plan, their tools in the toolbox, their lines in the report and the toolchain record (nmap 10, httpx 15, ffuf 18, nuclei 20, openvas 30) |
| `build` | `registry.build_tools`: constructs the tool class from a `BuildContext` (the engagement, the run's template directory and pin, and per-plugin keyword options) |
| `normalize` | `normalize.normalize`: turns the tool's findings into stored findings and issues |
| `label`, `coverage_text` | the report: what one action is called, and what one completed action assessed |
| `plan_steps` | the fixed planner: each `PlanStep` runs once per resolved address (`PER_ADDRESS`, which scans a listed range when the step has a `range_reason`, and otherwise runs on each listed address, including one inside a listed range) or once per listed entry under `intensity.name_and_ip` (`PER_ENTRY`) |
| `status_causes`, `once_per_run_issue_kinds`, `stderr_issue_kind`, `skipped_hosts`, `limitation_detail` | the report's Assessment Activity and Limitations & Notes |
| `refusal_limitations` | a refusal code the tool gives before it runs (`deny: <code>: <text>`, such as httpx's `no_open_ports` or ffuf's `no_http_services`) and the Limitations entry the report lists it under (`httpx_not_run`, `ffuf_not_run`) |
| `url_coverage`, `finding_view`, `references`, `references_label` | how the report shows the tool's coverage and findings |
| `toolchain_keys`, `version_lines` | the image's toolchain file and `op06d --version` |
| `version_keys`, `version_display` | the tool versions a run records and the report's Methodology line |
| `run_versions(coverages)` | versions a remote service reported during the run, from the coverage of the tool's executed actions; the report adds them to the Methodology's tools list (with `version_display`) and to Assessment Activity's tool versions line. openvas sets it (`openvas_gmp`, `openvas_nvt_feed`). |
| `severity_source`, `severity_rule_keys`, `severity_rule` | the severity mapping: a rule whose `source_tool` names the plugin, and the keys only its rules may use |
| `http_observation` | the cleartext-HTTP rules: what one of the tool's findings shows of an HTTP response on its port (scheme, status, `Location`, login panel). nuclei and httpx declare it. |
| `decline_examples` | the LLM planner's instruction after a declined action |
| `fixed_plan_only` | the LLM planner: a plugin with it set runs only from its fixed-plan steps. `build_tools(planner="llm")` leaves its tool out, so the model's tool list, `describe()` and system prompt never name it, and an action the model makes up for it is refused as `deny: unknown tool`. A plugin with it set must declare `plan_steps`. ffuf sets it. |
| `performs` | the report's "Not performed" list: an item named here is dropped from that list when an action of the tool completed ok in the run (ffuf: `web content and directory discovery`) |
| `performs_from(findings)` | the same list, for an item the tool covers only in some runs: returns the items the tool's stored findings show were covered (openvas: `TLS/SSL configuration review`, when it checked a TLS service) |
| `coverage_from(findings)` | the report's Assessment coverage: text added after `coverage_text`, from the findings the action stored (openvas: the ports where TLS was checked) |
| `login_note(findings)` | the report's Methodology: declared by a long-running tool whose own checks can make a login attempt. Once a scan of it was started in the run, the approach text says so with this text, and does not say that nothing tried to authenticate. It must not repeat text that comes from a target. openvas sets it. |
| `long_running` | a `LongRunning`: the tool is a remote service the toolbox drives through the plugin's remote handle, with a deadline stop before the deadline, a rate mapping and floor, a pre-approval in the engagement (`intensity.allow_uncapped`) when it has no packets-per-second cap, recovery after a crash and its own credentials. A plugin with it set must set `fixed_plan_only`. [long-running-tools.md](long-running-tools.md) describes it. openvas sets it. |
| `check_options` | the engagement file's `tool_options.<name>`: called with the entry and the `tool_credentials` names when the file is loaded; returns the checked options or raises `ValueError`, and the load fails with `tool_options.<name>: <message>`. `Engagement.tool_options_for(name)` returns what it returned. A plugin without it takes no options, and `tool_options` naming it is refused. openvas sets it. |
| `opt_in` | the plugin runs only when the engagement enables it: `build_tools` leaves it out, the fixed planner plans none of its steps and the plan line does not name it unless `tool_options` names the plugin. Without that, the plan, its `plan_sha256` and its counts are what they would be without the plugin. It needs `check_options`. openvas sets it. |
| `health_signals(findings)` | target health ([orchestrator.md](orchestrator.md#target-health)): what one result says about the target, as data. Each signal is a dict with `kind` `port` (`port`, `state` `open`, `refused`, `reset`, `silent` or `no_answer`, a timeout that does not say whether the connection was made), `host_unresponsive`, `connection_failed`, `timeout` (the tool did not finish within its own run timeout) or `requests` (how many requests the tool sent, how many failed and how many it meant to send, whether it stopped at its own time limit, and whether it is paced at `max_rps`), an optional `address` (default: the address the action scanned) and a `detail`. The toolbox drops a malformed signal and decides what the signals mean. nmap, httpx, ffuf and nuclei set it. |
| `web_facts(coverage, findings)` | the report's statement on default answers (`default_answer.py`) and its "No path found" text, judged for each requested host name: what one executed action shows of each web service, as data. Each fact is a dict with `scheme` and `port`, and either `root` (`status`, `title` and `certificate`, the subject common name, of the base URL's answer) or a path search (`url`, `searched` when it ran to its end there, `paths` found, `requests`, `errors`). Titles and certificate names are compared with a reviewed list and never printed. httpx and ffuf declare it. |
| `methodology(coverages, findings)` | the report's Methodology: lines under the tool's own heading, from the coverage of each of its completed actions and its findings (openvas: the scan config, the feed versions, the load settings and the data notices) |

Correlations across tools stay in the core: the rating of an nmap port as
HTTP without TLS (`apply_nmap_severity_rules`) reads every plugin's
`http_observation`, so httpx's answer on a port nmap guessed as another
service, and nuclei's login-panel matches, feed the same rule.

## Tool hooks that pass data between actions

Optional tool-class hooks let one tool's results set another's input without
the planner choosing it:

- `open_tcp_ports(findings)` on a port scanner (nmap) returns the open TCP
  ports an ok result found, per scanned address. The toolbox keeps them for
  the run.
- `open_ports_from_run` on a tool that probes only those ports (httpx) is the
  text the plan, preview and brief show for its input ("probe the open TCP
  ports nmap found for this address in this run"). Before the gate, the
  toolbox looks up the ports recorded for the address the gate pins. None
  recorded, or no port scan of it completed: the action is refused as
  `deny: no_open_ports: ...`, with no rate slot and no approval. Otherwise the
  window check is sized for those ports, `run` receives them as `open_ports`,
  and the `action_executed` audit entry records `open_tcp_ports=...`.
- `http_services(findings)` on an HTTP(S) prober (httpx) returns the
  `(scheme, port)` services an ok result confirmed, per probed address. The
  toolbox keeps them for the run, per address and requested host name (or for
  the address itself when that was the target).
- `http_services_from_run` on a tool that works only on those services (ffuf)
  is the text the plan, preview and brief show for its input ("discover GET
  paths on the HTTP(S) services httpx confirmed for this target in this
  run"). Before the gate, the toolbox looks up the services recorded for the
  address the gate pins and the action's own host name, and keeps only those on a port this run's port scans
  found open there. No probe of that name completed, or none are left: the
  action is refused as `deny: no_http_services: ...`, with no rate slot and no
  approval. Otherwise the window check is sized for those services, `run`
  receives them as `http_services`, and the `action_executed` audit entry
  records `http_services=http://<ip>:<port>,...`.
- `optional_http_services_from_run` on a tool that works on those services when
  there are some, and also without them (nuclei), is the text the plan, preview
  and brief show for its input. The toolbox looks the services up in the same
  way, sizes the window check for them, passes them to `run` as `http_services`
  and records them in the audit entry. With none, the action is not refused:
  `run` receives no `http_services`, and the tool's coverage facts must say what
  it did instead. A tool may declare `takes_http_services(parameters)`; when it
  returns false for an action (nuclei: `port` or `scheme` is set), that action
  gets no services and its line does not show the text.
- `audit_facts` on any tool is a fixed string the toolbox appends to the
  tool's `action_executed` audit entry (ffuf: its wordlist files, commits,
  SHA-256s and entry counts).

The plan text is fixed, so `plan_sha256` does not depend on what nmap or httpx
find.

## Adding a tool

1. Write its plugin module in `src/op06d/plugins/`: the tool class, a `build`
   function that constructs it, and `PLUGIN`, a `ToolPlugin` whose `build` is
   that function. A module there is a tool module by its location, so the
   process and network rules below apply to it.
2. Add one line for its `PLUGIN` to `SHIPPED_PLUGINS` in `registry.py`.
3. Update the test in `tests/test_registry.py` that pins the shipped list.

No core module names a tool, so nothing else in `src/op06d` changes. nmap and
nuclei keep their tool classes in `nmap_tool.py` and `nuclei_tool.py`, which
the tests list by name as tool modules; each plugin module imports its own.

## Registration

- In `src/op06d`, a tool class is named only in its own module, and
  `nmap_tool.py` and `nuclei_tool.py` are imported only by their plugin
  modules.
- A plugin module is imported only by `registry.py`, at module level, for its
  pinned tuple. Plugin modules may also import shared helpers from other
  plugin modules. Any other module that imports `op06d.plugins`, or names a
  tool class, fails.
- Only `registry.build_tools` calls a plugin's `build`: it is the only entry
  in `TOOL_CONSTRUCTORS` in `tests/test_gate_chokepoint.py`. Only
  `tools.default_tools` calls `build_tools`, and `registry.py` never calls a
  tool's `run`.
- Code holding the tools passes them to `GatedToolbox` and nowhere else; only
  `execute` runs them.

## No dynamic imports

- No module in `src/op06d` uses `importlib`, `__import__`, `exec`, `eval`,
  `runpy`, `pkgutil` or `sys.modules`. `DYNAMIC_IMPORT_ALLOWLIST` is empty and
  a test keeps it empty.
- `REGISTRY_LOADER_SLOT` reserves one place for a registry loader: one function
  in one module. It is empty. A test fails if it holds more than one entry, or
  an entry that is not a `(module.py, function)` pair. While it holds exactly
  one entry, a dynamic import is allowed inside that function only; the same
  code anywhere else, even in the same module, still fails. The loader imports
  `importlib` inside that function, since the import statement is what the
  check looks at.
- The registry imports its plugins statically from a pinned tuple and does
  not use the slot.

## Processes and the network

A plugin starts processes and uses the network only from `run`, or from a
private helper that only `run` reaches. A long-running plugin also uses the
network in its remote handle and its recovery stop (below).

- **Processes.** A plugin starts a process through `tools.run_subprocess`
  (argv list, no shell, a scrubbed environment from `tools.tool_environment`,
  stopped by the toolbox at the action's deadline). It may store the runner
  (`self._runner = runner`, with `run_subprocess` as the default), but it
  touches the runner only from `run` and its private helpers. From the
  `subprocess` module a plugin may use only `TimeoutExpired`, to catch the
  runner's timeout. `os.system`, `os.exec*`, `os.spawn*`, `pty`,
  `multiprocessing`, `asyncio` subprocesses and third-party launchers are
  forbidden, as in every other module.
- **Network.** A plugin imports its network client inside `run` or a private
  helper that only `run` reaches, never at module level, and uses it only
  there. The network modules are the standard library's `socket`, `ssl`,
  `http.client`, `http.server`, `socketserver`, `urllib.request`, `ftplib`,
  `smtplib`, `telnetlib` and similar, `asyncio.open_connection` and
  connection-opening event-loop methods, and third-party clients such as
  `requests`, `httpx`, `urllib3`, `aiohttp`, `websockets`, `gvm` (python-gvm)
  and `paramiko`. The full list is `NETWORK_MODULES` and
  `NETWORK_ANY_RECEIVER` in the test. `urllib.parse` and `urllib.error` are
  not network modules.
- **Target.** `run` gets the address the gate pinned. A plugin never resolves
  a hostname itself; the `hostname` argument is for virtual-host or SNI
  correctness only, never something to connect to.
- A private helper reached from `run` and also from a hook, a public method or
  module-level code is not a `run` helper, and the same use there fails.
- **Long-running remote tools.** In a plugin module, the methods of a class
  derived from `op06d.remote.RemoteHandle` and the function a `LongRunning(...)`
  declaration names as `recovery_stop` may use the network as `run` does
  (importing the client inside them, never at module level). The toolbox calls
  the handle only after the gate, and `op06d runs --close` calls the recovery
  stop only after the operator confirms. Nothing else in the module may name
  the handle class or the recovery stop: not a hook, a normalizer, a public
  method or module-level code. The one exception is the `LongRunning(...)`
  declaration, which names them (`handle_factory=`, `recovery_stop=`,
  `readiness=`). A
  handle class or recovery stop outside a plugin module gets no exception.
- No method or function in a tool module may call the tool's own `run`; only
  the toolbox calls it.

## Hooks stay clean

The toolbox calls these hooks before the gate, during `preview`, and to
describe the tool to the planner: `parameter_schema`, `validate_parameters`,
`risk_for`, `destructive_for`, `approval_reason`, `refusal_for`,
`window_refusal`, `describe`, `check_available` and `target_problem`. They and
any method whose name contains `argv` (an argv builder) never start a process
or use the network, directly, through a helper, or by reflection such as
`getattr(self, "_runner")`. A hook name with a leading underscore is still a
hook.

`health_signals`, which the toolbox calls after a run, is data only: it reads
the result it is given and returns signals. It, every function of its module it
reaches, and the `op06d.target_health` helpers the plugins import
(`connection_state`, `failed_connection`) use no file, process, network,
environment, output or reflection, and import nothing.

## Deliberate exceptions

Modules outside the tool layer that use the network are allowlisted in
`NETWORK_USE_ALLOWLIST`, scoped to the functions that do it. Only
`health_probe.py` reaches a scan target, and only after the gate allowed it.

| Module | Functions | Why |
|---|---|---|
| `llm.py` | `_post_json`, `_NoRedirect`, `AnthropicLLM.__init__`, and the module-level `urllib.request` import | The model endpoint of the planner and of the web UI's chat. That is the model, not a target: the endpoint comes from operator configuration and is validated, and the model never chooses where it goes. |
| `resolve.py` | `system_resolver`, and the module-level `socket` import | The resolve-once DNS lookup. The gate resolves a hostname once and every tool gets the pinned address. |
| `egress.py` | `_exchange`, and the module-level `socket` import | The run's client of the OpenVAS egress gateway and probe: one request and answer on a Unix socket, never a scan target. |
| `egress_service.py` | `serve`, `tcp_connect`, `interfaces`, `add_local_route`, and the module-level `socket` import | Runs in the egress gateway and probe containers, not in a run ([openvas-tool.md](openvas-tool.md#egress-gateway)). |
| `health_probe.py` | `tcp_connect`, `http_head`, and the module-level `socket` and `ssl` imports | The target health probes: the confirmation probe's and the watchdog's TCP connect to a port this run saw open on a pinned address, and the watchdog's one HTTP `HEAD /` to a web service httpx confirmed there, which `GatedToolbox` sends only after `Gate.check` allowed it (scope, window, rate cap, audit). They take an IP literal and never resolve a name. |
| `web/server.py` | `serve` | The web UI (`op06d web`), never part of a run: it opens the listening sockets on the operator's address, 127.0.0.1 by default, hands them to uvicorn, and connects to nothing. |

Anything else that needs the network belongs in a tool's `run`, behind the gate.

## Lab scripts

Some scripts in `lab/` call a tool's `run` directly, outside the gate, to test
a wrapper as built: `lab/ambient_config_probe.py`,
`lab/steps/nmap_privilege.py` and `lab/steps/wrapper_argv.py`. Each says
`Lab-only:` in its module docstring, and `LAB_DIRECT_TOOL_CALLERS` pins the
list; a new lab script that imports a tool class and calls `run` fails until it
is added there and marked. lab/ never enters the product image: `.dockerignore`
is an allowlist that excludes it, no Dockerfile stage copies or mounts it, and
the lab stage gets the working tree through a read-only bind mount in
`lab/docker-compose.yml`.

## How the tests enforce it

The checks are static: they parse every module under `src/op06d`, subpackages
included, and never import the code they check. Every allowlist is a
module-level constant at the top of `tests/test_gate_chokepoint.py`, with a
comment on why each entry is there; a stale entry fails too.

The entries outside the tool layer are fixed by operator configuration, never
chosen by a model: `llm.py` talks to the planner's or the chat's model endpoint,
`resolve.py` resolves a hostname once for the gate's pin, and `egress.py` sends
one request on the OpenVAS egress gateway's or probe's Unix socket.
`egress_service.py` runs in the gateway and probe containers, not in a run: it
serves their Unix sockets, reads the gateway's own addresses, adds the stand-in
pool's local route over rtnetlink, runs `nft` to apply the ruleset and read its
counters, and makes the probe's one TCP connect per request
([openvas-tool.md](openvas-tool.md#egress-gateway)).

| Check | What fails |
|---|---|
| `check_layout` | a subpackage of `src/op06d` other than `plugins/` and `web/` |
| `check_process` | process creation outside `tools.run_subprocess` and the egress gateway's `nft` call (`egress_service._run_command`) and the host launcher's Docker calls (`host_launcher.Host`, which runs on the Docker host and which no module imports) and the web UI's report process (`report_process.py`), by import, alias, attribute or third-party launcher; a dynamic import outside the registry-loader slot |
| `check_network` | a network import or use outside a tool's `run` scopes, a long-running plugin's remote handle and recovery stop, and the `llm.py`, `resolve.py`, `egress.py`, `egress_service.py`, `health_probe.py` and `web/server.py` functions |
| `check_data_only` | a file, process, network, environment, output or reflection use, or an import, in a plugin's `health_signals` hook, a function it reaches, or an `op06d.target_health` helper a plugin imports |
| `check_remote_references` | a remote handle class or recovery stop named in a tool module outside the remote scopes, the `run` scopes and the `LongRunning(...)` declaration (a hook or normalizer that would reach the service) |
| `check_tool_runner` | the process runner touched outside `run` scopes in a tool module, including in a hook; a method that reaches `run` |
| `check_wrapper_references` | a plugin module imported outside `registry.py`'s module level and other plugin modules; a tool class named outside its own module; a plugin's `build` called outside `TOOL_CONSTRUCTORS`; `build_tools` called outside `default_tools` |
| `check_registry_loader_slot` | more than one registry-loader entry, or a malformed one |
| `check_registry_binding` | `REGISTRY` bound anywhere but once at `registry.py`'s module level, `active_registry` anywhere but once at `toolplugin.py`'s, or either rebound on another object (`op06d.registry.REGISTRY = ...`, `setattr`, `vars()[...]`) |
| `check_tools_module`, `check_toolbox_use`, `check_raw_tool_use` | a tool invoked from anywhere but `GatedToolbox.execute`, or the toolbox used beyond its public surface |
| `test_the_read_modules_load_no_tool_code_and_build_no_toolbox` | `reader.py` or `evidence_read.py`, the read side frontends use, importing `tools.py`, `orchestrator.py`, the registry or a plugin at any depth; either of them or `run_report.py`, which builds reports with the plugins' wording, naming `GatedToolbox` or a function that builds tools |
| `test_the_web_ui_reaches_op06d_only_through_the_read_api` | a module in `web/` importing anything of OP-06D but the read API, `live.py`, the chat, `control.py`, `report_process.py` and the version, or a module other than `web_command.py` importing `web/` |
| `test_the_web_process_and_the_chat_load_no_tool_code_at_any_depth` | `entry.py`, `web_command.py`, `console.py` or a module in `web/` importing a tool module, the registry, the orchestrator, the gate or a plugin at any depth, or naming `GatedToolbox` |
| `test_the_chat_reads_a_run_only_through_the_read_api` | `console.py` importing anything of OP-06D but its pinned list: `reader.py`, `report_process.py` for the report's own statement, and the audit, lock, model, redaction and sanitizing modules |
| `test_the_running_web_process_has_loaded_no_tool_code` | a tool module loaded in a web process that has answered a chat question and shown a report |
| `test_chokepoint_boundary.py` | a tool module imported by anything but its plugin module, or a plugin module imported by anything but `registry.py` (and other plugin modules) |
| `test_registry.py` | a shipped plugin list other than nmap, httpx, ffuf, nuclei and openvas, a registry that can be changed after it is built, or a core module that must change for a new plugin (a test-only plugin must reach the toolbox, the plan, normalization, the report and the toolchain record) |
| `test_container_image.py` | lab/ reachable from the image build |

Each rule has a negative fixture in `tests/fixtures/chokepoint/` that breaks
it, among them `plugin_remote_network_in_normalizer.py` (a remote plugin's
normalizer opens a socket), `plugin_remote_handle_from_hook.py` (tool hooks
call the remote handle and the recovery stop) and
`plugin_health_signals_file.py` (a `health_signals` hook reads a file and its
helper opens a socket). Two positive fixtures must pass
every check: `plugin_clean.py`, a minimal plugin whose `run` opens a socket and
whose hooks are clean, and `plugin_remote_clean.py`, a long-running plugin
whose remote handle and recovery stop open sockets. To run the checks:

```
uv run --frozen --extra dev pytest -q tests/test_gate_chokepoint.py tests/test_chokepoint_boundary.py tests/test_container_image.py tests/test_registry.py
```

If a check fails on a legitimate change, move the side effect into `run`, or
change the allowlist in the same review with a comment saying why. Weakening a
check to make it pass defeats the guarantee.
