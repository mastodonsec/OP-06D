# Contributing to OP-06D

Thanks for your interest in OP-06D. A few things keep the project legally clean
and open.

## How this project is run

- OP-06D is maintained by its author, who alone sets its direction.
- External pull requests are not being accepted at this time. Pull requests
  opened anyway may be closed without review.
- You're free to fork OP-06D and change it however you like under the
  AGPL-3.0-or-later.

To report a vulnerability, follow [`SECURITY.md`](SECURITY.md) instead of
opening an issue or pull request.

## License

OP-06D is licensed under the **GNU Affero General Public License v3.0 or later
(AGPL-3.0-or-later)**. By contributing, you agree that your contributions are
licensed under the same terms.

## Developer Certificate of Origin (DCO)

This project uses the [Developer Certificate of Origin](https://developercertificate.org/)
instead of a separate contributor agreement. It is a lightweight statement that
you wrote the contribution, or otherwise have the right to submit it under the
project's license.

**Every commit must be signed off.** Add a `Signed-off-by` line to your commit
message with your real name and email:

```
Signed-off-by: Your Name <you@example.com>
```

Git does this for you with the `-s` flag:

bash / zsh:

```bash
git commit -s -m "Add a short imperative subject"
```

The same command works in PowerShell 7.

The full DCO text is reproduced in `DCO.txt`. A sign-off certifies that you agree
to it for that contribution.

## Source file headers

Add this header to the top of every new source file (adjust the comment syntax to
the language):

```python
# OP-06D — AI-driven security validation
# Copyright (c) 2026 Thomas Pavan / Mastodon Security
# SPDX-License-Identifier: AGPL-3.0-or-later
```

The `SPDX-License-Identifier` line is machine-readable and is the preferred way to
mark each file; the full license lives once in `LICENSE`.

## Working from source

Working on OP-06D from source needs Python 3.11+, [`uv`](https://github.com/astral-sh/uv)
and git, plus `nmap`, `httpx` (ProjectDiscovery's), `ffuf` and `nuclei` on `PATH` to run
real scans, at the validated versions: nmap 7.93, httpx v1.13.1, ffuf v2.3.0, nuclei
v3.11.1 and nuclei-templates v10.5.1. The unit tests and
the gate demo don't need the tools; they mock or avoid them.

Clone the repository.

PowerShell 7:

```powershell
git clone https://github.com/mastodonsec/OP-06D.git
```

bash / zsh:

```bash
git clone https://github.com/mastodonsec/OP-06D.git
```

Change into it.

PowerShell 7:

```powershell
cd OP-06D
```

bash / zsh:

```bash
cd OP-06D
```

Install the dependencies.

PowerShell 7:

```powershell
uv sync
```

bash / zsh:

```bash
uv sync
```

Preview and run an engagement from source. Without the image, nuclei runs only when
`--template-dir` points at a pinned nuclei template directory, and is otherwise refused
as an unknown tool (`op06d plan` shows it as refused); `--templates-pin`,
`--nmap-version`, `--httpx-version`, `--ffuf-version` and `--nuclei-version` record the versions in the report.

PowerShell 7:

```powershell
uv run op06d plan --engagement examples/engagement.yaml
```

bash / zsh:

```bash
uv run op06d plan --engagement examples/engagement.yaml
```

PowerShell 7:

```powershell
uv run op06d run --engagement examples/engagement.yaml --out out/
```

bash / zsh:

```bash
uv run op06d run --engagement examples/engagement.yaml --out out/
```

Run the tests:

PowerShell 7:

```powershell
uv run --extra dev --extra llm-anthropic --extra web pytest
```

bash / zsh:

```bash
uv run --extra dev --extra llm-anthropic --extra web pytest
```

On Windows, pointing `--basetemp` at a directory outside the repository (for example
`--basetemp Z:\Temp\op06d-pytest`) avoids file locks on pytest's temporary files.

The unit suite mocks all subprocesses — **no test starts a real scanner or touches a real
host.** Real-tool behavior is validated separately in the isolated lab
(the lab runbook, [`lab/RUNBOOK.md`](lab/RUNBOOK.md)). The lab-gated integration tests are deselected
by default (they need `-m lab`, `OP06D_LAB=1` and the lab), and the live-model test
is skipped unless `OP06D_LIVE_MODEL=1`.

The image ships the only supported versions of the tools. ffuf must print exactly
`ffuf version: <x.y.z>` for `-V`; set `OP06D_FFUF` to its path if another `ffuf` comes
first on PATH. OP-06D checks httpx's `-version` output and refuses anything but
ProjectDiscovery's httpx, such as the Python HTTP library's `httpx` command; set
`OP06D_HTTPX` to its path if another `httpx` comes first on PATH.

How the image is released: [`docs/release.md`](docs/release.md).

## The gate demo

[`examples/demo_gate.py`](examples/demo_gate.py) shows the scope check making
allow/deny decisions **without running any scan or touching the network** (DNS is
faked). It loads `examples/engagement.yaml`, widens its scope with `*.acme.com` and an
excluded `203.0.113.8/29` so the deny-wins cases can be shown, runs eight targets
through the scope check (`op06d.scope.check_scope`), records every decision in a
hash-chained audit log in a temporary directory, and verifies that log. The
window and rate checks of the full gate are not part of this demo. It runs from a
source checkout (see [Working from source](#working-from-source)).

PowerShell 7:

```powershell
uv run python examples/demo_gate.py
```

bash / zsh:

```bash
uv run python examples/demo_gate.py
```

Real output (the timestamp and hashes in the last line differ on every run):

```
[ok ] ALLOW '203.0.113.5'        allow: IP in in-scope 203.0.113.0/28
[ok ] DENY  '203.0.113.9'        deny: IP is in out-of-scope 203.0.113.8/29
[ok ] ALLOW 'app.acme.com'       allow: host in scope
[ok ] DENY  'billing.acme.com'   deny: host matches out-of-scope entry 'billing.acme.com'
[ok ] DENY  'www.acme.com'       deny: resolved 203.0.113.9 is in out-of-scope 203.0.113.8/29
[ok ] DENY  'evil.example.net'   deny: host matches no in-scope host entry
[ok ] DENY  '127.1'              deny: malformed target (ambiguous numeric hostname '127.1')
[ok ] DENY  None                 deny: malformed target (target has unexpected type NoneType)

Audit log verified: 9 entries -> acme-saas-external-2026-11.audit.jsonl
Last entry as stored:
  {"v":1,"seq":9,"ts":"2026-11-19T00:06:33.424Z","engagement":"acme-saas-external-2026-11","event":"gate_decision","target":"'<NoneType>'","tool":"demo","parameters":{"note":"manual test"},"allowed":false,"reason":"deny: malformed target (target has unexpected type NoneType)","prev_hash":"4be40b81b4f69f86cd37b1b4aa66f543f4fc8f02cccf0780022eae957fdb5bcd","hash":"522d72b074ffff29c491b5d2912955ac649b72faacefdae0b2ffdf1c33bcbf19"}
```

## Project layout

```
src/op06d/
  __init__.py            package marker
  activity.py            the live activity stream: one console line per audit entry and run event
  approval.py            interactive operator approval prompt (default deny, timeout, one-time codes)
  audit.py               append-only, hash-chained per-engagement audit log; segments, verification and recovery
  children.py            tool processes: own process group, die with op06d (Linux), recorded per run
  cli.py                 the op06d command: run (engagement to report), plan (the preview), preflight and postflight (the launch checks), launcher and launch-info (the host launcher), runs (list stored runs, close a run left running), worker (runs started in the web UI), web (the web UI), report (re-render a stored run) and audit (verify a log, recover a damaged one)
  closing.py             closes a run on every exit path: severity rules, merged findings, audit log hash, end, report
  console.py             the chat about a run: its fixed lookups, the two model calls, the provider policy and the chat log; loads no tool code
  control.py             the control folder: a stop another process asks for (op06d run --control), the requests and answers of the web UI (op06d worker), and the client side
  default_answer.py      web services that gave only a default answer: the known default pages and certificates, and the report's statement
  egress.py              the OpenVAS egress gateway's client: loads and clears a run's allowlist, and the egress check
  egress_service.py      the egress gateway and the egress probe (op06d egress-gateway, op06d egress-probe)
  engagement.py          engagement-file schema and loader (the authorization boundary)
  entry.py               where the op06d command starts: op06d web without the tools, everything else in cli.py
  evidence.py            SQLite evidence store: runs, actions, findings, their history and merge groups (the writes)
  evidence_read.py       the evidence store's schema, rows and queries, and the verified private copy it is read from while a run writes
  finding_merge.json     bundled finding merge rules: same product by CPE (OpenVAS by NVT OID), version checks per product
  finding_merge.py       loads and checks the merge rules (fail closed) and merges duplicate findings for the report
  gate.py                the single enforcement point (window · scope · rate), one audit entry per decision
  host_launcher.py       the host launcher op06d launcher prints: Docker-side checks, preflight, the run and postflight, from the Docker host; standard library only, never imported by OP-06D
  health_probe.py        the target health probes: one TCP connect, or the watchdog's one HTTP HEAD, sent only after the gate allowed it
  interrupt.py           operator stops (SIGINT, SIGTERM, another thread's request): stops the tool in flight and closes the run as interrupted
  launch.py              the launch checks' core: a fixed sequence of checks, PASS / FAIL / INCONCLUSIVE, events and records
  launch_checks.py       the checks of op06d preflight and op06d postflight, and postflight's manifest
  launch_info.py         op06d launch-info: the facts about an engagement file and a model profile the host launcher asks for
  limits.py              time-window and rate-cap primitives used by the gate
  live.py                what an active run is doing, for the web UI: its latest audit entries, current action and counts; loads no tool code
  llm.py                 LLM adapters: the Anthropic format, and the Ollama, llama.cpp and OpenAI-compatible chat formats
  model_profiles.py      loads and checks the operator's model profiles file, and reads the chosen profile's key
  nmap_tool.py           nmap wrapper (argv only, rate-limited, risk-classified, sized host timeouts)
  normalize.py           maps every tool's output to one findings schema; the severity rules
  nuclei_method_audit.py finds nuclei templates that declare an HTTP write method
  nuclei_port_audit.py   finds nuclei HTTP templates that name a port of their own
  nuclei_fixed_port_templates.json  bundled ids and ports of those templates for the pinned template set
  nuclei_false_positives.json  bundled known false-positive nuclei matches (template id, matcher, reason)
  nuclei_tool.py         nuclei wrapper (curated templates, no out-of-band, no redirects, write-method backstop)
  nuclei_write_method_exclusions.json  bundled write-method template ids for the pinned template set
  orchestrator.py        the plan-act-observe loop and its run limits
  plugins/               one module per tool (nmap, httpx, ffuf, nuclei, openvas): what the rest of OP-06D knows about it, and its only constructor
  plugins/httpx.py       the httpx plugin and wrapper (HTTP(S) probe of the open ports nmap found; no redirects)
  plugins/httpx_identity.py  checks that the httpx binary is ProjectDiscovery's
  plugins/ffuf.py        the ffuf plugin and wrapper (GET path discovery on the HTTP(S) services httpx confirmed; fixed plan only)
  plugins/ffuf_identity.py  checks that the ffuf binary prints exactly its version line
  plugins/ffuf_wordlists/  ffuf's bundled wordlist: three unedited SecLists files, pinned by commit and sha256
  plugins/openvas.py     the openvas plugin (OpenVAS scans driven over GMP on gvmd's socket; opt-in, fixed plan only)
  plugins/openvas_families.json  the families of the OP-06D active scan config (never brute force, default accounts or DoS)
  preflight.py           op06d plan and the run brief: every action of the plan and what the run would decide for it
  providers.py           names the provider an endpoint URL goes to: local, anthropic or its host
  reader.py              the read API for frontends: runs, one run, audit entries after a cursor, the full audit check; loads no tool code
  redaction.py           secret scrubbing for the audit log, evidence store and CLI errors
  remote.py              long-running remote tools: the remote handle, its stop workers, the scan driver and crash recovery
  registry.py            the pinned tuple of shipped tool plugins (frozen) and build_tools, which builds every tool
  report.py              client report model and Markdown rendering
  report_process.py      builds a report in a process of its own, for the web UI
  report_render.py       self-contained HTML report, optional PDF
  resolve.py             resolve-once DNS pinning (the only place DNS lookups happen)
  run_report.py          builds a stored run's HTML and PDF report, for op06d report and frontends
  sanitize.py            tool-output sanitization against prompt injection
  scope.py               scope decision logic (deny wins, fail closed)
  severity_mapping.json  bundled severity mapping: raise-only rules for common hardening findings and for web services served over HTTP without TLS, nuclei tag categories
  severity_mapping.py    loads and checks the severity mapping (fail closed: op06d run refuses to start without it)
  target_health.json     bundled target health thresholds: when a target that degrades during a run is quarantined, and the watchdog's cadence
  target_health.py       loads and checks the thresholds (fail closed) and reads the tools' health signals
  targets.py             the fixed planner's targets: groups in-scope entries that share an address
  tool_env.py            the environment variables a tool process may inherit
  toolchain.py           the image's baked toolchain (tool versions and template directory)
  toolplugin.py          what a tool plugin declares (ToolPlugin) and the frozen Registry
  tools.py               GatedToolbox (tools reachable only through the gate) and default_tools
  web/                   the web UI (op06d web): its pages, the Engagements page (runs.py, with --control), templates and static files, with a vendored htmx
  web_command.py         op06d web's options, and starting the web UI with or without the chat
  watchdog.py            the target health watchdog: when its rounds during a long action stop the tool
  worker.py              op06d worker: lists the engagement files and runs what the web UI starts, one at a time
  writer_lock.py         one writer per output folder: the OS file lock on out/op06d.lock
examples/
  demo_gate.py           the scope-check demo (The gate demo, above)
  engagement.yaml        example engagement file
  engagement-openvas.yaml  example engagement file with OpenVAS enabled
  model-profiles.yaml    example model profiles file, one profile per format
scripts/
  check_image.py         checks a built image: non-root, baked pins, no secrets, capabilities on nmap-raw only, tini entrypoint, the host launcher
  check_repo_hygiene.py  repository hygiene guard (ticket keys, history and status wording in Markdown)
  generate_nuclei_fixed_port_templates.py  regenerates the fixed-port template list on a template re-pin
  generate_nuclei_write_method_exclusions.py   regenerates the write-method list on a template re-pin
  update_docker_requirements.py  regenerates the hash-pinned docker/ requirements from uv.lock
Dockerfile               the release image (product stage) and the lab scanner (lab stage)
docker/                  hash-pinned image requirements, generated from uv.lock; openvas-egress.yaml, the egress overlay for Greenbone's compose file; op06d-web.yaml, the worker and the web UI, and op06d-web-chat.yaml, which adds the chat
.github/
  workflows/             ci, release (build, sign, attest the image), close-external-prs
  dependabot.yml         dependency update configuration
docs/                    design notes per component, images/ (the logo, the web UI screenshot), plus:
  container.md           running the image: capabilities, mounts, verification
  operator-runbook.md    the operator runbook: a live engagement from authorization to record
  release.md             releasing the image
tests/                   unit suite; tests/integration/ holds the lab-gated tests
lab/                     isolated Docker lab for live validation:
                         - README.md: the lab quick start
                         - RUNBOOK.md: the lab runbook, the maintainer's validation reference
                         - hosts.md: host setup per platform (Windows, Kali / Linux, macOS, ARM)
                         - model-relay.md: the opt-in model relay for --planner llm runs
                         - benchmark.md: the opt-in planner model benchmark
                         - targets: DVWA, VAmPI and OWASP Juice Shop, an nginx redirector, an nginx name-based site, and the optional Mutillidae
                         - greenbone/: the opt-in OpenVAS overlays on Greenbone's compose file and its isolation probe
                         - scanner: the image's `lab` stage (same image plus test tools)
                         - isolation gate: check_isolation.py (Windows, Linux, macOS)
                         - validation_harness.py: one-command run of the RUNBOOK checks
                         - steps/: the in-scanner checks the runbook and the harness both run
                         - model relay overlay for --planner llm runs (model_relay.py)
                         - planner model benchmark (benchmark.py)
                         - PLANTED_VULNS.md: the frozen baseline; captures/: frozen evidence
SECURITY.md              how to report a vulnerability in OP-06D
CONTRIBUTING.md          how the project is run, working from source, the gate demo, DCO sign-off
```

## Before you run anything

OP-06D is an offensive-security tool. Read `NOTICE` — only run it against
systems you own or are explicitly authorized to test.
