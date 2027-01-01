![OP-06D: AI-driven adversary emulation](docs/images/OP-06D-v3.png)
# OP-06D

OP-06D is an AI-driven security validation tool. A fixed recon plan or an LLM planner
chooses reconnaissance actions and drives real security tools against **authorized**
targets. Every action goes through a hard guardrail layer, and the run ends with a
client-grade report. Authorized use only: run it only against systems you own or hold
signed authorization to test.

## Contents

- [Authorized use only](#authorized-use-only)
- [What it is](#what-it-is)
- [Features](#features)
- [The web UI](#the-web-ui)
- [Architecture](#architecture)
- [Prerequisites](#prerequisites)
- [Install](#install)
- [Quick start](#quick-start)
- [Run it from the browser](#run-it-from-the-browser)
- [Engagement file](#engagement-file)
- [Limitations](#limitations)
- [Documentation](#documentation)
- [License](#license)

## Authorized use only

OP-06D runs reconnaissance tooling against networks and applications. Run it **only**
against systems you own or have **explicit, written authorization** to test.

- Every engagement requires a scope file naming the authorized targets and referencing
  the signed authorization. The tool refuses to act outside that scope.
- "I had a tool that let me" is not authorization. Unauthorized scanning is illegal in
  most jurisdictions, and a signed client scope does not override a cloud provider's or
  third party's own testing policies.
- You are responsible for operating within your authorization. The guardrails reduce the
  chance of a mistake; they do not transfer that responsibility.

The step-by-step procedure for a live engagement is the
[operator runbook](docs/operator-runbook.md).

To report a vulnerability in OP-06D itself, see [`SECURITY.md`](SECURITY.md).

## What it is

OP-06D's design principle is **own the orchestration, rent the attack content.** The
planner decides what to do next; established, community-maintained tools do the work. The
parts that are OP-06D's own, and that matter for safety, are the orchestration loop and
the guardrail gate.

The guarantee the tool is built around: **the model proposes, the gate disposes.** Nothing
the LLM emits can widen scope, exceed the authorized rate, run outside the booked window,
or escape the audit trail. Enforcement lives in code, outside the model, and cannot be
altered by model output or by anything a scanned target says back.

## Features

- **Gated actions:** every action is checked for scope, rate and time window, asks for
  your approval when it is intrusive or large, and is recorded in a hash-chained audit log.
- **Two planners:** a fixed recon plan, or an LLM planner with a local or a hosted model.
- **Established tools:** nmap, httpx, ffuf and nuclei, and optionally OpenVAS. ffuf and
  OpenVAS run only in the fixed plan.
- **Client report:** HTML or PDF, with duplicate findings from several tools merged.
- **Web UI:** runs, findings, actions and reports in the browser. With a worker beside it,
  you also start, approve, follow and stop runs there.
- **AI chat about a run:** a model explains the run's own records; it can't start, stop or
  approve anything.
- **Host launcher:** one Python file that runs the checks before a run, the run, and the
  checks after it.

## The web UI

![A run's page in the web UI: status and duration, finding counts by severity, and the list of findings from nmap, ffuf and httpx on the lab targets](docs/images/web-ui-run.png)

To only look at stored runs:
[Look at runs in the browser](docs/operator-runbook.md#look-at-runs-in-the-browser). To
start them there too: [Run it from the browser](#run-it-from-the-browser).

## Architecture

```
Operator + scope file
        │
        ▼
Planner (fixed or LLM)          fixed: a set plan · LLM: plan → act → observe → repeat
        │
        ▼
   ┌───────────┐
   │   GATE    │   scope allowlist · rate cap · time window · audit · sanitize
   └───────────┘   every action passes through here; there is no other door
        │
        ▼
Tool layer (nmap, httpx, ffuf, nuclei)  argv only, no shell; rate-limited; risk-classified
           (OpenVAS, optional)          over its own socket; no rate cap, so the client must authorize it
        │
        ▼
     Targets  (authorized scope only)

        └──────────────▶  Evidence store  ──▶  Report (client deliverable)
                                │
                                └──────────▶  Web UI and AI chat (read-only)
```

With `op06d worker`, the web UI also hands the operator's clicks to the worker, which starts
the run at the top of this diagram. The chat has no part in that.

Every action passes a single enforcement point, the gate, before any tool runs:

- **Scope allowlist:** the target must match the in-scope list and no out-of-scope entry.
  Deny wins, and anything empty, malformed or ambiguous is denied.
- **Rate cap:** actions are held to the engagement's `max_rps`, and each tool also gets its
  own rate limit. OpenVAS has no such cap, so it needs the client's explicit authorization.
- **Time window:** nothing runs outside the authorized window, and an action still running
  at its end is stopped.
- **Audit log:** every decision, allow or deny, goes to an append-only, hash-chained log.
- **Output sanitization:** tool output is treated as hostile and wrapped as untrusted data
  before the planner sees it. This is defense in depth: the gate still blocks a bad action
  if an injection slips through.

The details are in [scope](docs/scope-allowlist.md),
[rate and window](docs/gate-rate-and-window.md) and
[output sanitization](docs/output-sanitization.md).

## Prerequisites

OP-06D is a tool for security professionals. It assists a skilled operator; it doesn't
replace one.

**Software:** Docker (Docker Desktop on Windows and macOS, Docker Engine on Linux), and
Python 3.9 or later on the host for the host launcher. OP-06D and its tools ship in one
signed image; only OpenVAS is separate. Raw scans (SYN scans, full host discovery) need
Linux.

**Knowledge:**

- Networking: TCP/IP, DNS, HTTP and TLS, CIDR notation.
- nmap, httpx, ffuf and nuclei: what they do and how to read their output.
- Penetration-testing practice: scoping, rules of engagement and written authorization.
- Judgment: telling real findings from false positives, and what a finding means for the
  client.
- The law on security testing where you work.

**Skills:** the command line (bash or PowerShell), Docker (images, volumes, networks,
container capabilities) and YAML. To run the lab or work on OP-06D, also git and Python
([`uv`](https://github.com/astral-sh/uv)).

**For the optional LLM planner and AI chat:** a local model server (Ollama, llama.cpp or
another OpenAI-compatible server), ideally on a machine with a GPU, or a hosted provider
and its API key. A provider that is not local receives scan results or findings, so the
engagement file must list it for each role: `planner.allowed_providers` and
`console.allowed_providers`. Understand that and the cost before you use one on client work.

**Who it's not for:** anyone expecting point-and-click results, or a report that's ready to
hand to a client without review. Runs are started and approved on the command line.

## Install

The release image is `ghcr.io/mastodonsec/op06d`, version 0.0.8. Always use it by
digest, never by tag alone.

**1. Pull it.**

PowerShell 7 or bash / zsh:

```bash
docker pull ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53
```

**2. Verify its signature** with [cosign](https://github.com/sigstore/cosign). A valid
signature prints the verified claims as JSON and exits 0; anything else is a failed
verification, and you do not use the image.

PowerShell 7 (install cosign with `winget install --id Sigstore.Cosign --exact`):

```powershell
cosign verify ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 `
  --certificate-identity "https://github.com/mastodonsec/OP-06D/.github/workflows/release.yml@refs/tags/v0.0.8" `
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

bash / zsh:

```bash
cosign verify ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 \
  --certificate-identity "https://github.com/mastodonsec/OP-06D/.github/workflows/release.yml@refs/tags/v0.0.8" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

To verify without installing cosign, and to check the SBOM and build provenance, see
[Verify the image](docs/container.md#verify-the-image).

**3. Check the version.**

PowerShell 7 or bash / zsh:

```bash
docker run --rm ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 version
```

**Expected output:**

```
op06d 0.0.8
nmap 7.93
httpx 1.13.1 (ProjectDiscovery)
ffuf 2.3.0
nuclei 3.11.1
nuclei-templates v10.5.1 (/opt/nuclei-templates, read-only)
base_image debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
nmap_package 7.93+dfsg1-1
nmap_raw /usr/lib/op06d/nmap-raw
```

## Quick start

These steps are for Linux, against a target you are authorized to test. For a client
engagement, follow the [operator runbook](docs/operator-runbook.md) from start to end.

**1. Write the engagement file.** In a new directory, save the example under
[Engagement file](#engagement-file) as `engagement.yaml`, and put in your own target,
authorization and time window. The window must be open when you run.

**2. Create the output folder** as your own user.

```bash
mkdir -p out
```

**3. Save the host launcher** from the image.

```bash
docker run --rm ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 launcher > op06d_launcher.py
```

**4. Run it.** `all` checks the setup, shows every action it would take, and sends nothing
to the target until you type `run` at the EXIT / RUN NOW prompt. It checks the record
again after the run.

```bash
python3 op06d_launcher.py all --image ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 --engagement engagement.yaml --out out
```

**5. Read the report**, `out/<engagement>-<run_id>.html`, in your browser. Read its
Limitations before you call a target clean.

- **Windows:** the PowerShell commands are in
  [The host launcher](docs/container.md#the-host-launcher).
- **macOS:** the same commands work; what differs is in
  [Windows and macOS](docs/container.md#windows-and-macos-docker-desktop).
- **Try it safely first:** the [lab](lab/README.md) is a sealed Docker network with
  deliberately vulnerable targets.

## Run it from the browser

On Linux, one command starts two containers from the same image: the worker, which runs the
engagements, and the web UI, on `http://127.0.0.1:8706/` of this machine only.

**1. Prepare a directory.** Save [docker/op06d-web.yaml](docker/op06d-web.yaml) in it, and
put your engagement files in `engagements/`.

```bash
mkdir -p engagements out control && chmod 700 control
export OP06D_IMAGE=ghcr.io/mastodonsec/op06d@sha256:<digest> OP06D_USER="$(id -u):$(id -g)"
```

**2. Start it, and read the access code.**

```bash
docker compose -f op06d-web.yaml up -d
docker compose -f op06d-web.yaml logs web
```

**3. Run.** Open `http://127.0.0.1:8706/`, enter the code and choose **Engagements**. Start an
engagement file, read the brief, and click **RUN NOW**. Nothing is sent to a target before
that click.

`docker compose -f op06d-web.yaml down` stops both; an active run is closed as interrupted.
The details are in
[Run from the browser](docs/operator-runbook.md#run-from-the-browser).

## Engagement file

The engagement file is the authorization boundary: it names the authorized targets, the
rate cap and the window, and the gate enforces exactly what it says. A minimal one:

```yaml
engagement: example-external-2027-01
authorization:
  client: "Example Corp"
  signed_scope_ref: "SOW-2027-001"     # your signed authorization
  authorized_by: "jane.doe@example.com"
  window: ["2027-01-15T02:00Z", "2027-01-15T06:00Z"]
scope:
  in_scope:
    - app.example.com                  # exact: does not cover subdomains
  out_of_scope:
    - billing.example.com              # always wins over in_scope
intensity:
  max_rps: 20
objective: "External attack surface recon"
```

Every field and rule is in [docs/engagement-parser.md](docs/engagement-parser.md).

## Limitations

- Before a live engagement you need a signed, authorized scope, referenced in the
  engagement file.
- Not supported: exploitation, breach-and-attack simulation, cloud posture auditing,
  authenticated app testing, and starting, approving or stopping a run from the chat, which
  only reads.
- A run with OpenVAS starts only with the host launcher, not from the browser.
- On Windows and macOS, nmap is limited to TCP connect scans; the report says so.

## Documentation

| Document | What it covers |
|---|---|
| [Operator runbook](docs/operator-runbook.md) | a live engagement from authorization to record: where to run, the checks, the run, the web UI and the chat |
| [Container image](docs/container.md) | what's in the image, mounts, capabilities, the host launcher, Windows and macOS, verification |
| [Engagement file](docs/engagement-parser.md) | every field, the validation rules, how the fixed planner uses the scope |
| [LLM planner](docs/llm-planner.md) | local and hosted models, model profiles, run limits, data handling |
| [Orchestrator](docs/orchestrator.md) | the plan-act-observe loop, target health and the watchdog |
| [Scope](docs/scope-allowlist.md), [rate and window](docs/gate-rate-and-window.md), [output sanitization](docs/output-sanitization.md) | the guardrails |
| [nmap](docs/nmap-tool.md), [httpx](docs/httpx-tool.md), [ffuf](docs/ffuf-tool.md), [nuclei](docs/nuclei-tool.md), [OpenVAS](docs/openvas-tool.md) | how OP-06D runs each tool and reads its output |
| [Plugin boundary](docs/plugin-boundary.md), [long-running tools](docs/long-running-tools.md) | how a tool plugs into OP-06D |
| [Lab quick start](lab/README.md), [lab runbook](lab/RUNBOOK.md) | the isolated lab: try OP-06D, or prove a setup |
| [Contributing](CONTRIBUTING.md), [releasing](docs/release.md) | working from source, the gate demo, the project layout, sign-off, the release procedure |
| [Security](SECURITY.md) | reporting a vulnerability in OP-06D |

## License

OP-06D is licensed under the **GNU Affero General Public License v3.0 or later
(AGPL-3.0-or-later)** — see [`LICENSE`](LICENSE). In short: you are free to use,
study, modify, and redistribute it, but any modified version you distribute **or
run as a network service** must be made available under the same license. If you
run a modified OP-06D as a service for others, you must offer them its source.

The image also bundles nmap (Nmap Public Source License), nuclei and nuclei-templates
(MIT), and python-gvm (GPL-3.0-or-later) for OpenVAS, under their own licences. OpenVAS
reports carry the Greenbone Community Feed's ODbL notice.

Copyright (c) 2026 Thomas Pavan / Mastodon Security.

For how the project is run, see [`CONTRIBUTING.md`](CONTRIBUTING.md). Read
[`NOTICE`](NOTICE) before running the tool — it is for authorized testing only.
