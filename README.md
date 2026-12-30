![OP-06D: AI-driven adversary emulation](docs/images/OP-06D-v3.png)
# OP-06D

An AI-driven security validation tool. A fixed recon plan or an LLM planner chooses
reconnaissance actions and drives real security tools against **authorized** targets, with every action forced through a
hard guardrail layer, and produces a client-grade report.

**OP-06D runs reconnaissance with nmap, httpx, ffuf and nuclei, and optionally OpenVAS, driven by a
fixed or an LLM planner, and is validated against the pinned tools in an isolated lab. A read-only web
UI shows the runs, and its AI chat answers questions about them.** Authorized use only:
run it only against systems you own or hold signed authorization to test.

---

## Contents

- [Authorized use only](#authorized-use-only)
- [What it is](#what-it-is)
- [Prerequisites](#prerequisites)
  - [Knowledge](#knowledge)
  - [Skills](#skills)
  - [For the optional LLM planner and AI chat](#for-the-optional-llm-planner-and-ai-chat)
  - [Who it's not for](#who-its-not-for)
- [Architecture](#architecture)
  - [The guardrail gate](#the-guardrail-gate)
- [Requirements](#requirements)
- [Install](#install)
- [What's in the box](#whats-in-the-box)
- [Where to run OP-06D](#where-to-run-op-06d)
- [Usage](#usage)
  - [Engagement file](#engagement-file)
- [Limitations](#limitations)
- [Demo](#demo)
- [For contributors](#for-contributors)
- [The lab](#the-lab)
- [Project layout](#project-layout)
- [License](#license)

---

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

---

## What it is

OP-06D's design principle is **own the orchestration, rent the attack content.** The
LLM is a *planner* that decides what to do next; the actual work is done by established,
community-maintained tools (nmap, httpx, ffuf, nuclei, and optionally OpenVAS). The parts that are uniquely OP-06D's — and
the parts that matter for safety — are the orchestration loop and the guardrail gate.

The guarantee the tool is built around: **the model proposes, the gate disposes.** Nothing
the LLM emits can widen scope, exceed the authorized rate, run outside the booked window,
or escape the audit trail. Enforcement lives in code, outside the model, and cannot be
altered by model output or by anything a scanned target says back.

## Prerequisites

OP-06D is a tool for security professionals. It assists a skilled operator; it doesn't
replace one, and it isn't a one-click scanner. To use it well you need:

### Knowledge

- Networking: TCP/IP, DNS, HTTP and TLS, CIDR notation.
- nmap, httpx, ffuf and nuclei: what they do and how to read their output.
- Penetration-testing practice: scoping, rules of engagement, and written authorization
  from the system owner.
- Judgment: telling real findings from false positives, and knowing what a finding means
  for the client.
- The law on security testing where you work.

### Skills

- The command line (bash or PowerShell).
- Docker: images, volumes, networks and container capabilities.
- YAML, to write the engagement file.
- git and Python ([`uv`](https://github.com/astral-sh/uv)), to run the lab or work on
  OP-06D.

### For the optional LLM planner and AI chat

- Any provider that is not local (Anthropic, or another service set in a model profile)
  receives scan results or findings. The engagement file must list it for each role that
  uses it: `planner.allowed_providers` for the planner, `console.allowed_providers` for
  the chat. Understand that, the API key and the cost before you use it on client work.
- With a local model: running a local model server (Ollama, llama.cpp or another
  OpenAI-compatible server), ideally on a machine with a GPU.

### Who it's not for

- Anyone expecting point-and-click results, or a report that's ready to hand to a client
  without review. Runs are started and approved on the command line; the web UI only reads.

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

### The guardrail gate

Every action the planner proposes is checked by a single enforcement point before any
tool runs:

- **Scope allowlist** — the target must match the engagement's in-scope list (host and
  resolved IP) and match no out-of-scope entry. Deny wins; an empty allowlist denies
  everything (fail-closed); anything malformed or ambiguous is denied.
- **Rate cap** — actions are throttled to the engagement's `max_rps`, and each tool is
  also invoked with its own rate limit so the *actual* packet/request rate is bounded.
- **Time window** — actions outside the authorized window are refused, and every action must finish before the window ends: one that would not fit is refused (`window_too_short`), and one still running at the end is stopped (`deadline_reached`).
- **Audit log** — every decision (allow and deny) is written to an append-only,
  hash-chained, per-engagement log. This is the liability record and the report evidence.
- **Output sanitization** — tool output (banners, HTTP bodies) is treated as hostile and
  wrapped as untrusted data before it re-enters the planning context, so a scanned target
  cannot prompt-inject the planner. The gate still blocks any bad action even if an
  injection slips through — sanitization is defense-in-depth, not the wall.

## Requirements

Docker, and nothing else: Docker Desktop on Windows and macOS, Docker Engine on Linux.
OP-06D, nmap, httpx, ffuf (with its bundled wordlist), nuclei and the nuclei templates all ship in one signed image. Working on
OP-06D from source needs more; see [For contributors](#for-contributors).

## Install

The release image is `ghcr.io/mastodonsec/op06d`, version 0.0.8. Always use it by
digest, never by tag alone.

1. Pull it.

   PowerShell 7:

   ```powershell
   docker pull ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53
   ```

   bash / zsh (Linux, Kali, macOS):

   ```bash
   docker pull ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53
   ```

2. Verify its signature with [cosign](https://github.com/sigstore/cosign). The image is
   signed keyless by the repository's release workflow; a valid signature prints the
   verified claims as JSON and exits 0, anything else is a failed verification.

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

   Without installing cosign, run it from its own image.

   PowerShell 7:

   ```powershell
   docker run --rm ghcr.io/sigstore/cosign/cosign:latest verify ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 `
     --certificate-identity "https://github.com/mastodonsec/OP-06D/.github/workflows/release.yml@refs/tags/v0.0.8" `
     --certificate-oidc-issuer https://token.actions.githubusercontent.com
   ```

   bash / zsh:

   ```bash
   docker run --rm ghcr.io/sigstore/cosign/cosign:latest verify ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 \
     --certificate-identity "https://github.com/mastodonsec/OP-06D/.github/workflows/release.yml@refs/tags/v0.0.8" \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com
   ```

3. Check what it runs.

   PowerShell 7:

   ```powershell
   docker run --rm ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 version
   ```

   bash / zsh:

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

[docs/container.md](docs/container.md) covers the rest: capabilities, mounts, the
antivirus note, and full verification including the SBOM and build provenance.

## What's in the box

- **Included.** The image ships the tools and templates OP-06D uses, at the versions
  validated in the lab: nmap 7.93, httpx v1.13.1 (ProjectDiscovery's), ffuf v2.3.0,
  nuclei v3.11.1 and nuclei-templates v10.5.1. ffuf's wordlist (three SecLists files,
  pinned by commit and SHA-256) is part of the OP-06D package. You install only Docker.
- **Nothing is downloaded at run time.** No tools, updates or templates are fetched
  during an engagement: httpx's and nuclei's update checks are off, ffuf has none, and the
  template directory is read-only. What runs on a client network is exactly what was validated and signed,
  the report states which versions ran, and a compromised upstream can't reach a
  client network through OP-06D.
- **Optional: OpenVAS (Greenbone).** OP-06D can run an OpenVAS vulnerability scan of
  each in-scope address, after nuclei, on the open ports nmap found. Greenbone is not in
  the image: it is Greenbone's own Community Edition stack (about 9 GB of images, plus
  its feed data), which you run beside OP-06D; the image holds only the client
  (python-gvm) that drives it over gvmd's Unix socket. It runs only when the engagement
  file enables it (`tool_options.openvas`). OpenVAS has no packets-per-second cap, so
  it runs only when the engagement file also lists it in `intensity.allow_uncapped`,
  recording that the client's written authorization allows it: it is then pre-approved
  and nobody is asked during the run; not listed, every OpenVAS action is refused
  before anything reaches Greenbone. OpenVAS's scanner sits on an internal network
  whose only way out is the OP-06D egress gateway, which forwards only to the
  addresses of the run's OpenVAS actions; the run checks that before RUN NOW and
  refuses OpenVAS if it doesn't hold. See [docs/openvas-tool.md](docs/openvas-tool.md).
- **New tools and template updates arrive as new image releases.**
- **The planner chooses among the included tools.** It never installs anything. The LLM
  planner is not offered ffuf, which runs only in the fixed plan.
- **From source,** contributors bring their own nmap, httpx, ffuf and nuclei; only the versions
  above are supported. ffuf must print exactly `ffuf version: <x.y.z>` for `-V`; set
  `OP06D_FFUF` to its path if another `ffuf` comes first on PATH. httpx must be ProjectDiscovery's httpx (OP-06D checks its
  `-version` output and refuses anything else, such as the Python HTTP library's
  `httpx` command); set `OP06D_HTTPX` to its path if another `httpx` comes first on PATH.

## Where to run OP-06D

A scan has to start from the right place, so where you run OP-06D depends on what
you're testing. It's one signed image, run the same way wherever the scan needs to
start from.

| You're testing | Run OP-06D on | Why |
|---|---|---|
| The lab, or a target reachable from your machine | Your Linux or Kali machine (`docker run`) | Simplest; host networking gives nmap raw sockets |
| An external attack surface | A clean Linux VM in the cloud | A fixed source IP the client can name in the rules of engagement and recognise in their logs; one VM per client keeps evidence separate |
| An internal network | A Linux host inside the client's network | Internal targets are only reachable from inside |
| A network you reach over the client's VPN (also TryHackMe and HTB) | Your own machine with the VPN connected | The VPN is your vantage point; on Windows and macOS nmap is limited to connect scans, reported in Limitations |

Windows and macOS (Docker Desktop) work for the lab and for connect-scan recon; raw
scans need Linux. OP-06D ships as a container rather than an installer because the
image carries the exact tool versions validated in the lab, so every platform runs the
same thing.

A Linux or Kali VM on your workstation must use bridged networking, not the
hypervisor's NAT: NAT slows raw scans and hides the target's real replies. See
[If the scanning host is a VM, bridge it](docs/operator-runbook.md#if-the-scanning-host-is-a-vm-bridge-it).

Before scanning from a cloud VM, check your cloud provider's acceptable-use policy on
outbound scanning.

## Usage

OP-06D is driven by a single declarative **engagement file** and these commands, in order:

1. `op06d plan` shows what the engagement would do and sends nothing.
2. `op06d preflight` runs the checks before a run and stops at the first one that is not PASS.
3. `op06d run` does it. It always shows the same preview as `plan` first and sends nothing
   until you answer RUN NOW.
4. `op06d postflight` runs the checks after the run and stops at the first one that is not PASS.

Or use the host launcher, one Python file that does the checks and the run in order. Then
`op06d web` shows the results in the browser.

The engagement file *is* the authorization boundary — it names the authorized
targets, the rate cap, and the window, and the gate enforces exactly what it says. For a
live engagement, follow the [operator runbook](docs/operator-runbook.md) from start to end.

Run it from a directory holding your `engagement.yaml`. The engagement file is mounted
read-only and a local `out` directory is mounted at `/out`. Create `out` before the run,
owned by your user; if Docker creates it, it is owned by root and the run is refused.
To try the commands, save [`examples/engagement.yaml`](examples/engagement.yaml) as
`engagement.yaml`.

**Linux (engagements).** Host networking and two capabilities give nmap raw sockets,
as your own user. Never use `--privileged`.

Create `out`:

bash (Linux):

```bash
mkdir -p out
```

Preview it (no traffic to the targets, nothing written; the same host networking, so
names resolve as they will for the run):

bash (Linux):

```bash
docker run --rm \
  --network host \
  --user "$(id -u):$(id -g)" \
  -v "$PWD/engagement.yaml:/work/engagement.yaml:ro" \
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 \
  plan --engagement engagement.yaml
```

Run the engagement (`-it`, so you can answer EXIT / RUN NOW):

bash (Linux):

```bash
docker run --rm -it \
  --network host \
  --cap-add NET_RAW --cap-add NET_ADMIN \
  --user "$(id -u):$(id -g)" \
  -v "$PWD/engagement.yaml:/work/engagement.yaml:ro" \
  -v "$PWD/out:/out" \
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 \
  run --engagement engagement.yaml --out /out
```

**Windows (PowerShell 7) and macOS (zsh).** Docker Desktop can't send raw packets to
your network: run without host networking and without capabilities. nmap then runs as a
TCP connect scan, and the report's Limitations say so.

Create `out`.

PowerShell 7:

```powershell
New-Item -ItemType Directory -Force out | Out-Null
```

bash / zsh (macOS):

```bash
mkdir -p out
```

Preview it.

PowerShell 7:

```powershell
docker run --rm `
  -v "${PWD}/engagement.yaml:/work/engagement.yaml:ro" `
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 `
  plan --engagement engagement.yaml
```

bash / zsh (macOS):

```bash
docker run --rm \
  -v "$PWD/engagement.yaml:/work/engagement.yaml:ro" \
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 \
  plan --engagement engagement.yaml
```

Run the engagement (`-it`, so you can answer EXIT / RUN NOW).

PowerShell 7:

```powershell
docker run --rm -it `
  -v "${PWD}/engagement.yaml:/work/engagement.yaml:ro" `
  -v "${PWD}/out:/out" `
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 `
  run --engagement engagement.yaml --out /out
```

bash / zsh (macOS):

```bash
docker run --rm -it \
  -v "$PWD/engagement.yaml:/work/engagement.yaml:ro" \
  -v "$PWD/out:/out" \
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 \
  run --engagement engagement.yaml --out /out
```

`op06d plan` is the preview. It checks the engagement file as `run` does, then
prints the window (open, not open yet or closed), the time left before it ends (while it is
open or not open yet), the intensity in force and, for the
fixed planner, every action in run order: tool, target, the address it would scan,
parameters, risk and what the run would decide before the tool runs (allowed, needs
approval, refused, or denied at the gate, with the reason), then a one-line count. It
runs no tool, calls no model, takes no rate slot and writes no file. Inside the window
it resolves names exactly as the run will; outside the window it resolves nothing and
plans every entry on its own, and says so. With `--planner llm` it shows the window,
scope, limits and the tools the model would be offered, and says the actions are chosen
at run time; it needs no API key. It exits 0 when it printed the plan, even if actions
would be denied, and 2 for an invalid engagement file or options. For the example,
whose window has passed:

```
preflight: acme-saas-external-2026-11, fixed planner; nothing is sent to the targets and nothing is written
window: closed, ended 21d20h ago (at 2026-11-10T06:00:00+00:00)
intensity: max_rps=20 approve_ports_over=1000 name_and_ip=once destructive=false
dns: not resolved: the window is not open, so no name was resolved and entries are not grouped by address
plan: 2 nmap + 1 httpx + 1 ffuf + 1 nuclei
[1/5] nmap app.acme.com (not resolved) profile=service risk=ACTIVE_RECON: denied at the gate: outside authorized window (at or after end 2026-11-10T06:00:00+00:00)
[2/5] httpx app.acme.com (not resolved) probe the open TCP ports nmap found for this address in this run risk=ACTIVE_RECON: denied at the gate: outside authorized window (at or after end 2026-11-10T06:00:00+00:00)
[3/5] ffuf app.acme.com (not resolved) discover GET paths on the HTTP(S) services httpx confirmed for this address in this run, wordlist SecLists web paths (7411 entries) risk=ACTIVE_RECON: denied at the gate: outside authorized window (at or after end 2026-11-10T06:00:00+00:00)
[4/5] nuclei app.acme.com (not resolved) defaults risk=ACTIVE_RECON: denied at the gate: outside authorized window (at or after end 2026-11-10T06:00:00+00:00)
[5/5] nmap 203.0.113.0/28 profile=service risk=ACTIVE_RECON: denied at the gate: outside authorized window (at or after end 2026-11-10T06:00:00+00:00)
5 actions: 0 allowed, 0 need approval, 0 refused, 5 denied at the gate
op06d run decides each action again when it runs it, and also applies the rate cap and asks for the approvals listed.
```

**Launch checks.** `op06d preflight` checks, in order: the engagement file and its
window; the output folder (writable, on a mounted volume in the image, its writer lock
free, its audit log verifying); OpenVAS readiness, when the plan includes openvas; the
egress gateway, when a tool in the plan uses it; and the plan, as `op06d plan` shows it,
with its SHA-256 (the run brief shows the same value for the same plan). It sends
nothing to a target, calls no model and starts no tool. `op06d postflight` checks, in
order: the run (closed, of this engagement), the audit log's chain, its SHA-256 against
the one stored for the run and shown in the report, the egress allowlist cleared, the
report, and then writes a manifest of the engagement record (every file with its size
and SHA-256); it changes no audit log, evidence store or report. Both stop at the first
check that is not PASS, save their events under `out/launch/`, and exit 0 (all PASS),
1 (FAIL), 2 (INCONCLUSIVE) or 3 (could not start). Each check is described in the
[operator runbook](docs/operator-runbook.md#the-launch-checks-op06d-preflight).

Check before the run (the same network as the run, so names resolve as they will):

bash (Linux):

```bash
docker run --rm \
  --network host \
  --user "$(id -u):$(id -g)" \
  -v "$PWD/engagement.yaml:/work/engagement.yaml:ro" \
  -v "$PWD/out:/out" \
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 \
  preflight --engagement engagement.yaml --out /out
```

PowerShell 7:

```powershell
docker run --rm `
  -v "${PWD}/engagement.yaml:/work/engagement.yaml:ro" `
  -v "${PWD}/out:/out" `
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 `
  preflight --engagement engagement.yaml --out /out
```

bash / zsh (macOS):

```bash
docker run --rm \
  -v "$PWD/engagement.yaml:/work/engagement.yaml:ro" \
  -v "$PWD/out:/out" \
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 \
  preflight --engagement engagement.yaml --out /out
```

Check after the run (no network needed):

bash (Linux):

```bash
docker run --rm \
  --network none \
  --user "$(id -u):$(id -g)" \
  -v "$PWD/engagement.yaml:/work/engagement.yaml:ro" \
  -v "$PWD/out:/out" \
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 \
  postflight --engagement engagement.yaml --out /out
```

PowerShell 7:

```powershell
docker run --rm `
  --network none `
  -v "${PWD}/engagement.yaml:/work/engagement.yaml:ro" `
  -v "${PWD}/out:/out" `
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 `
  postflight --engagement engagement.yaml --out /out
```

bash / zsh (macOS):

```bash
docker run --rm \
  --network none \
  -v "$PWD/engagement.yaml:/work/engagement.yaml:ro" \
  -v "$PWD/out:/out" \
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 \
  postflight --engagement engagement.yaml --out /out
```

With OpenVAS, preflight needs the run's three extra mounts, and postflight the egress
sockets' volume and the GMP password file
([docs/container.md](docs/container.md#the-launch-checks)).

**The host launcher.** `op06d launcher` prints one Python file (3.9 or later, standard
library only) that does the whole sequence from the Docker host: the Docker-side checks
(the image, the Greenbone stack and OpenVAS's isolation when the engagement enables it),
`op06d preflight`, the run and `op06d postflight`. It stops at the first check that is not
PASS. You answer EXIT / RUN NOW as always. Save it from the image:

bash / zsh:

```bash
docker run --rm ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 launcher > op06d_launcher.py
```

PowerShell (through `cmd`, which writes the bytes as they are; PowerShell's own `>` can
change the encoding and the line ends):

```powershell
cmd /c "docker run --rm ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 launcher > op06d_launcher.py"
```

Then check, run and check again:

bash / zsh:

```bash
python3 op06d_launcher.py all --image ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 --engagement engagement.yaml --out out
```

PowerShell 7:

```powershell
python op06d_launcher.py all --image ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 --engagement engagement.yaml --out out
```

`check`, `run` and `postflight` run one stage each. It never pulls an image or touches the
Greenbone stack, and saves a record of each stage under `out/launch/`. Its isolation check
does not try the internet or the Docker host. Options and exit statuses are in the
[operator runbook](docs/operator-runbook.md#the-host-launcher-check).

`--out` (required for `run`) is the directory for the HTML report, the evidence store and the
audit log; in the container it must be the mounted `/out`, so the files land in your
local `out` directory. The default **fixed planner** runs an nmap service scan once per
in-scope address or CIDR; then, once per in-scope address, an httpx probe of the open
TCP ports that nmap scan found (HTTPS, HTTP or neither, status, title, Server header,
technologies, TLS basics; skipped, with the reason in the report, when nmap found none;
see [docs/httpx-tool.md](docs/httpx-tool.md));
then, once per in-scope address, an ffuf GET path discovery on the HTTP(S) services
httpx confirmed there, with a bundled, pinned wordlist of 7,411 paths (each finding is
a path and its status, Info unless a path rule raises it; skipped, with the reason in
the report, when httpx confirmed none; see [docs/ffuf-tool.md](docs/ffuf-tool.md));
and a nuclei default-tag scan per in-scope host or IP. Entries that resolve to the same
address are scanned as one (see `name_and_ip` under
[Engagement file](#engagement-file)). nuclei uses the image's pinned template set.
When the engagement file enables OpenVAS (`tool_options.openvas`), the plan adds an
OpenVAS scan of each in-scope address on the open TCP ports nmap found there, after
nuclei. OpenVAS has no packets-per-second cap, so its actions run only when the
engagement file pre-approves them in `intensity.allow_uncapped`, with no prompt
([docs/openvas-tool.md](docs/openvas-tool.md)); otherwise OpenVAS is not in the plan.

While it runs, it prints a live activity stream: one time-stamped line per event, built
from the audit log as each entry is written (gate decisions, approvals, each action's
start and end with its duration and findings, a line every minute while a tool runs,
stops), then a summary. The first line carries the `run_id`, before any action.

Before the first action, `op06d run` always prints the **run brief**: the same preview
as `op06d plan`, built from the run's own plan and the addresses the run pinned, so
what you read is what runs. Then it asks **EXIT / RUN NOW**. Only typing `run` and
pressing Enter starts the actions. `exit`, Enter, no answer within
`--approval-timeout` seconds (default 120), or no terminal is EXIT; any other answer
is said back and asked again. Anything typed before the question appears (while an
earlier step ran, say) is discarded, so only an answer typed at the prompt counts.
On EXIT nothing is sent,
the run is closed with status `exited` (shown by `op06d runs` and in the report), and
op06d exits with status 3. Either answer is written to the audit log. The
example's window (2026-11-10, 02:00 to 06:00 UTC) has passed, so even after RUN NOW
this command scans nothing: every action is refused at the gate and the report records
that. For a real engagement, write your own engagement file.

```
04:50:36Z  run      e8914a7f-dedc-4f45-b557-b019fee89f61 engagement=acme-saas-external-2026-11 planner=fixed window-end=2026-11-10T06:00:00+00:00 max_rps=20
04:50:36Z  plan     2 nmap + 1 httpx + 1 ffuf + 1 nuclei
brief: acme-saas-external-2026-11, fixed planner; nothing has been sent to the targets yet
window: closed, ended 21d22h ago (at 2026-11-10T06:00:00+00:00)
intensity: max_rps=20 approve_ports_over=1000 name_and_ip=once destructive=false
dns: not resolved: the window is not open, so no name was resolved and entries are not grouped by address
plan: 2 nmap + 1 httpx + 1 ffuf + 1 nuclei
[1/5] nmap app.acme.com (not resolved) profile=service risk=ACTIVE_RECON: denied at the gate: outside authorized window (at or after end 2026-11-10T06:00:00+00:00)
[2/5] httpx app.acme.com (not resolved) probe the open TCP ports nmap found for this address in this run risk=ACTIVE_RECON: denied at the gate: outside authorized window (at or after end 2026-11-10T06:00:00+00:00)
[3/5] ffuf app.acme.com (not resolved) discover GET paths on the HTTP(S) services httpx confirmed for this address in this run, wordlist SecLists web paths (7411 entries) risk=ACTIVE_RECON: denied at the gate: outside authorized window (at or after end 2026-11-10T06:00:00+00:00)
[4/5] nuclei app.acme.com (not resolved) defaults risk=ACTIVE_RECON: denied at the gate: outside authorized window (at or after end 2026-11-10T06:00:00+00:00)
[5/5] nmap 203.0.113.0/28 profile=service risk=ACTIVE_RECON: denied at the gate: outside authorized window (at or after end 2026-11-10T06:00:00+00:00)
5 actions: 0 allowed, 0 need approval, 0 refused, 5 denied at the gate
RUN NOW runs these actions in this order; each is decided again when it runs, with the rate cap, and the approvals listed are asked for.
EXIT / RUN NOW? Type run and press Enter to RUN NOW. exit, Enter, or no answer within 120s EXITs, and nothing is run. [EXIT]: run
04:50:38Z  brief    RUN NOW from prompt (answer: "run"): 5 action(s), plan sha256 e26f014840e1
04:50:38Z  gate     [1/5] DENIED nmap app.acme.com: outside authorized window (at or after end 2026-11-10T06:00:00+00:00)
04:50:38Z  gate     [2/5] DENIED httpx app.acme.com: outside authorized window (at or after end 2026-11-10T06:00:00+00:00)
04:50:38Z  gate     [3/5] DENIED ffuf app.acme.com: outside authorized window (at or after end 2026-11-10T06:00:00+00:00)
04:50:38Z  gate     [4/5] DENIED nuclei app.acme.com: outside authorized window (at or after end 2026-11-10T06:00:00+00:00)
04:50:38Z  gate     [5/5] DENIED nmap 203.0.113.0/28: outside authorized window (at or after end 2026-11-10T06:00:00+00:00)
04:50:38Z  merge    0 findings from the tools, reported as 0 (0 merged finding(s), finding_merge.json version 3)
04:50:38Z  report   html /out/acme-saas-external-2026-11-e8914a7f-dedc-4f45-b557-b019fee89f61.html
run_id: e8914a7f-dedc-4f45-b557-b019fee89f61
status: completed
actions: executed=0 denied=5 declined=0 tool_errors=0
findings: none
report (html): /out/acme-saas-external-2026-11-e8914a7f-dedc-4f45-b557-b019fee89f61.html
evidence store: /out/evidence.db
audit log:      /out/audit/acme-saas-external-2026-11.audit.jsonl
```

When the run is closed, the report merges duplicate findings: several tools
identifying the same product (by its CPE vendor and product) on one host and port, or
OpenVAS version checks of one installed version. httpx's per-service finding is never
merged; a merged finding cites the technologies httpx saw on that port. The merge
follows the bundled rule file `finding_merge.json`; the report counts a merged finding
once, says how many findings the tools reported, shows the version each tool reported,
and lists each merged finding's members, while the evidence store keeps every tool
finding unchanged. See [Merged findings](docs/operator-runbook.md#merged-findings).

A target that stops answering normally during a run (ports it had open refuse or go
silent, requests fail in numbers, it slows to a crawl) is quarantined: a red `TARGET
DEGRADED` line tells you to call the client's stop contact, every later action
against it is refused as `target_degraded`, the other targets carry on, and the run
ends with status `targets_degraded` when every in-scope address is quarantined. The
report's Executive Summary opens with **Target disruption**. See [A target degrades
during the run](docs/operator-runbook.md#a-target-degrades-during-the-run).

For an unattended run (a script, CI, or `docker run` without `-it`), add `--run-now`:
it answers RUN NOW in advance, and the brief is still printed. Without a terminal and
without `--run-now`, the run prints the brief, says that nothing was run and that an
unattended run needs `--run-now`, and exits with status 3. `--run-now` does not touch
approvals: `--non-interactive` still declines every action that needs approval.

`--quiet` turns the stream off (the run prints `run_id:`, the `scope:` and `plan:` lines,
the brief and its answer, and the summary), and `--activity jsonl` prints the same
events as JSON lines for a program to read, the brief included, one object per line;
the EXIT / RUN NOW prompt then goes to stderr. The line types are in the operator runbook's
[What the console shows](docs/operator-runbook.md#what-the-console-shows).

To stop a run, press Ctrl+C or run `docker stop <container>`. op06d stops the tool
that is running (and anything it started; an OpenVAS scan is stopped through gvmd),
starts nothing more, closes the run as
`interrupted` in the evidence store, writes a partial report that says the run was
stopped, and exits with status 130 (Ctrl+C) or 143 (`docker stop`). Ctrl+C at the EXIT
/ RUN NOW prompt does the same before any action: nothing runs, and the run is closed as
`interrupted` with every action of the plan listed as not run. The image runs op06d
under tini, so both signals reach it. An internal error during the run (for example
the evidence store or the audit log cannot be written) closes the run as `failed`,
writes the report of what was stored, prints one `error:` line and exits with status 1.

`op06d runs --db /out/evidence.db` lists the runs in an evidence store with their
status (`completed`, `incomplete`, `targets_degraded`, `interrupted`, `exited`,
`refused`, `failed`, `crashed` or `running`) and counts, and `op06d report` renders any of them again. A
run whose process stopped without closing it (a second Ctrl+C, `docker stop`'s
timeout, a killed process) stays `running`; once no op06d container uses the store,
`op06d runs --db /out/evidence.db --close <run_id>` closes it as `crashed`, clears its
OpenVAS egress allowlist if the gateway still holds it, and writes its report. See [Stopping a run](docs/operator-runbook.md#stopping-a-run) and [Closing a run
left running](docs/operator-runbook.md#closing-a-run-left-running) in the operator
runbook.

One op06d process writes to an `out` directory at a time: `op06d run`, `op06d runs
--close` and `op06d audit recover` hold a lock on `out/op06d.lock`, and a second run
with the same `out` is refused before it sends or writes anything. `op06d run` and
`op06d runs --close` also refuse an audit log that does not verify (for example a last
line cut off when the process was killed), naming the file, the line and the kind of
damage. `op06d audit recover --out /out --engagement <id> --reason "<why>"` then starts
the next segment of the log, `<engagement>.audit.2.jsonl`, beside the damaged file,
which is never changed; `op06d audit verify --out /out --engagement <id>` checks every
segment. See [One run per output folder](docs/operator-runbook.md#one-run-per-output-folder)
and [Recover a damaged audit log](docs/operator-runbook.md#recover-a-damaged-audit-log).

`op06d web --out out` shows the runs of one or more `out` directories in the browser,
read-only: each run's findings, its actions with their gate decisions, and its report.
It listens on `http://127.0.0.1:8706/` and prints an access code for that start. See
[Look at runs in the browser](docs/operator-runbook.md#look-at-runs-in-the-browser);
for the container, see [docs/container.md](docs/container.md#the-web-ui).

With a model profile and a folder for its log, a run's page also has a chat. It shows a
sitrep, a debrief, the findings or the activity from OP-06D's own records, and a model
explains them:

```
op06d web --out out --model-profiles model-profiles.yaml --console-profile local-ollama --chat-log chat-log
```

The chat only reads: it cannot start, stop, approve or change anything. A provider other
than `local` receives the client's findings, so the engagement file must list it in
`console.allowed_providers` before the run starts. See
[Ask about a run](docs/operator-runbook.md#ask-about-a-run).

To let a model propose the actions instead (through the same gate), add
`--planner llm --llm-provider local` (or `anthropic`), or choose a model by name from a
model profiles file with `--planner llm --model-profiles FILE --planner-profile NAME`
([`examples/model-profiles.yaml`](examples/model-profiles.yaml)); see
[docs/llm-planner.md](docs/llm-planner.md). The engagement file decides which providers
may receive its data. The brief then shows the window, scope,
limits and the tools offered to the model, and RUN NOW starts the planner loop. Keep
`-it` on `docker run` so the run can also prompt for approvals (without a terminal every action that
needs approval is declined; intrusive actions and nmap scans of more than
`intensity.approve_ports_over` ports per host need it), pass the Anthropic API key with `--env-file`, and reach a
local model as described in [docs/container.md](docs/container.md). The operator
runbook's [Run and monitor](docs/operator-runbook.md#5-run-and-monitor) step has the
full commands.

### Engagement file

```yaml
engagement: acme-saas-external-2026-11
authorization:
  client: "Acme Corp"
  signed_scope_ref: "SOW-2026-114"     # your authorization paper trail
  authorized_by: "jane.doe@acme.com"
  window: ["2026-11-10T02:00Z", "2026-11-10T06:00Z"]   # off-hours only
scope:
  in_scope:
    - app.acme.com
    - 203.0.113.0/28
  out_of_scope:
    - "*.stripe.com"      # third-party SaaS they don't own
    - billing.acme.com    # explicitly excluded by the client
intensity:
  max_rps: 20
  destructive: false      # destructive actions require this to be true
  name_and_ip: once       # optional; once (default) or both, see below
  approve_ports_over: 1000  # optional; nmap scans of more ports per host ask for approval
  allow_uncapped: []      # optional; tools without a packets-per-second cap the client authorized (openvas)
objective: "External attack surface recon"
planner:                  # optional; without it only the local LLM provider may plan
  allowed_providers: [local]   # local, anthropic or a service's host name (not local: findings leave the host)
console:                  # optional; the same for the chat of op06d web, fixed when the run starts
  allowed_providers: [local]
target_health:            # optional; stricter thresholds for a target that degrades during the run
  request_errors_min: 10
```

The `planner:` block, `name_and_ip`, `approve_ports_over`, `allow_uncapped` and `target_health` are not in `examples/engagement.yaml`;
`--planner fixed` ignores the `planner:` block. All fields are documented in
[docs/engagement-parser.md](docs/engagement-parser.md).

A scope often lists one host by name and by IP. The fixed planner groups the in-scope
entries that resolve to the same address (using the gate's resolve-once DNS pin) and
runs nmap, httpx and ffuf on that address once. A range is scanned as a range, so an
address inside a listed range gets no separate nmap; httpx still probes each listed
address, on the open ports the range scan found there, and ffuf searches the HTTP(S)
services httpx confirmed there (neither works on a range on its own).
`intensity.name_and_ip` decides nuclei:

- `once` (default): nuclei scans each listed hostname, which reaches the named virtual
  host. A listed IP that a listed hostname resolves to is not scanned by nuclei, and the
  report's Limitations names it: its default virtual host was not assessed.
- `both`: nuclei also scans that IP, for when its default virtual host differs from
  the named one.

Two hostnames on one address each get their own nuclei scan in both modes. The run
shows one `scope` line per merged address before any action, writes an `address_group` audit
entry for each, and the report's Scope section lists them.

Scope rules worth knowing:

- Plain entries are **exact**: `acme.com` does **not** cover subdomains, and `*.acme.com`
  does **not** cover the apex `acme.com`. List what you mean.
- An explicit `out_of_scope` entry always wins over any `in_scope` match.

## Limitations

- Before a live engagement you need a signed, authorized scope, referenced in the
  engagement file.
- Not supported: exploitation, breach-and-attack simulation, cloud posture auditing,
  authenticated app testing, and starting or approving a run from the web UI or its chat, which only read.

## Demo

[`examples/demo_gate.py`](examples/demo_gate.py) shows the scope check making
allow/deny decisions **without running any scan or touching the network** (DNS is
faked). It loads `examples/engagement.yaml`, widens its scope with `*.acme.com` and an
excluded `203.0.113.8/29` so the deny-wins cases can be shown, runs eight targets
through the scope check (`op06d.scope.check_scope`), records every decision in a
hash-chained audit log in a temporary directory, and verifies that log. The
window and rate checks of the full gate are not part of this demo. It runs from a
source checkout (see [For contributors](#for-contributors)).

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

## For contributors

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

How the project is run, the sign-off it needs and what to read first:
[`CONTRIBUTING.md`](CONTRIBUTING.md). How the image is released:
[`docs/release.md`](docs/release.md).

## The lab

The lab is optional: OP-06D runs against any authorized target without it. It's a sealed
Docker network with deliberately vulnerable targets (OWASP Juice Shop, DVWA and a small
nginx redirect service) and a scanner built from the OP-06D image itself (the
`Dockerfile`'s `lab` stage: the same image plus test tools), so it runs the same pinned
nmap, httpx, ffuf, nuclei and templates. Nothing in the lab can reach the internet, your network or
your host, and an isolation check proves that before anything scans. The one exception
is opt-in: for LLM planner runs, a model relay opens a single path, to Anthropic's API
or to Ollama on your host, and has its own isolation check.

It has two jobs:

1. **A practice range:** learn how OP-06D works and what its output, report and audit
   log look like, against targets you're allowed to break.
2. **The project's reference environment:** changes are validated here against known,
   planted vulnerabilities ([`lab/PLANTED_VULNS.md`](lab/PLANTED_VULNS.md)), so results
   are repeatable. It's also where planner models are compared.

Run it once after installing, before your first authorized engagement, to confirm your
setup works and to see real output. Start with the quick start,
[`lab/README.md`](lab/README.md). Its optional OpenVAS walkthrough attaches Greenbone's
scanner to the lab and scans DVWA through the gate:
[`lab/README.md`, OpenVAS](lab/README.md#9-optional-openvas-greenbone). The lab runbook, [`lab/RUNBOOK.md`](lab/RUNBOOK.md), is
the step-by-step procedure for proving a setup; the
[operator runbook](docs/operator-runbook.md) is the procedure for a live engagement.

## Project layout

```
src/op06d/
  __init__.py            package marker
  activity.py            the live activity stream: one console line per audit entry and run event
  approval.py            interactive operator approval prompt (default deny, timeout)
  audit.py               append-only, hash-chained per-engagement audit log; segments, verification and recovery
  children.py            tool processes: own process group, die with op06d (Linux), recorded per run
  cli.py                 the op06d command: run (engagement to report), plan (the preview), preflight and postflight (the launch checks), launcher and launch-info (the host launcher), runs (list stored runs, close a run left running), web (the read-only web UI), report (re-render a stored run) and audit (verify a log, recover a damaged one)
  closing.py             closes a run on every exit path: severity rules, merged findings, audit log hash, end, report
  console.py             the chat about a run: its fixed lookups, the two model calls, the provider policy and the chat log; loads no tool code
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
  interrupt.py           SIGINT/SIGTERM handling: stops the tool in flight and closes the run as interrupted
  launch.py              the launch checks' core: a fixed sequence of checks, PASS / FAIL / INCONCLUSIVE, events and records
  launch_checks.py       the checks of op06d preflight and op06d postflight, and postflight's manifest
  launch_info.py         op06d launch-info: the facts about an engagement file and a model profile the host launcher asks for
  limits.py              time-window and rate-cap primitives used by the gate
  llm.py                 LLM adapters: the Anthropic format, and the Ollama, llama.cpp and OpenAI-compatible chat formats
  model_profiles.py      loads and checks the operator's model profiles file, and reads the chosen profile's key
  nmap_tool.py           nmap wrapper (argv only, rate-limited, risk-classified, sized host timeouts)
  normalize.py           maps every tool's output to one findings schema; the severity rules
  nuclei_method_audit.py finds nuclei templates that declare an HTTP write method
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
  tool_env.py            the environment variables a tool process may inherit
  toolchain.py           the image's baked toolchain (tool versions and template directory)
  toolplugin.py          what a tool plugin declares (ToolPlugin) and the frozen Registry
  tools.py               GatedToolbox (tools reachable only through the gate) and default_tools
  web/                   the read-only web UI (op06d web): its pages, templates and static files, with a vendored htmx
  web_command.py         op06d web's options, and starting the web UI with or without the chat
  watchdog.py            the target health watchdog: when its rounds during a long action stop the tool
  writer_lock.py         one writer per output folder: the OS file lock on out/op06d.lock
examples/
  demo_gate.py           the scope-check demo above
  engagement.yaml        example engagement file
  engagement-openvas.yaml  example engagement file with OpenVAS enabled
  model-profiles.yaml    example model profiles file, one profile per format
scripts/
  check_image.py         checks a built image: non-root, baked pins, no secrets, capabilities on nmap-raw only, tini entrypoint, the host launcher
  check_repo_hygiene.py  repository hygiene guard (ticket keys, history and status wording in Markdown)
  generate_nuclei_write_method_exclusions.py   regenerates the write-method list on a template re-pin
  update_docker_requirements.py  regenerates the hash-pinned docker/ requirements from uv.lock
Dockerfile               the release image (product stage) and the lab scanner (lab stage)
docker/                  hash-pinned image requirements, generated from uv.lock; openvas-egress.yaml, the egress overlay for Greenbone's compose file
.github/
  workflows/             ci, release (build, sign, attest the image), close-external-prs
  dependabot.yml         dependency update configuration
docs/                    design notes per component, plus:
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
                         - targets: OWASP Juice Shop and DVWA, plus an nginx redirector
                         - greenbone/: the opt-in OpenVAS overlays on Greenbone's compose file and its isolation probe
                         - scanner: the image's `lab` stage (same image plus test tools)
                         - isolation gate: check_isolation.py (Windows, Linux, macOS)
                         - validation_harness.py: one-command run of the RUNBOOK checks
                         - steps/: the in-scanner checks the runbook and the harness both run
                         - model relay overlay for --planner llm runs (model_relay.py)
                         - planner model benchmark (benchmark.py)
                         - PLANTED_VULNS.md: the frozen baseline; captures/: frozen evidence
SECURITY.md              how to report a vulnerability in OP-06D
CONTRIBUTING.md          how the project is run, DCO sign-off
```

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
