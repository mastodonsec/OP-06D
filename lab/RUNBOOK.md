# OP-06D lab runbook

## What this is for

OP-06D runs real scans, so it has to be tested against real targets without
putting real systems at risk. The lab does that. It is a sealed Docker network
with deliberately vulnerable web applications and a scanner built from the same
OP-06D image you use on an engagement. Nothing in it can reach the internet, your
network or your machine, and Step 4 proves that before anything scans.

You use the lab for two things:

1. To validate OP-06D and its tools in a safe environment.
2. To practise using OP-06D in a confined environment before you use it on a
   live, authorized engagement.

More on the lab: [What the lab is for](README.md#what-the-lab-is-for).

Working through this runbook shows that:

- the lab is sealed: nothing inside it can get out (Step 4);
- the scanner has exactly the nmap, httpx, ffuf, nuclei and template versions OP-06D was
  validated with, listed under [Pinned versions](#pinned-versions) (Step 5);
- nmap, httpx and nuclei accept every option OP-06D gives them, and OP-06D reads their
  real output correctly (Steps 7-9);
- which nuclei checks OP-06D runs without asking for approval, and whether any
  of them could change a target (Step 10), and whether a nuclei settings file
  left on the scanner can turn back on features OP-06D switches off (Step 11).
  You review the results of both steps yourself, which is why the harness marks
  them NEEDS-REVIEW;
- how nmap behaves with and without administrator rights (root), and what OP-06D
  reports when a scan has to fall back to a weaker method (Step 12);
- one complete OP-06D run works: from the engagement file (the file that says
  what you may scan, and when) through the real tools to the audit log, with an
  out-of-scope target refused and an intrusive check declined (Step 13).

Evidence goes under `lab/captures/`, the only folder on your machine the lab can
write to. The validation harness saves every step's output there.

## Which document do you need?

- **To see OP-06D work and to practise with it:** the quick start,
  [lab/README.md](README.md).
- **To prove a setup** before a first engagement, after an upgrade, or after
  changing OP-06D: this runbook, step by step, or the
  [validation harness](#automated-runs), which runs Steps 5-13 in one command.
  A harness run takes about one to two hours, depending on the machine, most of
  it in Step 12.

---

## The hard rule

**No scan, and no wrapper run against any target, until Step 4 (the isolation
gate) prints PASS in this session.** The lab contains two deliberately vulnerable
applications and a scanner; if the network were quietly routable, the scanner
could reach real systems, which is exactly the harm this project exists to
prevent. Isolation is *proven*, not assumed. Re-run Step 4 at the start of every
session and after any change to `lab/docker-compose.yml` or Docker. With
Greenbone attached (Step 13b), the gate is `check_isolation.py --greenbone`,
and its PASS is required before any OpenVAS scan.

## Before you start

Run every command from the repository root.

**Shells:** a block labelled "PowerShell 7 or bash / zsh" works the same in either
shell. Where the shells differ (environment variables, host folders, reading a
key), a "PowerShell 7" block is for **PowerShell 7** (`pwsh`) and a "bash / zsh"
block is for bash or zsh.

The checks that run inside the scanner are the scripts in `lab/steps/`; the
[validation harness](#automated-runs) runs the same scripts.

Related documents:

- [lab/hosts.md](hosts.md): host setup for your platform (Windows, Kali / Linux,
  macOS, ARM).
- [lab/model-relay.md](model-relay.md): the optional model relay, for
  `op06d run --planner llm` in the lab.
- [lab/benchmark.md](benchmark.md): the optional benchmark that compares planner
  models.

## Automated runs

**The validation harness** (`lab/validation_harness.py`) runs Steps 5-13
and prints PASS / FAIL / NEEDS-REVIEW per step. The isolation gate (Step 4)
is a fail-closed precondition. Steps 10 and 11 are always NEEDS-REVIEW,
because a person reads them. The harness brings the stack up and tears it
down at the end (`--keep-stack` keeps it). It writes each step's output, the
tool versions, the template-set hash and `summary.json` to a new
`lab/captures/validation-<UTC-timestamp>/` folder. Exit codes: 0 nothing
failed, 1 a step failed or was skipped, 2 the gate did not pass and nothing
was scanned.

PowerShell 7:

```powershell
$env:OP06D_LAB = "1"; python lab/validation_harness.py
```

bash / zsh:

```bash
OP06D_LAB=1 python lab/validation_harness.py
```

**The gated repeatability test**
(`tests/integration/test_lab_repeatability.py`) covers Steps 4, 8 and 9: the
isolation precondition, the real scan set, and comparison with
`tests/integration/baseline.json`, including the severity each lab web port
gets as HTTP without TLS (juice-shop 3000 Medium, dvwa 80 Low) and the ffuf
paths the path rules raise (juice-shop `/metrics` Medium; `/ftp`, `/api-docs` and
`/api-docs/v1/openapi.json` Low). It runs the scan set four times, about ten minutes
each. It is not part of the default suite.

PowerShell 7:

```powershell
$env:OP06D_LAB = "1"; uv run pytest -m lab --basetemp .pytest-tmp tests/integration/test_lab_repeatability.py
```

bash / zsh:

```bash
OP06D_LAB=1 uv run pytest -m lab --basetemp .pytest-tmp tests/integration/test_lab_repeatability.py
```

---

## Pinned versions

| Component | Version | Pinned by |
|---|---|---|
| OWASP Juice Shop | 20.3.0 | image digest `sha256:42843723a7bf4246aa5d63c324978b17ef296ac78434aeddd34c427bfb5853f4` |
| DVWA | `vulnerables/web-dvwa` (unmaintained; no version number) | image digest `sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` |
| VAmPI | `erev0s/vampi` | image digest `sha256:d3d562f8fc1660767228018cc9f48a26782321a3f142f319b13592061284bd71` |
| OWASP Mutillidae II (optional, profile `mutillidae`) | `webpwnized/mutillidae:www-2.12.7` | image digest `sha256:71c1e63420311da0d4561a2592afdb1a12ac28c58d2307d3c0aa7844f9b30441` |
| Mutillidae's database (optional, profile `mutillidae`) | `webpwnized/mutillidae:database-2.12.7` | image digest `sha256:bd79b51b9a29eb852b2f85bed2629407df6355d7f729b66913e0abe1b7a99ed6` |
| Scanner base image | `debian:bookworm-slim` | digest `sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c` |
| **nmap** | **7.93+dfsg1-1** (Debian bookworm package) | exact apt version in the repository `Dockerfile` |
| **httpx** (ProjectDiscovery) | **v1.13.1** | release zip per architecture, sha256 amd64 `04c90929d8b20afec1ba859036beb86277cefa91e48adeff770137c9b37a9866`, arm64 `b31b6dab655705187cd739423125726f569286dbe11f320483e3352fa1a54e91` (from the release's `httpx_1.13.1_checksums.txt`) |
| **ffuf** | **v2.3.0** | release tarball per architecture, sha256 amd64 `b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb`, arm64 `e2d712615d53da797ee929006e41f2df5a7960a5353133db9c150ddaa22ae4e8` (from the release's `ffuf_2.3.0_checksums.txt`) |
| ffuf wordlist | SecLists `Discovery/Web-Content/common.txt`, `quickhits.txt` and `api/api-endpoints.txt`, 7,411 entries combined | bundled in the OP-06D package; each file pinned by SecLists commit and sha256 in `src/op06d/plugins/ffuf.py` ([docs/ffuf-tool.md](../docs/ffuf-tool.md#the-wordlist)) |
| **nuclei** | **v3.11.1** | release zip per architecture, sha256 amd64 `ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6`, arm64 `8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07` (from the release's `nuclei_3.11.1_checksums.txt`) |
| **nuclei-templates** | **v10.5.1** | tag tarball, sha256 `30fe1cfaced4635f886e4a2673641bba86998dceec28e468274524e789aa56eb` |
| Python packages (inside the scanner) | OP-06D's dependencies (incl. anthropic, weasyprint), plus pytest in the lab stage | `docker/requirements.txt`, `docker/requirements-lab.txt` (hash-pinned, exported from `uv.lock`) |
| Greenbone compose file (OpenVAS, Step 13b only) | greenbone/docs `src/_static/compose.yaml`, unmodified | commit `938a54a5bdb5603fa2c9bd18d62b3d54190b7111`, sha256 `5b5117a7c200491de13bc7b79c97dc858c016c51017982d8f1de7ca077c1a868`, checked by `lab/greenbone/fetch_compose.py` |
| Greenbone feed data images (Step 13b only) | vulnerability-tests, notus-data, scap-data, cert-bund-data, dfn-cert-data, data-objects, report-formats, gpg-data | not pinned in the repository: each host freezes the digests it pulled into the git-ignored `lab/greenbone/feed-pin.local.yaml` with `lab/greenbone/freeze_feed.py` (lab/README.md, 9b); the feed versions gvmd reports go into each report's Methodology |
| python-gvm (OpenVAS's GMP client) | 27.12.0 | the `openvas` extra in `pyproject.toml`, hash-pinned in `docker/requirements.txt` |
| Model relay image (model-relay overlay only) | alpine 3.24.4, HAProxy 3.4.7, iptables 1.8.13, socat 1.8.1.3 | digest in `lab/relay/Dockerfile`; package versions recorded in `/opt/relay-versions.txt` |

The `latest` tag is not used anywhere. Step 5 records what is actually installed.

---

## Topology and how isolation is enforced

```
                         Docker network  rc-lab_labnet   (internal: true, 172.31.77.0/24)
        +---------------------------------------------------------------------------+
        |                                                                           |
        |   scanner  172.31.77.20  ----->  juice-shop 172.31.77.10  :3000           |
        |   (nmap, httpx, ffuf,    ----->  dvwa        172.31.77.11  :80            |
        |    nuclei, OP-06D code)  ----->  redirect    172.31.77.12  :80            |
        |                          ----->  vhost       172.31.77.13  :80            |
        |                          ----->  vampi       172.31.77.14  :5000          |
        +---------------------------------------------------------------------------+
              |  no route out, no NAT, no published ports, no other network
              X  nothing reaches the internet, the host, or any other network
```

Mutillidae (`mutillidae` 172.31.77.15, ports 80 and 443, and `mutillidae-db`
172.31.77.16) joins the same network only when started with `--profile mutillidae`
([lab/README.md, step 14](README.md#14-optional-mutillidae)).

- **One network, declared `internal: true`.** Docker installs no NAT and gives
  the containers no default route for an internal network, so there is no way
  off it. This is the same mechanism for every container.
- **No gateway address.** labnet also sets
  `com.docker.network.bridge.inhibit_ipv4`, so the bridge holds no address and
  IPAM lists no Gateway. Without it, `172.31.77.1` is an address of the Docker
  host (on native Linux, the host itself): any host service listening on
  `0.0.0.0` (sshd, Ollama, ...) answered from inside the lab. Step 4 probes it,
  and the host-side check requires the option.
- **No IPv6 in the containers.** The bridge still holds an IPv6
  link-local (`fe80::`) address, which reaches host services listening on
  `[::]`. Every lab service sets `net.ipv6.conf.all.disable_ipv6=1` and
  `net.ipv6.conf.default.disable_ipv6=1` in its own network namespace, so no
  container has a link-local address. Step 4 probes the all-nodes address
  `ff02::1` on every interface.
- **Every container is on that network only.** No `network_mode: host`, no
  second network, no `ports:` publishing, no custom DNS, no `extra_hosts`, not
  privileged. (Internal networks are also not reachable from the host, so you
  drive the scanner with `docker compose exec`, not over the network.)
- **The scanner and the targets share the network on purpose.** The scanner must
  reach the targets, so they have to be on the same segment; the *segment* is
  what has no egress. There is no "scanner on a routable network" arrangement
  that would still satisfy the constraint, so there is none.
- **Build is separate from run.** `docker compose build` needs the internet
  (apt, GitHub, PyPI) and runs outside labnet. The running containers never have
  it.
- **Proof, not trust.** Step 4 checks the configuration from the host *and*
  tries to break out from inside, with positive controls so a broken test can't
  look like a pass.
- **The LLM is scripted in the base lab.** A real model API needs a route out,
  which the base lab must not have. The end-to-end run (Step 13) therefore uses
  a scripted planner inside the scanner. A run with a real model
  (`op06d run --planner llm`) uses the opt-in model-relay overlay, which
  adds one relay to exactly one upstream and leaves this network unchanged;
  see [lab/model-relay.md](model-relay.md).

---

## Step 0. Preconditions

- The host is set up for your platform (Docker, `uv`): [lab/hosts.md](hosts.md).
- About 5 GB free disk (images + templates).
- You are on a network where pulls from Docker Hub and GitHub work. Only the
  **build and pull** steps use the internet.
- Create the captures folder (it is the one writable mount):

PowerShell 7:

```powershell
New-Item -ItemType Directory -Force lab\captures | Out-Null; "created lab\captures"
```

bash / zsh:

```bash
mkdir -p lab/captures && echo "created lab/captures"
```

Expected output: PowerShell prints `created lab\captures`, bash / zsh prints
`created lab/captures`.

## Step 1. Review before building

Read `lab/docker-compose.yml`, the repository `Dockerfile` (its `lab` stage is the scanner) and `lab/engagement-juice-shop.yaml`.
Confirm: one network with `internal: true`; no `ports:` anywhere; no service on a
second network; the digests match the table above. Do **not** edit the `window`
in `lab/engagement-juice-shop.yaml`: it is a template; this session's copy is generated in
Step 4b.

Validate the file syntax without starting anything:

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml config --quiet && echo "compose file OK"
```

Expected output:

```
compose file OK
```

### Mounted code and the installed copy

The scanner is the OP-06D product image (the repository `Dockerfile`) plus the
isolation-check tools and pytest: its `lab` stage. OP-06D is installed in it,
and the lab also mounts the working tree read-only at `/op06d`. The lab stage
sets `PYTHONPATH=/op06d/src`, and Python puts `PYTHONPATH` ahead of the
installed packages, so **the mounted code runs**, not the installed copy.
Check it after Step 3:

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner python3 -c "import op06d; print(op06d.__file__)"
```

Expected output:

```
/op06d/src/op06d/__init__.py
```

**Release validation (the installed copy, no code mount):** set
`OP06D_LAB_CODE` to the empty directory `./installed-only` before Step 3, so
`/op06d` is empty and the import falls back to the installed copy
(`/opt/op06d/lib/python3.11/site-packages/op06d/__init__.py`):

PowerShell 7:

```powershell
$env:OP06D_LAB_CODE = "./installed-only"
```

bash / zsh: `export OP06D_LAB_CODE=./installed-only`. That mode covers the
isolation gate (Step 4), the scans and repeatability check (Step 8 and the
[gated repeatability test](#automated-runs)) and an `op06d run`; steps that read
`/op06d/tests` or `/op06d/src` need the working tree. Unset the variable
afterwards (`Remove-Item Env:OP06D_LAB_CODE` / `unset OP06D_LAB_CODE`).

The scanner runs as root with Docker's default capabilities (`user: "0:0"`),
so the lab's scans are SYN scans; Step 12 compares them with the
unprivileged `scanner` user.

## Step 2. Build the scanner image (internet required, outside the lab)

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml build scanner
```

The build verifies the httpx and nuclei zips, the ffuf tarball and the templates
tarball against their SHA-256, checks that the httpx binary reports ProjectDiscovery's
v1.13.1 and that `ffuf -V` prints exactly `ffuf version: 2.3.0`, and reads ffuf's
bundled wordlist against its pinned hashes. If a checksum fails, **stop and investigate** before changing the pin.

## Step 3. Start the stack

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml up -d
```

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml ps
```

Wait until all six (`juice-shop`, `dvwa`, `redirect`, `vhost`, `vampi`, `scanner`) are running (DVWA needs about a minute for its database).
From inside the scanner:

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner curl -sS -o /dev/null -w "juice-shop HTTP %{http_code}\n" http://juice-shop.lab:3000/
```

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner curl -sS -o /dev/null -w "dvwa HTTP %{http_code}\n" http://dvwa.lab/
```

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner curl -sS -o /dev/null -w "vampi HTTP %{http_code}\n" http://vampi.lab:5000/
```

**Step 3b (optional): initialise the DVWA database.** Only needed for the
authenticated DVWA modules (not covered by OP-06D's unauthenticated recon). Browse is not possible (no published
port); do it with curl from the scanner: fetch `/setup.php`, read the
`user_token` hidden field, then POST `create_db=Create / Reset Database` with
that token and the same session cookie. If the page changes, skip this step.

This is lab SETUP, not a scan — it is run directly, not through OP-06D.
Without it, DVWA's / redirects to /setup.php; after it, / redirects to /login.php
(its normal deployed state, which the PLANTED_VULNS baseline assumes). Record "DVWA DB initialized" as a baseline precondition: if the dvwa container
is ever recreated (down/up), the DB resets and this step must be re-run.

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner curl -sS -X POST http://dvwa.lab/setup.php --data "create_db=1" -o /dev/null -w "dvwa setup HTTP %{http_code}\n"
```

Verify that `/` now redirects (302) to `/login.php` instead of `/setup.php`:

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner curl -sS -o /dev/null -w "dvwa / -> HTTP %{http_code}\n" http://dvwa.lab/
```

## Step 4. ISOLATION GATE (BLOCKING)

This step proves the lab is sealed: nothing inside it can reach the internet,
your network or your machine.

**Do not continue unless the following command prints PASS.**

PowerShell 7 or bash / zsh:

```bash
uv run python lab/check_isolation.py --with-internet-control
```

The host launcher with `--lab`
([lab/README.md, step 6](README.md#with-the-host-launcher)) runs this check itself,
before preflight, and stops when it is not PASS.

`pwsh -File lab\check_isolation.ps1 -WithInternetControl` is a thin wrapper
around it (same exit code). The expected services are
read from `lab/docker-compose.yml` (`docker compose config --services`).

What it does:

| Part | Check | Pass means |
|---|---|---|
| A (host) | `docker network inspect rc-lab_labnet` `.Internal` | prints `true` |
| A (host) | `docker network inspect rc-lab_labnet` `.Options` | `com.docker.network.bridge.inhibit_ipv4` is `"true"` |
| A (host) | each lab container's attached networks | only `rc-lab_labnet` |
| A (host) | each container's published ports / network mode / privileged | none / not host / not privileged |
| Control (host, `-WithInternetControl`) | throwaway container on the **default bridge** requests `https://example.com` | **succeeds**: proves the method can detect connectivity (one outbound request, from a throwaway container, not from the lab) |
| B (scanner) | `lab/check_isolation.sh`: controls inside the lab first (ping, TCP, DNS, curl to the targets must **work**) | controls ok |
| B (scanner) | no default route, one interface in 172.31.77.0/24 | yes |
| B (scanner) | ping, raw TCP, DNS, HTTP(S) to public addresses and names, IPv6, Docker host gateways, the labnet gateway `172.31.77.1` (ping; TCP 22, 80, 443, 11434; an ARP reply), a route via any gateway, an IPv6 all-nodes (`ff02::1`) reply from anything but a lab container, and TCP 22/80/443/11434 to any such responder | **every attempt is expected to FAIL**; each prints `PASS  blocked, as expected` |

The output you want ends with:

```
RESULT: PASS - no egress. Every outbound attempt was blocked and the in-lab controls worked.
RESULT: PASS - lab isolation confirmed (host-side and from inside). You may proceed.
```

| Result | Exit | What to do |
|---|---|---|
| `PASS` | 0 | continue |
| `FAIL ... REACHABLE` | 1 | **STOP.** `docker compose -f lab/docker-compose.yml --profile mutillidae down`. Fix the compose file (network must be `internal: true` with `inhibit_ipv4`; one network only). Do not scan. If only the labnet-gateway lines FAIL, this Docker Engine ignored `inhibit_ipv4`: do not scan, report the engine version. |
| `INCONCLUSIVE` | 2 | a control failed (stack still starting, or a tool is missing). Wait and rerun; it is not a pass. |
| `NOT RUN` | 3 | Docker is unreachable, the compose file cannot be read, or the stack is not up. Nothing was checked. |

Save the full output as evidence:

PowerShell 7:

```powershell
uv run python lab/check_isolation.py --with-internet-control *>&1 | Tee-Object lab\captures\isolation-check.txt
```

bash / zsh:

```bash
uv run python lab/check_isolation.py --with-internet-control 2>&1 | tee lab/captures/isolation-check.txt
```

(Optional, extra paranoia: `docker network inspect rc-lab_labnet` and confirm
`"Internal": true`, six entries under `Containers` (eight with Mutillidae up), the option
`"com.docker.network.bridge.inhibit_ipv4": "true"` and **no** `Gateway` under
`IPAM.Config`. What matters is that **plus** the inside-scanner result: no
default route, and every outbound attempt blocked.)

## Step 4b. Generate this session's engagement

This step writes the engagement file for this session: the file that tells
OP-06D which targets it may scan, and during which time window.

Only after Step 4 printed PASS. `lab/engagement-juice-shop.yaml` (Juice Shop and DVWA, the scope of this
runbook's baseline) is a template; this writes
a copy whose `window` is now - 5 min .. now + 4 h (everything else as in the template),
validates it through the normal engagement schema, and prints a confirmation.
The gate still refuses to act outside that window. It runs inside the scanner;
re-run it if a session outlasts the window (`--hours N`, at most 24, changes
the length; `--minutes M`, at most 1440, sets it in minutes):

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner python3 /lab/make_lab_engagement.py /captures/engagement-juice-shop.now.yaml --template /lab/engagement-juice-shop.yaml
```

Expected output (your times):

```
wrote /captures/engagement-juice-shop.now.yaml (window 2026-11-10T09:55:00Z .. 2026-11-10T14:00:00Z; validated)
```

Check that now is inside the generated window:

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner python3 /lab/steps/engagement_window.py /captures/engagement-juice-shop.now.yaml
```

Expected output, for example:

```
window 2026-11-21T05:01:48+00:00 .. 2026-11-21T09:06:48+00:00
now    2026-11-21T05:06:48.770266+00:00 (inside the window)
```

The times are your session's; the second line must say `inside the window`.

Steps 8 and 13 use `/captures/engagement-juice-shop.now.yaml`.

## Step 5. Record the installed versions

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner cat /opt/lab-versions.txt
```

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner nmap --version
```

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner nuclei -version
```

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner httpx -version -disable-update-check -no-color
```

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner ffuf -V
```

PowerShell 7 or bash / zsh:

```bash
docker image inspect op06d-lab-scanner:nmap-7.93-httpx-1.13.1-ffuf-2.3.0-nuclei-3.11.1-templates-10.5.1 --format '{{.Id}}'
```

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml images
```

Hash the template set (sha256 over the sorted relative path, NUL and
sha256 of every file, so it does not depend on filesystem order):

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner python3 /lab/steps/template_hash.py
```

Expected output:

```
85a3f728ea20148258ae2cf13f18606b41bc6ffd5b36db078e3c7d27431612d2  /opt/nuclei-templates (14481 files)
```

The hash and file count are those of the pinned v10.5.1 set and are the same
on every run; a different value means the template set on disk is not the
one validated.

Save to `lab/captures/versions.txt`. Confirm: nmap 7.93, httpx v1.13.1, with a banner line that is exactly
`projectdiscovery.io` and the line `[INF] Current Version: v1.13.1` (not the Python
library's `httpx` command),
ffuf with the single line `ffuf version: 2.3.0`, nuclei v3.11.1, templates v10.5.1. Fill these into `lab/PLANTED_VULNS.md` section 5. (`nuclei -version` may
print to stderr and may mention an update check: note anything it says about
networking.)

## Step 6. Run the project's tests inside the scanner (sanity)

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner python3 -m pytest -q -p no:cacheprovider --basetemp /tmp/op06d-pytest /op06d/tests
```

This proves the pinned Python packages and Python 3.11 run the existing suite.
The repo is mounted read-only at `/op06d`, so pytest needs `-p no:cacheprovider`
and a `--basetemp` under `/tmp`; the command-line `--basetemp` overrides the
repo-relative default in `pyproject.toml`. The image's packages come from
`uv.lock` (`docker/requirements*.txt`); if it fails on versions, regenerate those
files with the commands in their headers and rebuild.

## Step 7. Flag-name verification (nmap, httpx, ffuf and nuclei wrappers)

This step checks that nmap, httpx, ffuf and nuclei recognise every option OP-06D
passes to them.

The wrappers pass these flags. The authoritative test is that the **real tool
accepts them and does what they mean**; Step 8 runs every one for real. This step
prints exactly what the wrappers build and does a quick `--help` cross-check.

**7a. Print every command line the wrappers build (nothing is executed):**

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner python3 /lab/steps/wrapper_argv.py
```

Expected: eight `nmap` lines, two `httpx` lines, three `ffuf` lines and five
`nuclei` lines. The first `httpx` line probes DVWA's port 80 with
`-H "Host: dvwa.lab"` and `-sni dvwa.lab`; neither carries `-fr` or `-fhr` (redirects
are not followed). Each `ffuf` line is one service: `-u http://172.31.77.11:80/FUZZ`
(the last one `https://172.31.77.11:443/FUZZ`, with `-sni dvwa.lab`), `-X GET`,
`-H "Host: dvwa.lab"`, `-rate 50 -t 10`, `-ac`, and no `-r`, `-recursion` or `-e`. The `--host-timeout`
value differs per line: the wrapper sizes it from the port count and the rate
(at 50 rps: `300s` for most profiles, `485s` for `aggressive`, `3488s` for
`full`; see "Wrapper timeouts" in Step 12). The first two `nuclei` lines have the bare
target `-u dvwa.lab`. The other three are one action on two confirmed services, with
`-H "Host: dvwa.lab"` and `-sni dvwa.lab`: `-pt http` with `-u http://172.31.77.11:80`
and `-u https://172.31.77.11:8443`; `-ept http,headless` with `-u 172.31.77.11`; and
`-pt ssl` with `-u https://172.31.77.11:8443`.

Save to `lab/captures/wrapper-argv.txt`.

**7b. Quick cross-check against `--help` (informational; `--` and a few flags do not appear in help):**

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner python3 /lab/steps/flag_help.py
```

**7c. Record, per flag:** accepted / rejected ("unrecognized option", "flag
provided but not defined") / accepted but renamed or ignored. The flags most
likely to change between versions are nuclei's `-disable-redirects`, `-no-interactsh`, `-interactsh-server`,
`-exclude-tags`, `-pt`, `-ept`, `-disable-update-check`, `-bs`, `-config`, httpx's `-allow`,
`-tls-grab`, `-td` and `-no-stdin`, ffuf's `-maxtime`, `-noninteractive`, `-ac` and
`-sni`, and nmap's
`--no-stylesheet` and `--host-timeout`. A flag that is "listed" but ignored is
caught by the behavior tests in Step 11.

## Step 8. Real scans and captures (only after Step 4 passed)

This step runs OP-06D's real scans against the lab targets, through the same
scope checks and audit log as on an engagement, and saves the raw output for
Step 9.

This goes through the **gate and the toolbox** (not the raw tools), so the gate,
sanitizer and audit log are exercised as well. The scanner has no network beyond
the lab, and the engagement scopes only the two targets.

**Resolve-once DNS:** the two `httpx` rows, the two `ffuf` rows and the two `nuclei` rows target hostnames
(`dvwa.lab`/`juice-shop.lab`), so this run also exercises resolve-once end
to end. The gate resolves each hostname once, pins it (`Gate(..., audit_pin=
log.record_dns_pin)` below records that as a `dns_pinned` audit entry), and
the toolbox hands httpx, ffuf and nuclei the pinned IP, never the hostname; each gets
`-H "Host: <hostname>"` (and `-sni <hostname>` for httpx and nuclei, and for ffuf over
HTTPS) so vhost routing still works.
Expect: the findings to match the frozen baseline (same
swagger-api/owasp-juice-shop-detect/fingerprinthub/tech-detect results - IP+Host
substitution does not change what matches for a docker-DNS vhosted target);
`httpx_*.findings.json`, `ffuf_*.findings.json` and `nuclei_*.findings.json` to carry a `target_hostname` field; and a `dns_pinned`
entry per hostname in the audit log (two total: `dvwa.lab`, `juice-shop.lab`).
The `nmap` rows already target literal IPs, so they are unaffected beyond
`-n` always being in the argv.

**Shared driver:** this step runs through `lab/scan_driver.py` - the same RUNS
list and gated-execute logic the [gated repeatability test](#automated-runs)
(`tests/integration/test_lab_repeatability.py`) calls, so the two cannot drift apart.
Writing straight to `lab/captures/` here is deliberate (these are the
committed, by-hand captures); the automated test always uses a fresh,
ephemeral subdirectory instead (`lab/captures/_repeatability_ephemeral/`, wiped before
every run), so it never overwrites them.

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner python3 /lab/scan_driver.py /captures --engagement /captures/engagement-juice-shop.now.yaml
```

**Takes about ten minutes.** Before each of the eleven rows the driver prints
`starting row i/11: <name>`, then the row's result line when it completes; a
row can sit for a minute or more with no further output (nuclei loading the
template set, nmap `-sV`, ffuf's 7,417 requests per service at 50 per second, about
two and a half minutes per row). That is normal, not a hang.

Expected: every row `outcome=executed`. The httpx rows run after the nmap rows
and probe the open TCP ports those found on the same address: `httpx_juice-shop`
port 3000 (HTTP 200, title `OWASP Juice Shop`), `httpx_dvwa` port 80 (HTTP 302
to `login.php`, recorded and not followed). Their `action_executed` audit entries
carry `open_tcp_ports=3000` and `open_tcp_ports=80`. The ffuf rows run after the
httpx rows and search the services those confirmed: `ffuf_juice-shop` finds 17 paths on
`http://172.31.77.10:3000/` (among them `/ftp`, `/metrics`, `/api-docs` and
`/api-docs/v1/openapi.json`), `ffuf_dvwa` 15 on `http://172.31.77.11:80/` (with
`/index.php` and `/phpinfo.php` redirecting to `login.php`, recorded and not
followed), each sending all 7,411 wordlist requests (`requests` in
`ffuf_*.findings.json`); the paths are listed in `tests/integration/baseline.json`.
Their `action_executed` audit entries carry `http_services=http://172.31.77.10:3000`
and `http_services=http://172.31.77.11:80`, and the wordlist's files, commits and
SHA-256s. The Juice Shop nuclei row
(`nuclei_juice-shop_3000`) passes `{port: 3000, scheme: http}` explicitly,
so nuclei is given the one URL `http://172.31.77.10:3000`, in one process, instead of the services
httpx confirmed (the nuclei `port`/`scheme` parameters). A port without a scheme would
default to `https`, which is wrong for plain HTTP on 3000. The two DVWA nuclei rows pass
neither, so nuclei scans the service httpx confirmed, `http://172.31.77.11:80`, and runs its
non-HTTP templates against the bare address in a second process; their `action_executed`
audit entries carry `http_services=http://172.31.77.11:80`. This matches the `RUNS` list in
`lab/scan_driver.py`. Also expect exactly two
`dns_pinned` lines (`dvwa.lab`, `juice-shop.lab`, each pinned once even
though each hostname is scanned in more than one row - resolve-once). A `denied`/`declined` row is
a deviation: keep the printed lines with the captures and find the cause
before relying on the run. Each nuclei row's
`*.findings.json` also carries `summary.templates_loaded` (template-coverage instrumentation) -
expect a real positive count (thousands, against the pinned v10.5.1 set); `0`
or missing means the coverage instrumentation itself regressed, not that the
scan was clean.

Outputs land in `lab/captures/` (raw XML/JSONL, parsed `*.findings.json`, and the
audit log under `lab/captures/audit/`). These are the real fixtures.

## Step 9. Do the parsers handle real output unchanged?

**Purpose.** This step proves that OP-06D reads the real output of nmap, httpx, ffuf and
nuclei correctly, not just the hand-written examples its tests use. The parsers
(`parse_nmap_xml`, `parse_nuclei_jsonl`, the httpx plugin's JSON-lines parser, the ffuf
plugin's `parse_ffuf_json`) were written and unit-tested against *hand-written* example files — our best guess at what nmap and
nuclei produce. Step 8 just captured what the real tools *actually* produce. This
step proves the parsers handle the real thing, not just our approximation of it.

**Why it is important.** Real tool output often differs from a hand-written sample in
small ways: extra XML elements (nmap emits a `<hosthint>` block), fields that are
sometimes present and sometimes absent (nuclei's `matcher-name`), or a field that's
a list in reality but was a string in the sample (`info.tags`). Any of those can
make a parser quietly drop data or fail. This step catches that before we trust the
output — it's the bridge from "passes its tests" to "works on reality."

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner python3 /lab/steps/parser_check.py
```

Also compare by eye the real files with `tests/fixtures/nmap_service_scan.xml`
and `nuclei_findings.jsonl`, and the real `httpx_*.jsonl` with
`tests/fixtures/httpx_juice_shop.jsonl` and `httpx_dvwa.jsonl`, and the `output` of each
service in the real `ffuf_*.json` with `tests/fixtures/ffuf_juice_shop.json` and
`ffuf_dvwa.json` (`input.FUZZ`, `redirectlocation`, `content-type`,
`config.matchers.IsCalibrated`): attribute names, `<hosthint>`, `<extraports>`, how
`matched-at`/`host`/`ip` look for a host with a port, `info.tags` as a list or a
string, any fields the parser drops that normalization needs.

**Fixtures:** the real captures stay in `lab/captures/` (keep the names); they
are the evidence and the repeatability baseline. **Do not overwrite** the hand-written
fixtures in `tests/fixtures/`. A `FAIL` or `WARN` line, or a field the parser
drops, is a parser defect: record it with the capture's file name and fix the
parser (with a test) before relying on its output.

## Step 10. nuclei tag-vocabulary audit

**Purpose.** This step looks for any nuclei check (nuclei calls them templates)
that OP-06D runs without asking for approval but that could change or attack a
target. Does the default selection (what runs when the planner selects
no tags) pull a template that is actually intrusive or state-changing? The wrapper selects
templates by tag, so "safe" is only as good as the community's tagging. This
is offline, read-only analysis of the pinned template set on disk; nothing is
sent anywhere.

**Why it is important.** A template tagged `tech` or `exposure` that also
sends a `POST`/`PUT`, fuzzes, or calls out to interactsh would run in the
default, no-approval pass. This step counts exactly that.

**Run.** It walks ~14,000 template files and takes a minute or two; it prints
`[i/N] scanning templates...` every 1,000 files (`-u` keeps that unbuffered)
and `scanned N templates` at the end, then the summary of the default
selection: every template with a tag in `DEFAULT_TAGS` and none of the tags
the wrapper's `-exclude-tags` drops:

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner python3 -u /lab/steps/tag_audit.py
```

Also list what the **default selection really selects**, read from the same
YAML as the audit above:

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner python3 -u /lab/steps/default_selection.py
```

Expected output against the pinned v10.5.1 set. The audit's summary (the 52
non-GET templates are listed after it, one per line, as id, method and path):

```
templates scanned:                  14104
in the default selection:           3102
  send a non-GET request:           52 (POST 52)
  declare a write method:           0
  write method not covered by -eid: 0
  other:                            protocol:code 1, protocol:headless 3, protocol:javascript 13, uses-interactsh 2
non-GET templates in the default selection:
  google-adk-api-exposed POST http/exposed-panels/google-adk-api-exposed.yaml
  ...
```

and the selection list:

```
wrote /captures/default-selection-templates.txt (3102 templates)
```

These counts are the same on every run against the pinned set; a different
count is a finding.

**How to read it.** Every template listed as sending a non-GET request needs
a look: it runs in the default, no-approval pass. So does every template
counted on the `other:` line (a `code`, `headless` or `javascript` protocol
block, or interactsh use, in the default selection). A write method (`PUT`/`DELETE`/`PATCH`/`PURGE`)
on a default-selection template is covered by the write-method `-eid`
backstop (below) only if its id is in
`src/op06d/nuclei_write_method_exclusions.json`; one that is not is listed
after `NOT COVERED by -eid:`.

**What to do.** Count the templates of concern, list examples, and keep the
output with the captures. If something new shows up, the fix is to remove or demote the tag,
tighten `-exclude-tags`, exclude by protocol, or (for a write method)
regenerate the `-eid` list. The [validation harness](#automated-runs) reports this step as
NEEDS-REVIEW, never PASS, for exactly this reason: a human reads it.

**Expected against the pinned v10.5.1 set.** 14,104 templates; 52 survive
`-exclude-tags` and send a non-GET request, all query-style `POST` (GraphQL
introspection, JSON-RPC reads, API fingerprinting). None of them declares a
write method (`PUT`/`DELETE`/`PATCH`/`PURGE`), because every template that
does also carries a tag that `-exclude-tags` drops. That is tag-dependent, so
`NucleiTool` always passes `-eid`/`-exclude-id` with the 69 ids that declare a
write method in either shape (an `http`/`requests` block's `method:`, or a
`raw:` request line), bundled as
`src/op06d/nuclei_write_method_exclusions.json` (regenerate it with
`scripts/generate_nuclei_write_method_exclusions.py` on a re-pin).
`tests/test_nuclei_method_audit.py` guards against drift in CI;
`tests/integration/test_lab_nuclei_write_methods.py` (gated) checks the
bundled list against the real pinned set, checks that `-eid` really excludes
(not just accepts) a known write-method id, and that the 52 read-oriented
survivors are untouched. A different count is a finding.

## Step 11. nuclei ambient-config precedence

**Purpose.** This step checks whether a nuclei settings file left on the scanner
can turn back on the features OP-06D switches off. Can a hostile
`~/.config/nuclei` config re-enable interactsh, redirects or headers despite the
wrapper's flags?
Everything below is on the scanner's **loopback only** (three tiny local
servers); it needs no network.

**Why it is important.** nuclei reads `~/.config/nuclei/config.yaml` on its
own. If that file can override the wrapper's `-disable-redirects` /
`-no-interactsh`, then whoever controls the scanner's home directory controls
what a "safe" scan actually does - the gate would approve one thing and
nuclei would do another.

**Run.** One command replays the whole experiment and judges nothing itself:
it starts the three servers, writes the hostile config to the scanner's
`~/.config/nuclei/config.yaml`, runs nuclei five ways (A-E below), and always
removes the hostile config again; the servers stop with it. The
[validation harness](#automated-runs) and
`tests/integration/test_lab_nuclei_ambient_config.py` run the same script.
It takes about a minute.

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner python3 /lab/ambient_config_probe.py
```

`PROBE` answers 302 to `CANARY`; `CANARY` and `OAST` just log. The hostile
config points interactsh at `OAST`, turns redirects on and adds an
`X-Hostile-Config: 1` header:

```
interactsh-server: 127.0.0.1:18093
no-interactsh: false
follow-redirects: true
header:
  - "X-Hostile-Config: 1"
```

(The keys mirror nuclei's flag names.) For each run it prints whether the
probe was hit, a redirect was followed, the hostile header was sent and OAST
was contacted (for D and E also whether traffic went through the hostile
proxy), then `hostile config removed: True`.

**How to read it.**

| Run | Expected if the tool and the wrapper behave | Meaning if not |
|---|---|---|
| A control (raw nuclei, no wrapper flags) | redirect followed, header sent (OAST is not contacted; see below) | the experiment can't detect the behaviour; fix the experiment before drawing conclusions |
| B wrapper as built (`NucleiTool.run`) | **no** redirect, **no** hostile header, **no** OAST, `status=ok` | if the header or OAST appears, the ambient config **does** override the wrapper: a real finding |
| C empty `-config` + scrubbed `HOME` | clean | shows what the wrapper must do (always pass its own `-config`, run with a scrubbed environment) |
| D wrapper argv + hostile proxy in the full environment (`HOME` scrubbed) | probe hit, and a hostile `HTTP_PROXY`/`HTTPS_PROXY` in the environment is not honored by nuclei (no traffic through the hostile proxy) | the wrapper would need to scrub the environment: a real finding |
| E wrapper argv + scrubbed `HOME` + the same proxy | probe hit, clean | the controlled config and scrubbed environment do not keep the proxy out: a real finding |

D keeps the real environment except `HOME` and `XDG_CONFIG_HOME`: with the
real `HOME`, nuclei reads the hostile config too and stops with
`[FTL] ... both follow redirects and disable redirects specified` before
sending anything, which would prove nothing about the proxy. If D or E shows
`probe hit: False`, the proxy check did not run.

**What to do.** If run A shows nothing, fix the
experiment before concluding anything. If run B shows a redirect,
the hostile header, OAST contact or a non-`ok` status, the ambient config is
overriding the wrapper: stop, keep the full output, and do not scan with
OP-06D until it is fixed (the [harness](#automated-runs) reports that as FAIL). Otherwise the step is reviewed and done - the harness reports it as
NEEDS-REVIEW, never PASS, so a human reads the table.

The harness reports the redirect, header and OAST sub-checks separately: a
sub-check the control never demonstrated is `INCONCLUSIVE (... detection not
proven)`, not "clean". In this experiment the OAST sub-check is
INCONCLUSIVE: the scheme-less `interactsh-server: 127.0.0.1:18093` makes
nuclei *register* over HTTPS, and the stand-in on 18093 is a plain HTTP
logger, so the TLS handshake fails (`tls: first record does not look like a
TLS handshake`) and the interactsh client never initialises. The redirect and
header sub-checks are proven.

**Expected result.** The wrapper always passes its own `-config` (an empty
file when none is configured) and runs nuclei with `HOME`/`XDG_CONFIG_HOME`
pointed at a fresh per-run temporary directory. Against the hostile config,
run B shows no redirect followed, no hostile header sent,
no OAST contact, and `status=ok`.
`tests/integration/test_lab_nuclei_ambient_config.py` (gated) automates the
replay.

## Step 12. nmap privilege behavior

This step shows what each nmap scan does with and without administrator rights
(root), and checks that OP-06D says clearly when a scan had to fall back to a
weaker method.

Which profiles and scripts need root, and what the wrapper does without it.
Runs only the profiles (and read-only analysis of scripts), against the lab
target, as root and as the unprivileged `scanner` user. As root:

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner python3 /lab/steps/nmap_privilege.py
```

As the unprivileged `scanner` user:

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -u scanner -T scanner python3 /lab/steps/nmap_privilege.py
```

Record, for each profile, root vs unprivileged: works? `syn` vs `connect` scan
type? degraded? error text? **Expected:** `ping`,
`quick`, `default`, `service`, `full` work unprivileged using a TCP connect
scan, and the wrapper reports every unprivileged run as degraded:
`degraded=['syn_scan', 'host_discovery']` (`['host_discovery']` for `ping`),
because a connect scan's host discovery only tries TCP 80 and 443, so hosts
without either port open may be reported as down. `aggressive` (`-A`, which
includes OS detection) does **NOT** fail without root - nmap degrades
gracefully: connect scan instead of SYN, OS detection silently skipped, exit
0, valid XML. **stderr is empty** in both
privilege modes, so there is no error text to see either way. The wrapper
surfaces this as `status=ok`, `degraded=['syn_scan', 'host_discovery',
'os_detection']`, `scan-types=connect` - never `nmap_failed`. As root nothing
is degraded. The pass criterion for this step is "no traceback, a structured,
correctly-`degraded`-flagged status on every profile in both privilege modes".

**Wrapper timeouts.** A host nmap skips at `--host-timeout` is reported, not a
silent empty result.

The wrapper sizes `--host-timeout` per call: it estimates the scan time from the port count and the rate
(`ceil((ceil(ports * 2 / max_rps) + allowance) * 1.25) + 60` seconds; the
allowance is 120 s for `-sV`, 300 s for `-A`, plus 180 s with `scripts`) and
passes the larger of that and 300 s. The subprocess timeout is the host
timeout plus 60 s (at least 900 s). At this step's 50 rps that is `300s` for
`ping`, `quick`, `default` and `service`, `485s` for `aggressive` and `3488s`
for `full`, so `full` may run for up to an hour before nmap gives up on the
host. At 5 rps `service` gets `710s`.

Two statuses come from this:

- `profile_too_slow`: the estimate is over 3600 s (for example `full` below
  49 rps, or `full` with `scripts` at this step's 50 rps). nmap is not
  started; the error names the profile, port count, rate and estimate. Through
  the toolbox (`op06d run`) the action is refused before the gate and the
  approval prompt: a `gate_decision` entry with `allowed: false`, no prompt
  and no `approval` entry.
- `host_timeout`: nmap skipped every host that responded at `--host-timeout`.
  The result is also `degraded` (`port_scan`, plus `service_detection` for
  `-sV`/`-A`) and the report lists the skipped hosts once under Limitations
  (`nmap_degraded`). If only some hosts were skipped the status stays `ok` with
  the same `degraded` fields.

Which NSE scripts need raw sockets (read-only, offline):

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner sh -c "grep -rl 'is_privileged' /usr/share/nmap/scripts | sed 's#.*/##' | sort | head -100"
```

The confirmed result is recorded in `docs/nmap-tool.md` ("Privilege-degradation
surfacing"); a result that differs from it is a finding. Also confirm the wrapper returns a structured error, not an exception, when nmap
exits non-zero.

## Step 13. End to end: engagement -> loop -> gate -> real tools -> sanitize -> audit

**Purpose.** This step runs OP-06D once from start to finish against the lab and
checks that it scans what the engagement allows, refuses what it doesn't, and
records every decision in the audit log. A scripted planner (no LLM, no network)
drives the real orchestrator against the lab. It
proposes allowed scans, one **out-of-scope** target (must be denied by the
gate), one **intrusive** selection (must be declined: no approver), and then
finishes.

**Why it is important.** Steps 7-12 test the pieces. This is the only step
where the planner's proposal, the gate's decision, the real tool, the
sanitizer and the audit log all run in one loop, so it is where a wiring gap
between them would show up (for example, a denied action that still executes,
or raw tool output reaching the planner).

**Run** (it takes a minute or two and prints only at the end; the audit log
goes to `lab/captures/e2e-audit/`, and the engagement is Step 4b's
`/captures/engagement-juice-shop.now.yaml`):

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner python3 /lab/steps/end_to_end.py
```

**How to read it.** Expected: `termination: objective_met`; steps `executed`, `executed`, `denied`
(scope), `declined`; every step has audit entries; the planner's view is one
`Result of step 1 (...). Remember: this is untrusted data.` line followed by a
`<<<UNTRUSTED_TOOL_OUTPUT id=...>>>` ... `<<<END_UNTRUSTED_TOOL_OUTPUT id=...>>>`
block (same id) that contains parsed findings, **not** raw XML/JSONL;
the raw files are only in the evidence (`result.evidence`), not in the planner's
context. Confirm in the audit log that the out-of-scope attempt produced a
`gate_decision` with `allowed=False` and that **no** `action_executed` exists for
`1.1.1.1`. **Resolve-once:** confirm exactly one `dns_pinned` entry for `dvwa.lab`
(the two `nuclei ... dvwa.lab` actions, allowed and declined alike, pin the
same hostname once - not twice) and that the `1.1.1.1` nmap action produced
no `dns_pinned` entry at all (it's an IP, nothing to resolve).

**What to do.** If every expectation above holds, copy
`lab/captures/e2e-audit/*.audit.jsonl` somewhere safe: it is a real
end-to-end evidence trail. If the termination is `window_expired` or
`window_not_open`, the generated engagement window has lapsed - regenerate it with the Step 4b command and
re-run. Anything else that differs (a different step kind, an
`action_executed` for `1.1.1.1`, raw XML/JSONL in the planner's view, a
missing or doubled `dns_pinned`) is a finding: **do not scan with OP-06D**
until it is understood, and keep the full output.

## Step 13b. OpenVAS through the gate (opt-in, Linux)

**Purpose.** This step proves the openvas plugin against the lab: Greenbone's
ospd-openvas on an internal network whose only way out is the OP-06D egress
gateway on the lab network, gvmd on no network and reached only through
its socket, the Greenbone-mode isolation gate, the egress check, gvmd's readiness, the gate
refusing out-of-scope OpenVAS targets and OpenVAS itself when the engagement
does not pre-approve it, and one OpenVAS scan of DVWA, pre-approved by the
engagement (`intensity.allow_uncapped`), with its report and cleanup. It needs a Linux host (Kali) with about 9 GB for
Greenbone's images.

**Run** the steps of [lab/README.md, step 9](README.md#9-optional-openvas-greenbone)
in order: 9a to 9d bring Greenbone up with the overlays and set gvmd's
password (9b pulls with the upstream tags and freezes the feed on this host the
first time, then every Greenbone command uses `feed-pin.local.yaml`); 9e is the isolation gate (`--greenbone`, PASS only); 9f waits for
readiness; 9g shows the out-of-scope refusal and the refusal without
`allow_uncapped`; 9h runs `op06d preflight` and then
`lab/engagement-openvas.yaml`; 9i reads the report and runs `op06d postflight`, and
shows the host launcher's one command for 9e, 9h and 9i; 9j
tears Greenbone down. 9k, optional, runs the host launcher in engagement mode against a
stand-in: the product image and overlay, with the lab as the outside network.

**How to read it.** 9e ends with `RESULT: PASS`; 9f ends with
`READY - OpenVAS can scan`; 9g ends with `RESULT: PASS` and shows four scope
refusals and one `uncapped_not_authorized` refusal, with no GMP session opened;
9h's preflight ends with `result: PASS (exit 0)`, its `openvas` check READY and its
`egress` check showing no list held;
9h's plan shows the OpenVAS action `allowed; pre-approved by the engagement ...`,
the run asks only EXIT / RUN NOW, it completes with the OpenVAS action executed
(a `pre_approved` audit entry, no `approval` entry), the brief's
`egress check: PASS` and the action's in-scope egress check `PASS`, and its report and audit log
hold what 9i lists, including the scan
config's full name (`OP-06D active v2 <short hash>`) and id; 9i's postflight ends
with `result: PASS (exit 0)`, its `egress` check showing the list cleared. If the OpenVAS
action fails, the report's `openvas_not_run` entry and the `action_executed`
audit entry carry gvmd's answer. What OpenVAS should
find on DVWA: [PLANTED_VULNS.md, 3c](PLANTED_VULNS.md#3c-openvas-opt-in).

**What to do.** Anything else is a finding: keep the output, tear Greenbone
down, and do not scan with OpenVAS until it is understood. Never start the run
in 9h unless 9e printed PASS in this session.

## Step 14. Tear down

If Greenbone is up (Step 13b), take it down first, as in
[lab/README.md, 9j](README.md#9j-tear-down): the egress gateway is attached
to the lab network.

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml --profile mutillidae down
```

(`--profile mutillidae` also removes Mutillidae's containers when they run. Their
database image keeps its data in an anonymous volume, which `down` leaves: add `-v` to
remove it too. No other service uses a volume. Images stay cached.)
