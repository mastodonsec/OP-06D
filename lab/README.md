# OP-06D lab quick start

The lab is a sealed Docker network with deliberately vulnerable targets and a scanner
built from the OP-06D image. You run OP-06D against it to see real scans, a real report
and a real audit log without touching anything you aren't allowed to test. What it is
for, and why it's built this way: [The lab](../README.md#the-lab) in the main README.

## Topology

```
  Docker network rc-lab_labnet   (internal: true, 172.31.77.0/24)
  +-----------------------------------------------------------------+
  |  scanner 172.31.77.20  ---->  juice-shop  172.31.77.10  :3000   |
  |  (OP-06D image,        ---->  dvwa        172.31.77.11  :80     |
  |   lab stage)           ---->  redirect    172.31.77.12  :80     |
  |                               (nginx redirector)                |
  +-----------------------------------------------------------------+
        X  no route out: not to the internet, your network or your host

  Opt-in, for --planner llm only: a model relay adds one path to exactly
  one upstream (Anthropic's API, or Ollama on your host).
```

What's planted in the targets, and what OP-06D is expected to find:
[PLANTED_VULNS.md](PLANTED_VULNS.md).

Run every command from the repository root. Blocks labelled "PowerShell 7 or bash / zsh"
work the same in either shell; "PowerShell 7" blocks are for PowerShell 7 (`pwsh`), and
"bash / zsh" blocks for bash or zsh on Linux, Kali and macOS.

## 1. Prerequisites

- Docker with Compose v2 (`docker compose`, with a space): Docker Desktop on Windows and
  macOS, Docker Engine plus the Compose plugin on Linux.
- git.
- [uv](https://github.com/astral-sh/uv), which runs the isolation check and the helper
  scripts.
- About 5 GB of free disk.
- On Linux, be in the `docker` group (or prefix every docker and
  `uv run python lab/...` command with `sudo`). Add yourself once:

  bash (Linux):

  ```bash
  sudo usermod -aG docker "$USER"
  ```

  Then reboot the VM or log out and back in; a terminal opened before that still fails
  with permission denied on `/var/run/docker.sock`. Membership of `docker` is
  equivalent to root on that machine.

Check the tools:

PowerShell 7 or bash / zsh:

```bash
docker compose version
git --version
uv --version
```

**Expected output:** a version line from each; `docker compose version` must print v2
or later. Current Docker Desktop prints v5.x, which meets that.

On Kali, install Docker and Compose, one command at a time:

bash (Kali):

```bash
sudo apt install -y docker.io docker-compose docker-buildx
```

bash (Kali):

```bash
sudo systemctl enable --now docker
```

bash (Kali):

```bash
docker compose version
```

If that does not print v2 or later, replace Kali's packages with Docker's own as
described in [Kali / Linux](hosts.md#kali--linux) in the lab's host setup,
then return to step 2 of this guide.

## 2. Get the code and build the lab

Building needs the internet (Docker Hub, GitHub, PyPI); the running lab never has it.

Clone the repository.

PowerShell 7 or bash / zsh:

```bash
git clone https://github.com/mastodonsec/OP-06D.git
```

Change into it; every later command runs from here.

PowerShell 7 or bash / zsh:

```bash
cd OP-06D
```

Build the scanner image.

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml build scanner
```

**Expected output:** the build ends with
`Image op06d-lab-scanner:nmap-7.93-httpx-1.13.1-ffuf-2.3.0-nuclei-3.11.1-templates-10.5.1 Built`. The build
checks the nuclei download and the template set against pinned SHA-256 sums; if a
checksum fails, stop.

## 3. Start it

Start the stack.

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml up -d
```

**Expected output:** each of the four containers reported as started.

List the services and their state.

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml ps --format "{{.Service}} {{.State}}"
```

**Expected output:**

```
dvwa running
juice-shop running
redirect running
scanner running
```

DVWA needs about a minute for its database before it answers.

## 4. Check the isolation

Nothing scans until this prints PASS.

PowerShell 7 or bash / zsh:

```bash
uv run python lab/check_isolation.py --with-internet-control
```

**Expected output:** it ends with

```
RESULT: PASS - lab isolation confirmed (host-side and from inside). You may proceed.
```

If it prints anything else, stop. `INCONCLUSIVE` usually means the stack is still
starting: wait and run it again. `FAIL ... REACHABLE` means the lab is not sealed: run
step 9 and don't scan. The runbook's
[Step 4](RUNBOOK.md#step-4-isolation-gate-blocking) explains every result.

## 5. Generate this session's engagement

`lab/engagement.yaml` scopes the run to the two lab targets. This writes a copy whose
window runs from five minutes ago to four hours from now, so the gate lets the scans
through.

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner python3 /lab/make_lab_engagement.py /captures/engagement.now.yaml
```

**Expected output** (your times):

```
wrote /captures/engagement.now.yaml (window 2026-11-20T02:25:04Z .. 2026-11-20T06:30:04Z; validated)
```

If a session outlasts the window, run it again.

## 6. Preview and run OP-06D

The fixed planner runs, through the gate, an nmap service scan once per address, an
httpx probe of the open TCP ports that scan found, an ffuf GET path discovery on the
HTTP(S) services httpx confirmed, and a nuclei default-tag scan per host. The lab scope
lists each target by name and by IP, so each address gets one nmap scan, one httpx
probe and one ffuf search, and nuclei scans the hostname: 8 actions.

First preview it. `op06d plan` shows every action the run will take and what the run
will decide for it, without scanning anything or writing any file:

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner op06d plan --engagement /captures/engagement.now.yaml
```

**Expected output** (your times differ):

```
preflight: rc-lab-2026-11, fixed planner; nothing is sent to the targets and nothing is written
window: open, closes in 3h59m (at 2026-12-13T11:15:23+00:00)
time left: 3h59m (14395s from now); every action must finish before the window end: one that would not fit when it starts is refused (window_too_short), and one still running at the end is stopped (deadline_reached)
intensity: max_rps=50 approve_ports_over=1000 name_and_ip=once destructive=false
dns: resolved as the run resolves them, once per name: juice-shop.lab -> 172.31.77.10; dvwa.lab -> 172.31.77.11
scope: juice-shop.lab and 172.31.77.10 resolve to the same address; nmap scans it once, httpx scans it once, ffuf scans it once, nuclei scans juice-shop.lab (172.31.77.10 default vhost not scanned; set name_and_ip: both to include it)
scope: dvwa.lab and 172.31.77.11 resolve to the same address; nmap scans it once, httpx scans it once, ffuf scans it once, nuclei scans dvwa.lab (172.31.77.11 default vhost not scanned; set name_and_ip: both to include it)
plan: 2 nmap + 2 httpx + 2 ffuf + 2 nuclei
[1/8] nmap juice-shop.lab (172.31.77.10) profile=service risk=ACTIVE_RECON: allowed
[2/8] httpx juice-shop.lab (172.31.77.10) probe the open TCP ports nmap found for this address in this run risk=ACTIVE_RECON: allowed
[3/8] ffuf juice-shop.lab (172.31.77.10) discover GET paths on the HTTP(S) services httpx confirmed for this address in this run, wordlist SecLists web paths (7411 entries) risk=ACTIVE_RECON: allowed
[4/8] nuclei juice-shop.lab (172.31.77.10) defaults risk=ACTIVE_RECON: allowed
[5/8] nmap dvwa.lab (172.31.77.11) profile=service risk=ACTIVE_RECON: allowed
[6/8] httpx dvwa.lab (172.31.77.11) probe the open TCP ports nmap found for this address in this run risk=ACTIVE_RECON: allowed
[7/8] ffuf dvwa.lab (172.31.77.11) discover GET paths on the HTTP(S) services httpx confirmed for this address in this run, wordlist SecLists web paths (7411 entries) risk=ACTIVE_RECON: allowed
[8/8] nuclei dvwa.lab (172.31.77.11) defaults risk=ACTIVE_RECON: allowed
8 actions: 8 allowed, 0 need approval, 0 refused, 0 denied at the gate
op06d run decides each action again when it runs it, and also applies the rate cap and asks for the approvals listed.
```

Then run it, attached to your terminal (no `-T`), so it can ask you. Before any action
it prints which entries share an address, then the run brief: the same preview, built
from the addresses the run pinned, so its eight actions are the ones the run takes, in
that order. It then asks EXIT / RUN NOW: type `run` and press Enter. Enter, anything
else, or no answer within 120 seconds is EXIT: nothing is scanned, the run is closed as
`exited`, and the command exits with status 3.

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec scanner op06d run --engagement /captures/engagement.now.yaml --out /captures/quickstart
```

**Expected output** (it takes about seven minutes after `run`, five of them ffuf's; your run id, times and
durations differ). The run prints its activity stream, one line per event, with the
brief and the prompt before the first action, then a summary:

```
07:15:25Z  run      bd51af29-941a-41d9-b826-0abf4c4e99c8 engagement=rc-lab-2026-11 planner=fixed window-end=2026-12-13T11:15:23+00:00 max_rps=50
07:15:25Z  dns      juice-shop.lab pinned to 172.31.77.10
07:15:25Z  dns      dvwa.lab pinned to 172.31.77.11
07:15:25Z  scope    juice-shop.lab and 172.31.77.10 resolve to the same address; nmap scans it once, httpx scans it once, ffuf scans it once, nuclei scans juice-shop.lab (172.31.77.10 default vhost not scanned; set name_and_ip: both to include it)
07:15:25Z  scope    dvwa.lab and 172.31.77.11 resolve to the same address; nmap scans it once, httpx scans it once, ffuf scans it once, nuclei scans dvwa.lab (172.31.77.11 default vhost not scanned; set name_and_ip: both to include it)
07:15:25Z  plan     2 nmap + 2 httpx + 2 ffuf + 2 nuclei
brief: rc-lab-2026-11, fixed planner; nothing has been sent to the targets yet
window: open, closes in 3h59m (at 2026-12-13T11:15:23+00:00)
time left: 3h59m (14394s from now); every action must finish before the window end: one that would not fit when it starts is refused (window_too_short), and one still running at the end is stopped (deadline_reached)
intensity: max_rps=50 approve_ports_over=1000 name_and_ip=once destructive=false
dns: resolved as the run resolves them, once per name: juice-shop.lab -> 172.31.77.10; dvwa.lab -> 172.31.77.11
scope: juice-shop.lab and 172.31.77.10 resolve to the same address; nmap scans it once, httpx scans it once, ffuf scans it once, nuclei scans juice-shop.lab (172.31.77.10 default vhost not scanned; set name_and_ip: both to include it)
scope: dvwa.lab and 172.31.77.11 resolve to the same address; nmap scans it once, httpx scans it once, ffuf scans it once, nuclei scans dvwa.lab (172.31.77.11 default vhost not scanned; set name_and_ip: both to include it)
plan: 2 nmap + 2 httpx + 2 ffuf + 2 nuclei
[1/8] nmap juice-shop.lab (172.31.77.10) profile=service risk=ACTIVE_RECON: allowed
[2/8] httpx juice-shop.lab (172.31.77.10) probe the open TCP ports nmap found for this address in this run risk=ACTIVE_RECON: allowed
[3/8] ffuf juice-shop.lab (172.31.77.10) discover GET paths on the HTTP(S) services httpx confirmed for this address in this run, wordlist SecLists web paths (7411 entries) risk=ACTIVE_RECON: allowed
[4/8] nuclei juice-shop.lab (172.31.77.10) defaults risk=ACTIVE_RECON: allowed
[5/8] nmap dvwa.lab (172.31.77.11) profile=service risk=ACTIVE_RECON: allowed
[6/8] httpx dvwa.lab (172.31.77.11) probe the open TCP ports nmap found for this address in this run risk=ACTIVE_RECON: allowed
[7/8] ffuf dvwa.lab (172.31.77.11) discover GET paths on the HTTP(S) services httpx confirmed for this address in this run, wordlist SecLists web paths (7411 entries) risk=ACTIVE_RECON: allowed
[8/8] nuclei dvwa.lab (172.31.77.11) defaults risk=ACTIVE_RECON: allowed
8 actions: 8 allowed, 0 need approval, 0 refused, 0 denied at the gate
RUN NOW runs these actions in this order; each is decided again when it runs, with the rate cap, and the approvals listed are asked for.
EXIT / RUN NOW? Type run and press Enter to RUN NOW. Enter, any other answer, or no answer within 120s EXITs, and nothing is run. [EXIT]: run
07:15:28Z  brief    RUN NOW from prompt (answer: "run"): 8 action(s), plan sha256 163be2ea6e26
07:15:25Z  gate     [1/8] allowed nmap juice-shop.lab
07:15:25Z  start    [1/8] nmap juice-shop.lab (172.31.77.10) profile=service risk=ACTIVE_RECON
07:15:57Z  done     [1/8] nmap ok 32s findings: info=1
07:15:57Z  gate     [2/8] allowed httpx juice-shop.lab
07:15:57Z  start    [2/8] httpx juice-shop.lab (172.31.77.10) open_tcp_ports=3000 risk=ACTIVE_RECON
07:15:58Z  done     [2/8] httpx ok 1s findings: info=1
07:15:58Z  gate     [3/8] allowed ffuf juice-shop.lab
07:15:58Z  start    [3/8] ffuf juice-shop.lab (172.31.77.10) http_services=http://172.31.77.10:3000 risk=ACTIVE_RECON
07:16:58Z  running  [3/8] ffuf still running (1m)
07:17:58Z  running  [3/8] ffuf still running (2m)
07:18:26Z  done     [3/8] ffuf ok 2m29s findings: medium=1, low=3, info=13
07:18:26Z  gate     [4/8] allowed nuclei juice-shop.lab
07:18:26Z  start    [4/8] nuclei juice-shop.lab (172.31.77.10) defaults risk=ACTIVE_RECON
07:18:32Z  done     [4/8] nuclei ok 5s findings: none
07:18:32Z  gate     [5/8] allowed nmap dvwa.lab
07:18:32Z  start    [5/8] nmap dvwa.lab (172.31.77.11) profile=service risk=ACTIVE_RECON
07:18:58Z  done     [5/8] nmap ok 27s findings: info=1
07:18:58Z  gate     [6/8] allowed httpx dvwa.lab
07:18:58Z  start    [6/8] httpx dvwa.lab (172.31.77.11) open_tcp_ports=80 risk=ACTIVE_RECON
07:18:59Z  done     [6/8] httpx ok 1s findings: info=1
07:18:59Z  gate     [7/8] allowed ffuf dvwa.lab
07:18:59Z  start    [7/8] ffuf dvwa.lab (172.31.77.11) http_services=http://172.31.77.11:80 risk=ACTIVE_RECON
07:19:59Z  running  [7/8] ffuf still running (1m)
07:20:59Z  running  [7/8] ffuf still running (2m)
07:21:28Z  done     [7/8] ffuf ok 2m28s findings: info=15
07:21:28Z  gate     [8/8] allowed nuclei dvwa.lab
07:21:28Z  start    [8/8] nuclei dvwa.lab (172.31.77.11) defaults risk=ACTIVE_RECON
07:22:16Z  done     [8/8] nuclei ok 48s findings: info=2
07:22:17Z  report   html /captures/quickstart/rc-lab-2026-11-bd51af29-941a-41d9-b826-0abf4c4e99c8.html
run_id: bd51af29-941a-41d9-b826-0abf4c4e99c8
status: completed
actions: executed=8 denied=0 declined=0 tool_errors=0
findings by severity: info=32, low=4, medium=2
report (html): /captures/quickstart/rc-lab-2026-11-bd51af29-941a-41d9-b826-0abf4c4e99c8.html
evidence store: /captures/quickstart/evidence.db
audit log:      /captures/quickstart/audit/rc-lab-2026-11.audit.jsonl
```

From a script, or with `exec -T` (no terminal), add `--run-now`: it answers RUN NOW in
advance and the brief is still printed. Without it, an `exec -T` run prints the brief,
`nothing was run: EXIT / RUN NOW needs a terminal on stdin and stdout; add --run-now to run unattended`,
and exits with status 3.

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner op06d run --engagement /captures/engagement.now.yaml --out /captures/quickstart --run-now
```

## 7. Read the report and the audit log

`/captures` in the scanner is `lab/captures/` on your machine, so the run's files are in
`lab/captures/quickstart/`:

- `rc-lab-2026-11-<run id>.html`: the report. Open it in a browser. Read the Scope and
  Methodology sections, then Assessment coverage (what each action assessed: the top
  1000 TCP ports with service detection, the open ports httpx probed, the web services
  ffuf searched with its wordlist's files, commits, SHA-256s and entry counts, and
  nuclei's default tags, for each target), Findings, Assessment Activity (every action
  and the gate's decision) and Limitations & Notes. The lab gives 38 findings, 32 Info,
  4 Low and 2 Medium: an open-port finding for each target, with nmap's script output
  (such as the HTTP title) as lines on it, an httpx finding for each web port (`HTTP 200
  on 3000/tcp - OWASP Juice Shop`; `HTTP 302 on 80/tcp`, with `Server: Apache/2.4.25
  (Debian)`, its technologies and the redirect to `login.php`, not followed), 32 ffuf
  web paths (17 on `juice-shop.lab`, 15 on `dvwa.lab`), and two nuclei findings on
  `dvwa.lab`. Four Juice Shop paths are raised by ffuf's path rules: `Web path
  /metrics (HTTP 200)` is Medium (`exposed-metrics-endpoint`), and `Web path /ftp (HTTP
  200)`, `Web path /api-docs (HTTP 301)` and `Web path /api-docs/v1/openapi.json (HTTP
  200)` are Low (`exposed-file-share-directory`, `exposed-api-docs`); the other paths
  are Info. Assessment coverage's Not performed list does not name web content and
  directory discovery, since ffuf ran. The two port findings are rated as web services served over HTTP
  without TLS, and neither host offers HTTPS. The `juice-shop.lab` one is Medium,
  `Served over HTTP without TLS: Open 3000/tcp`: nmap guessed `ppp` from the port
  number (shown as a `Possible:` line), httpx got the Juice Shop page there (`HTTP:
  identified as HTTP by httpx; nmap's service guess differs`), and a port other than
  80 is Medium. The `dvwa.lab` one is Low,
  `Served over HTTP without TLS: Open 80/tcp - HTTP (Apache httpd 2.4.25)`. The audit
  log's `action_executed` entries for httpx record the ports it was given
  (`open_tcp_ports=3000`, `open_tcp_ports=80`), and those for ffuf the services it was
  given (`http_services=http://172.31.77.10:3000`, `http_services=http://172.31.77.11:80`)
  and the wordlist (`wordlist_entries=7411 wordlist_files=...`). Limitations & Notes includes a
  `nuclei_known_false_positive` note for `waf-detect` matching `apachegeneric` on
  `dvwa.lab`: that match is a known false positive, so it is not a finding. It includes a
  `redirect_not_followed` note for `http://172.31.77.11:80/`, which answers with a
  redirect to `login.php`: checks that read the base URL's response saw only the
  redirect. It also includes a `nuclei_default_vhost_not_scanned` note for each of the
  two addresses.
- `audit/rc-lab-2026-11.audit.jsonl`: the audit log, one JSON entry per line. Look for
  `gate_decision` entries (each with `allowed` and a `reason`), the `action_executed`
  entry that follows each allowed one, the `dns_pinned` entries for the two
  hostnames, and the `address_group` entry for each target listed by name and by IP.
- `evidence.db`: the evidence store the report is rendered from.

On Linux, the files the scanner writes under `lab/captures/` are owned by root. Take
ownership of the run's files before opening or deleting them:

bash (Linux):

```bash
sudo chown -R "$USER" lab/captures/quickstart
```

Docker Desktop on Windows and macOS needs nothing.

Check that the audit log's hash chain is intact:

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner python3 -c "from op06d.audit import verify_log; print('audit entries verified:', verify_log('/captures/quickstart/audit/rc-lab-2026-11.audit.jsonl'))"
```

**Expected output:** `audit entries verified: <n>` with the number of entries in the
log; an altered or truncated log raises an error instead.

`lab/captures/quickstart/` is git-ignored. A later run with the same `--out` adds to
the same evidence store and audit log.

## 8. Optional: the LLM planner

To let a model plan the actions, the model relay overlay opens one path to one upstream.
This uses Ollama running on your host; its setup per platform is in
[model-relay.md](model-relay.md).

Start from a torn-down lab: if the lab from steps 3 to 7 is still up, run step 9 first.
The relay brings up its own copy of the lab.

Build the overlay images (internet needed).

PowerShell 7 or bash / zsh:

```bash
uv run python lab/model_relay.py build local
```

**Expected output:** it ends with `built the overlay images (local)`. Anything else:
stop and fix the build before going on.

Start the lab with the relay.

PowerShell 7 or bash / zsh:

```bash
uv run python lab/model_relay.py up local
```

**Expected output:** it ends with `local relay up and lab targets ready`, followed by the
engagement it allows and the next command. `up` waits up to three minutes for both
targets to answer. If it prints `failed: ...` instead, run `down` (below) and start
again.

`up` asks Docker what is running and starts nothing over a running lab. If the lab from
steps 3 to 7 is still up, it prints this and exits; run step 9, then `up` again:

```
refused: the base lab is already running (dvwa, juice-shop, redirect, scanner). The relay starts its own copy of the lab: tear the base lab down first with `docker compose -f lab/docker-compose.yml down`, then run `up` again
```

Check the isolation with the relay up. This can take several minutes.

PowerShell 7 or bash / zsh:

```bash
uv run python lab/model_relay.py check local
```

**Expected output:** it ends with
`RESULT: PASS - isolation confirmed with the relay up`. Don't go on to `run local`
unless it does; on `FAIL` or `INCONCLUSIVE`, run `down`.

Run OP-06D with the LLM planner. Pull the planner's model in Ollama first.

PowerShell 7 or bash / zsh:

```bash
uv run python lab/model_relay.py run local
```

**Expected output:** it ends with `ACCEPTANCE: PASS - report <path to the report>`.
`run` re-checks the isolation first, then runs OP-06D with `--planner llm` and verifies
the report; its files land in `lab/captures/_relay_ephemeral/local/run/`. On
`ACCEPTANCE: FAIL` it lists what failed.

Remove the relay and the lab.

PowerShell 7 or bash / zsh:

```bash
uv run python lab/model_relay.py down
```

**Expected output:** each container and network reported as removed. Run step 3 and
step 4 again before any run without the relay.

The hosted (Anthropic) mode, the API key handling and what `check` proves:
[Model relay](model-relay.md).

## 9. Tear down

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml down
```

**Expected output:** each container and the `rc-lab_labnet` network reported as
removed. The images stay cached for the next session.

The full validation procedure is [RUNBOOK.md](RUNBOOK.md), including
[Automated runs](RUNBOOK.md#automated-runs).
