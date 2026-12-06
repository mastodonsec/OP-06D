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
`Image op06d-lab-scanner:nmap-7.93-nuclei-3.11.1-templates-10.5.1 Built`. The build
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

The fixed planner runs, through the gate, an nmap service scan once per address and a
nuclei default-tag scan per host. The lab scope lists each target by name and by IP, so
each address gets one nmap scan, and nuclei scans the hostname: 4 actions.

First preview it. `op06d plan` shows every action the run will take and what the run
will decide for it, without scanning anything or writing any file:

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner op06d plan --engagement /captures/engagement.now.yaml
```

**Expected output** (your times differ):

```
preflight: rc-lab-2026-11, fixed planner; nothing is sent to the targets and nothing is written
window: open, closes in 3h59m (at 2026-12-02T06:33:54+00:00)
time left: 3h59m (14390s from now); every action must finish before the window end: one that would not fit when it starts is refused (window_too_short), and one still running at the end is stopped (deadline_reached)
intensity: max_rps=50 approve_ports_over=1000 name_and_ip=once destructive=false
dns: resolved as the run resolves them, once per name: juice-shop.lab -> 172.31.77.10; dvwa.lab -> 172.31.77.11
scope: juice-shop.lab and 172.31.77.10 resolve to the same address; nmap scans it once, nuclei scans juice-shop.lab (172.31.77.10 default vhost not scanned; set name_and_ip: both to include it)
scope: dvwa.lab and 172.31.77.11 resolve to the same address; nmap scans it once, nuclei scans dvwa.lab (172.31.77.11 default vhost not scanned; set name_and_ip: both to include it)
plan: 2 nmap + 2 nuclei
[1/4] nmap juice-shop.lab (172.31.77.10) profile=service risk=ACTIVE_RECON: allowed
[2/4] nuclei juice-shop.lab (172.31.77.10) defaults risk=ACTIVE_RECON: allowed
[3/4] nmap dvwa.lab (172.31.77.11) profile=service risk=ACTIVE_RECON: allowed
[4/4] nuclei dvwa.lab (172.31.77.11) defaults risk=ACTIVE_RECON: allowed
4 actions: 4 allowed, 0 need approval, 0 refused, 0 denied at the gate
op06d run decides each action again when it runs it, and also applies the rate cap and asks for the approvals listed.
```

Then run it, attached to your terminal (no `-T`), so it can ask you. Before any action
it prints which entries share an address, then the run brief: the same preview, built
from the addresses the run pinned, so its four actions are the ones the run takes, in
that order. It then asks EXIT / RUN NOW: type `run` and press Enter. Enter, anything
else, or no answer within 120 seconds is EXIT: nothing is scanned, the run is closed as
`exited`, and the command exits with status 3.

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec scanner op06d run --engagement /captures/engagement.now.yaml --out /captures/quickstart
```

**Expected output** (it takes a minute or two after `run`; your run id, times and
durations differ). The run prints its activity stream, one line per event, with the
brief and the prompt before the first action, then a summary:

```
05:02:07Z  run      21688add-9f8a-4e0f-a071-0826b048dcad engagement=rc-lab-2026-11 planner=fixed window-end=2026-12-02T09:02:06+00:00 max_rps=50
05:02:07Z  dns      juice-shop.lab pinned to 172.31.77.10
05:02:07Z  dns      dvwa.lab pinned to 172.31.77.11
05:02:07Z  scope    juice-shop.lab and 172.31.77.10 resolve to the same address; nmap scans it once, nuclei scans juice-shop.lab (172.31.77.10 default vhost not scanned; set name_and_ip: both to include it)
05:02:07Z  scope    dvwa.lab and 172.31.77.11 resolve to the same address; nmap scans it once, nuclei scans dvwa.lab (172.31.77.11 default vhost not scanned; set name_and_ip: both to include it)
05:02:07Z  plan     2 nmap + 2 nuclei
brief: rc-lab-2026-11, fixed planner; nothing has been sent to the targets yet
window: open, closes in 3h59m (at 2026-12-02T09:02:06+00:00)
time left: 3h59m (14393s from now); every action must finish before the window end: one that would not fit when it starts is refused (window_too_short), and one still running at the end is stopped (deadline_reached)
intensity: max_rps=50 approve_ports_over=1000 name_and_ip=once destructive=false
dns: resolved as the run resolves them, once per name: juice-shop.lab -> 172.31.77.10; dvwa.lab -> 172.31.77.11
scope: juice-shop.lab and 172.31.77.10 resolve to the same address; nmap scans it once, nuclei scans juice-shop.lab (172.31.77.10 default vhost not scanned; set name_and_ip: both to include it)
scope: dvwa.lab and 172.31.77.11 resolve to the same address; nmap scans it once, nuclei scans dvwa.lab (172.31.77.11 default vhost not scanned; set name_and_ip: both to include it)
plan: 2 nmap + 2 nuclei
[1/4] nmap juice-shop.lab (172.31.77.10) profile=service risk=ACTIVE_RECON: allowed
[2/4] nuclei juice-shop.lab (172.31.77.10) defaults risk=ACTIVE_RECON: allowed
[3/4] nmap dvwa.lab (172.31.77.11) profile=service risk=ACTIVE_RECON: allowed
[4/4] nuclei dvwa.lab (172.31.77.11) defaults risk=ACTIVE_RECON: allowed
4 actions: 4 allowed, 0 need approval, 0 refused, 0 denied at the gate
RUN NOW runs these actions in this order; each is decided again when it runs, with the rate cap, and the approvals listed are asked for.
EXIT / RUN NOW? Type run and press Enter to RUN NOW. Enter, any other answer, or no answer within 120s EXITs, and nothing is run. [EXIT]: run
05:02:10Z  brief    RUN NOW from prompt (answer: "run"): 4 action(s), plan sha256 d115ed4bfb9d
05:02:10Z  gate     [1/4] allowed nmap juice-shop.lab
05:02:10Z  start    [1/4] nmap juice-shop.lab (172.31.77.10) profile=service risk=ACTIVE_RECON
05:02:42Z  done     [1/4] nmap ok 32s findings: info=1
05:02:42Z  gate     [2/4] allowed nuclei juice-shop.lab
05:02:42Z  start    [2/4] nuclei juice-shop.lab (172.31.77.10) defaults risk=ACTIVE_RECON
05:02:53Z  done     [2/4] nuclei ok 11s findings: none
05:02:53Z  gate     [3/4] allowed nmap dvwa.lab
05:02:53Z  start    [3/4] nmap dvwa.lab (172.31.77.11) profile=service risk=ACTIVE_RECON
05:03:20Z  done     [3/4] nmap ok 26s findings: info=1
05:03:20Z  gate     [4/4] allowed nuclei dvwa.lab
05:03:20Z  start    [4/4] nuclei dvwa.lab (172.31.77.11) defaults risk=ACTIVE_RECON
05:04:09Z  done     [4/4] nuclei ok 49s findings: info=2
05:04:09Z  report   html /captures/quickstart/rc-lab-2026-11-21688add-9f8a-4e0f-a071-0826b048dcad.html
run_id: 21688add-9f8a-4e0f-a071-0826b048dcad
status: completed
actions: executed=4 denied=0 declined=0 tool_errors=0
findings by severity: info=3, low=1
report (html): /captures/quickstart/rc-lab-2026-11-21688add-9f8a-4e0f-a071-0826b048dcad.html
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
  1000 TCP ports with service detection, and nuclei's default tags, for each target),
  Findings, Assessment Activity (every action and the gate's decision) and Limitations
  & Notes. The lab gives 4 findings, 3 Info and 1 Low: an open-port finding for each
  target, with nmap's script output (such as the HTTP title) as lines on it, and two
  nuclei findings on `dvwa.lab`. The `dvwa.lab` port finding is the Low one, titled
  `Served over HTTP without TLS: Open 80/tcp - HTTP (Apache httpd 2.4.25)`: it serves
  content over HTTP and the host offers no HTTPS. The `juice-shop.lab` port finding,
  `Open 3000/tcp`, stays Info: nmap guessed `ppp` from the port number (shown as a
  `Possible:` line) and the run's nuclei action does not scan port 3000. Limitations & Notes includes a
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
