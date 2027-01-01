# OP-06D lab quick start

The lab is a sealed Docker network with deliberately vulnerable targets and a scanner
built from the OP-06D image. You run OP-06D against it to see real scans, a real report
and a real audit log without touching anything you aren't allowed to test.

## What the lab is for

The lab is optional: OP-06D runs against any authorized target without it. It's a sealed
Docker network with deliberately vulnerable targets (DVWA, VAmPI, OWASP Juice Shop, a small nginx
redirect service, a small nginx name-based site and, when you start it, OWASP
Mutillidae II) and a scanner built from the OP-06D image itself (the
`Dockerfile`'s `lab` stage: the same image plus test tools), so it runs the same pinned
nmap, httpx, ffuf, nuclei and templates. Nothing in the lab can reach the internet, your network or
your host, and an isolation check proves that before anything scans. The one exception
is opt-in: for LLM planner runs, a model relay opens a single path, to Anthropic's API
or to Ollama on your host, and has its own isolation check.

It has two jobs:

1. **A practice range:** learn how OP-06D works and what its output, report and audit
   log look like, against targets you're allowed to break.
2. **The project's reference environment:** changes are validated here against known,
   planted vulnerabilities ([PLANTED_VULNS.md](PLANTED_VULNS.md)), so results
   are repeatable. It's also where planner models are compared.

Run it once after installing, before your first authorized engagement, to confirm your
setup works and to see real output. This quick start is the place to begin; its optional
[OpenVAS walkthrough](#9-optional-openvas-greenbone) attaches Greenbone's scanner to the
lab and scans DVWA through the gate. The [lab runbook](RUNBOOK.md) is the step-by-step
procedure for proving a setup, and the [operator runbook](../docs/operator-runbook.md) is
the procedure for a live engagement.

## Topology

```
  Docker network rc-lab_labnet   (internal: true, 172.31.77.0/24)
  +-----------------------------------------------------------------+
  |  scanner 172.31.77.20  ---->  juice-shop  172.31.77.10  :3000   |
  |  (OP-06D image,        ---->  dvwa        172.31.77.11  :80     |
  |   lab stage)           ---->  redirect    172.31.77.12  :80     |
  |                               (nginx redirector)                |
  |                        ---->  vhost       172.31.77.13  :80     |
  |                               (nginx name-based sites)          |
  |                        ---->  vampi       172.31.77.14  :5000   |
  +-----------------------------------------------------------------+
        X  no route out: not to the internet, your network or your host

  Opt-in, Mutillidae (step 14): mutillidae 172.31.77.15 :80 and :443, and its
  database mutillidae-db 172.31.77.16, on labnet like the other targets.

  Opt-in, for --planner llm only: a model relay adds one path to exactly
  one upstream (Anthropic's API, or Ollama on your host).

  Opt-in, for OpenVAS (step 9): the OP-06D egress gateway joins labnet at
  172.31.77.30, the only way out of Greenbone's ospd-openvas; the scanner
  reaches gvmd and the gateway only through their sockets.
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

**Expected output:** each of the six containers reported as started.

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
vampi running
vhost running
```

DVWA needs about a minute for its database before it answers. Mutillidae is optional
and does not start here (step 14).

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
step 15 and don't scan. The runbook's
[Step 4](RUNBOOK.md#step-4-isolation-gate-blocking) explains every result.

## 5. Generate this session's engagement

`lab/engagement.yaml` scopes the run to two lab targets, DVWA and VAmPI. This writes a
copy whose window runs from five minutes ago to four hours from now, so the gate lets
the scans through.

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
HTTP(S) services httpx confirmed, and a nuclei default-tag scan of the same services, the last three once per
listed host name. The lab scope lists each target by name and by IP, so each address gets
one nmap scan, and httpx, ffuf and nuclei each scan the hostname: 8 actions.

First preview it. `op06d plan` shows every action the run will take and what the run
will decide for it, without scanning anything or writing any file:

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner op06d plan --engagement /captures/engagement.now.yaml
```

**Expected output** (your times differ):

```
preflight: rc-lab-2026-11, fixed planner; nothing is sent to the targets and nothing is written
window: open, closes in 3h59m (at 2026-12-23T03:43:44+00:00)
time left: 3h59m (14394s from now); every action must finish before the window end: one that would not fit when it starts is refused (window_too_short), and one still running at the end is stopped (deadline_reached)
intensity: max_rps=50 approve_ports_over=1000 name_and_ip=once destructive=false
dns: resolved as the run resolves them, once per name: dvwa.lab -> 172.31.77.11; vampi.lab -> 172.31.77.14
scope: dvwa.lab and 172.31.77.11 resolve to the same address; nmap scans it once; httpx, ffuf and nuclei each scan dvwa.lab (172.31.77.11 default vhost not scanned; set name_and_ip: both to include it)
scope: vampi.lab and 172.31.77.14 resolve to the same address; nmap scans it once; httpx, ffuf and nuclei each scan vampi.lab (172.31.77.14 default vhost not scanned; set name_and_ip: both to include it)
plan: 2 nmap + 2 httpx + 2 ffuf + 2 nuclei
[1/8] nmap dvwa.lab (172.31.77.11) profile=service risk=ACTIVE_RECON: allowed
[2/8] httpx dvwa.lab (172.31.77.11) probe the open TCP ports nmap found for this address in this run risk=ACTIVE_RECON: allowed
[3/8] ffuf dvwa.lab (172.31.77.11) discover GET paths on the HTTP(S) services httpx confirmed for this target in this run, wordlist SecLists web paths (7411 entries) risk=ACTIVE_RECON: allowed
[4/8] nuclei dvwa.lab (172.31.77.11) template checks on the HTTP(S) services httpx confirmed for this target in this run, or on ports 80 and 443 when there are none risk=ACTIVE_RECON: allowed
[5/8] nmap vampi.lab (172.31.77.14) profile=service risk=ACTIVE_RECON: allowed
[6/8] httpx vampi.lab (172.31.77.14) probe the open TCP ports nmap found for this address in this run risk=ACTIVE_RECON: allowed
[7/8] ffuf vampi.lab (172.31.77.14) discover GET paths on the HTTP(S) services httpx confirmed for this target in this run, wordlist SecLists web paths (7411 entries) risk=ACTIVE_RECON: allowed
[8/8] nuclei vampi.lab (172.31.77.14) template checks on the HTTP(S) services httpx confirmed for this target in this run, or on ports 80 and 443 when there are none risk=ACTIVE_RECON: allowed
8 actions: 8 allowed, 0 need approval, 0 refused, 0 denied at the gate
op06d run decides each action again when it runs it, and also applies the rate cap and asks for the approvals listed.
```

Then run the launch checks before the run. `op06d preflight` checks the engagement
file and its window, the output folder (writable, its writer lock free, its audit log
verifying) and the plan, the same preview as above with its SHA-256, and stops at the
first check that is not PASS. It scans nothing; it saves its record under
`lab/captures/quickstart/launch/`:

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner op06d preflight --engagement /captures/engagement.now.yaml --out /captures/quickstart
```

**Expected output:** the five checks, `[3/5] openvas: not applicable` and
`[4/5] egress: not applicable` among them, the plan's eight actions `allowed`, a
`plan sha256:` line, and `result: PASS (exit 0)`. Anything else stops at that check,
with `next:` lines saying what to do: fix it before the run.

Then run it, attached to your terminal (no `-T`), so it can ask you. Before any action
it prints which entries share an address, then the run brief: the same preview, built
from the addresses the run pinned, so its eight actions are the ones the run takes, in
that order. It then asks EXIT / RUN NOW: type `run` and press Enter. `exit`, Enter,
or no answer within 120 seconds is EXIT: nothing is scanned, the run is closed as
`exited`, and the command exits with status 3. Any other answer is asked again, and
anything typed before the question appeared is discarded.

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec scanner op06d run --engagement /captures/engagement.now.yaml --out /captures/quickstart
```

**Expected output** (it takes about nine minutes after `run`, five of them ffuf's; your run id, times and
durations differ). The run prints its activity stream, one line per event, with the
brief and the prompt before the first action, then a summary:

```
23:43:58Z  run      19e0b40c-6e47-405f-b007-997017c6a2d3 engagement=rc-lab-2026-11 planner=fixed window-end=2026-12-23T03:43:44+00:00 max_rps=50
23:43:58Z  dns      dvwa.lab pinned to 172.31.77.11
23:43:58Z  dns      vampi.lab pinned to 172.31.77.14
23:43:58Z  scope    dvwa.lab and 172.31.77.11 resolve to the same address; nmap scans it once; httpx, ffuf and nuclei each scan dvwa.lab (172.31.77.11 default vhost not scanned; set name_and_ip: both to include it)
23:43:58Z  scope    vampi.lab and 172.31.77.14 resolve to the same address; nmap scans it once; httpx, ffuf and nuclei each scan vampi.lab (172.31.77.14 default vhost not scanned; set name_and_ip: both to include it)
23:43:58Z  plan     2 nmap + 2 httpx + 2 ffuf + 2 nuclei
brief: rc-lab-2026-11, fixed planner; nothing has been sent to the targets yet
window: open, closes in 3h59m (at 2026-12-23T03:43:44+00:00)
time left: 3h59m (14382s from now); every action must finish before the window end: one that would not fit when it starts is refused (window_too_short), and one still running at the end is stopped (deadline_reached)
intensity: max_rps=50 approve_ports_over=1000 name_and_ip=once destructive=false
dns: resolved as the run resolves them, once per name: dvwa.lab -> 172.31.77.11; vampi.lab -> 172.31.77.14
scope: dvwa.lab and 172.31.77.11 resolve to the same address; nmap scans it once; httpx, ffuf and nuclei each scan dvwa.lab (172.31.77.11 default vhost not scanned; set name_and_ip: both to include it)
scope: vampi.lab and 172.31.77.14 resolve to the same address; nmap scans it once; httpx, ffuf and nuclei each scan vampi.lab (172.31.77.14 default vhost not scanned; set name_and_ip: both to include it)
plan: 2 nmap + 2 httpx + 2 ffuf + 2 nuclei
[1/8] nmap dvwa.lab (172.31.77.11) profile=service risk=ACTIVE_RECON: allowed
[2/8] httpx dvwa.lab (172.31.77.11) probe the open TCP ports nmap found for this address in this run risk=ACTIVE_RECON: allowed
[3/8] ffuf dvwa.lab (172.31.77.11) discover GET paths on the HTTP(S) services httpx confirmed for this target in this run, wordlist SecLists web paths (7411 entries) risk=ACTIVE_RECON: allowed
[4/8] nuclei dvwa.lab (172.31.77.11) template checks on the HTTP(S) services httpx confirmed for this target in this run, or on ports 80 and 443 when there are none risk=ACTIVE_RECON: allowed
[5/8] nmap vampi.lab (172.31.77.14) profile=service risk=ACTIVE_RECON: allowed
[6/8] httpx vampi.lab (172.31.77.14) probe the open TCP ports nmap found for this address in this run risk=ACTIVE_RECON: allowed
[7/8] ffuf vampi.lab (172.31.77.14) discover GET paths on the HTTP(S) services httpx confirmed for this target in this run, wordlist SecLists web paths (7411 entries) risk=ACTIVE_RECON: allowed
[8/8] nuclei vampi.lab (172.31.77.14) template checks on the HTTP(S) services httpx confirmed for this target in this run, or on ports 80 and 443 when there are none risk=ACTIVE_RECON: allowed
8 actions: 8 allowed, 0 need approval, 0 refused, 0 denied at the gate
RUN NOW runs these actions in this order; each is decided again when it runs, with the rate cap, and the approvals listed are asked for.
EXIT / RUN NOW? Type run and press Enter to RUN NOW. exit, Enter, or no answer within 120s EXITs, and nothing is run. [EXIT]: run
23:44:01Z  brief    RUN NOW from prompt (answer: "run"): 8 action(s), plan sha256 13d6bd65b9b1
23:44:01Z  gate     [1/8] allowed nmap dvwa.lab
23:44:01Z  start    [1/8] nmap dvwa.lab (172.31.77.11) profile=service risk=ACTIVE_RECON
23:44:28Z  done     [1/8] nmap ok 27s findings: info=1
23:44:28Z  gate     [2/8] allowed httpx dvwa.lab
23:44:28Z  start    [2/8] httpx dvwa.lab (172.31.77.11) open_tcp_ports=80 risk=ACTIVE_RECON
23:44:29Z  done     [2/8] httpx ok 1s findings: info=1
23:44:29Z  gate     [3/8] allowed ffuf dvwa.lab
23:44:29Z  start    [3/8] ffuf dvwa.lab (172.31.77.11) http_services=http://172.31.77.11:80 risk=ACTIVE_RECON
23:45:29Z  running  [3/8] ffuf still running (1m)
23:46:29Z  running  [3/8] ffuf still running (2m)
23:46:57Z  done     [3/8] ffuf ok 2m28s findings: info=15
23:46:57Z  gate     [4/8] allowed nuclei dvwa.lab
23:46:57Z  start    [4/8] nuclei dvwa.lab (172.31.77.11) http_services=http://172.31.77.11:80 risk=ACTIVE_RECON
23:47:46Z  done     [4/8] nuclei ok 49s findings: info=2
23:47:46Z  gate     [5/8] allowed nmap vampi.lab
23:47:46Z  start    [5/8] nmap vampi.lab (172.31.77.14) profile=service risk=ACTIVE_RECON
23:48:46Z  running  [5/8] nmap still running (1m)
23:49:38Z  done     [5/8] nmap ok 1m52s findings: info=1
23:49:38Z  gate     [6/8] allowed httpx vampi.lab
23:49:38Z  start    [6/8] httpx vampi.lab (172.31.77.14) open_tcp_ports=5000 risk=ACTIVE_RECON
23:49:39Z  done     [6/8] httpx ok 1s findings: info=1
23:49:39Z  gate     [7/8] allowed ffuf vampi.lab
23:49:39Z  start    [7/8] ffuf vampi.lab (172.31.77.14) http_services=http://172.31.77.14:5000 risk=ACTIVE_RECON
23:50:39Z  running  [7/8] ffuf still running (1m)
23:51:39Z  running  [7/8] ffuf still running (2m)
23:52:07Z  done     [7/8] ffuf ok 2m28s findings: low=1, info=2
23:52:07Z  gate     [8/8] allowed nuclei vampi.lab
23:52:07Z  start    [8/8] nuclei vampi.lab (172.31.77.14) http_services=http://172.31.77.14:5000 risk=ACTIVE_RECON
23:52:57Z  done     [8/8] nuclei ok 50s findings: info=3
23:52:57Z  audit    finding_adjusted Open 80/tcp - HTTP (Apache httpd 2.4.25) (592f78c5fe8e31a4): info -> low, category service -> misconfiguration by cleartext-http-content-port-80
23:52:57Z  audit    finding_adjusted Open 5000/tcp (16eef62fc040a6c3): info -> medium, category open_port -> misconfiguration by cleartext-http-content
23:52:57Z  merge    27 findings from the tools, reported as 26 (1 merged finding(s), finding_merge.json version 3)
23:52:57Z  report   html /captures/quickstart/rc-lab-2026-11-19e0b40c-6e47-405f-b007-997017c6a2d3.html
run_id: 19e0b40c-6e47-405f-b007-997017c6a2d3
status: completed
actions: executed=8 denied=0 declined=0 tool_errors=0
findings by severity: info=23, low=2, medium=1
report (html): /captures/quickstart/rc-lab-2026-11-19e0b40c-6e47-405f-b007-997017c6a2d3.html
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

### With the host launcher

The [host launcher](../docs/operator-runbook.md#the-host-launcher-check) runs step 4's
isolation check, `op06d preflight`, the run and `op06d postflight` in one sequence. In the
lab it runs from the repository root with `--lab`: op06d runs in the lab's scanner, and
the engagement file and the output folder must be under `lab/captures`. Save the launcher
from the scanner.

bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner op06d launcher > lab/captures/op06d_launcher.py
```

PowerShell 7:

```powershell
cmd /c "docker compose -f lab/docker-compose.yml exec -T scanner op06d launcher > lab/captures/op06d_launcher.py"
```

Create an output folder of its own:

PowerShell 7 or bash / zsh:

```bash
mkdir lab/captures/launcher
```

Run the sequence:

PowerShell 7 or bash / zsh:

```bash
uv run python lab/captures/op06d_launcher.py all --lab --engagement lab/captures/engagement.now.yaml --out lab/captures/launcher
```

**Expected output:** `[3/4] isolation` PASS with the isolation check's own lines,
`[4/4] preflight` PASS, the run brief with its EXIT / RUN NOW prompt, and after the run
`op06d postflight: PASS` and `result: PASS (exit 0)`. When the isolation check is not
PASS, the sequence stops there and nothing scans.

## 7. Read the report and the audit log

`/captures` in the scanner is `lab/captures/` on your machine, so the run's files are in
`lab/captures/quickstart/`:

- `rc-lab-2026-11-<run id>.html`: the report. Open it in a browser. Read the Scope and
  Methodology sections, then Assessment coverage (what each action assessed: the top
  1000 TCP ports with service detection, the open ports httpx probed, the web services
  ffuf searched with its wordlist's files, commits, SHA-256s and entry counts, and
  nuclei's default tags, for each target), Findings, Assessment Activity (every action
  and the gate's decision) and Limitations & Notes. The tools report 27 findings and the
  report shows 26, 23 Info, 2 Low and 1 Medium:
  - an open-port finding for each target, with nmap's script output (such as the HTTP
    title) as lines on it;
  - an httpx finding for each web port: `HTTP 302 on 80/tcp`, with `Server:
    Apache/2.4.25 (Debian)`, its technologies and the redirect to `login.php`, not
    followed; and `HTTP 200 on 5000/tcp` for VAmPI;
  - 18 ffuf web paths, 15 on `dvwa.lab` and 3 on `vampi.lab`. `Web path /openapi.json
    (HTTP 200)` on VAmPI is Low (`exposed-api-docs`, one of ffuf's path rules); its
    `/console` (200) and `/me` (401) and DVWA's paths are Info;
  - one merged `PHP detected` finding on `dvwa.lab` that lists nuclei's two PHP findings
    and cites httpx;
  - three Info nuclei findings on `vampi.lab`: `OpenAPI - Detect`, `Wappalyzer Technology
    Detection: python` and the Werkzeug debugger console.

  Assessment coverage's Not performed list does not name web content and directory
  discovery, since ffuf ran. The two port findings are rated as web services served over
  HTTP without TLS, and neither host offers HTTPS. The `vampi.lab` one is Medium, `Served
  over HTTP without TLS: Open 5000/tcp`: nmap guessed `upnp` from the port number (shown
  as a `Possible:` line), httpx got an HTTP answer with content there (`HTTP: identified
  as HTTP by httpx; nmap's service guess differs`), and a port other than 80 is Medium.
  The `dvwa.lab` one is Low, `Served over HTTP without TLS: Open 80/tcp - HTTP (Apache
  httpd 2.4.25)`. The audit log's `action_executed` entries for httpx record the ports it
  was given (`open_tcp_ports=80`, `open_tcp_ports=5000`), and those for ffuf and nuclei
  the services they were given (`http_services=http://172.31.77.11:80`,
  `http_services=http://172.31.77.14:5000`) and, for ffuf, the wordlist
  (`wordlist_entries=7411 wordlist_files=...`).

  Limitations & Notes includes a
  `nuclei_known_false_positive` note for `waf-detect` matching `apachegeneric` on
  `dvwa.lab`: that match is a known false positive, so it is not a finding. It includes a
  `redirect_not_followed` note for `http://172.31.77.11:80/`, which answers with a
  redirect to `login.php`: checks that read the base URL's response saw only the
  redirect. It also includes a `default_vhost_not_scanned` note for each of the
  two addresses. The report merges two of the findings into one: the two nuclei
  findings on `dvwa.lab` (`php-detect`, and `tech-detect` matching `php`) are one Info
  finding, `PHP detected`, on `172.31.77.11:80`, with **Source tools** `nuclei`, the two
  listed under **2 underlying findings**, and **Also seen by httpx** `PHP` citing httpx's
  `HTTP 302 on 80/tcp`, which stays its own finding. The Executive Summary and the severity counts
  count it once and say how many findings the tools reported, and Methodology names the
  rule file (`finding_merge.json`) with its version and SHA-256. The `dvwa.lab` port
  finding stays its own (`Served over HTTP without TLS`), so Apache is not merged.
- `audit/rc-lab-2026-11.audit.jsonl`: the audit log, one JSON entry per line. Look for
  `gate_decision` entries (each with `allowed` and a `reason`), the `action_executed`
  entry that follows each allowed one, the `dns_pinned` entries for the two
  hostnames, the `address_group` entry for each target listed by name and by IP, and,
  when the run is closed, a `finding_adjusted` entry for each of the two port findings
  the HTTP-without-TLS rule rates (`Open 80/tcp` to Low, `Open 5000/tcp` to Medium) and
  the `findings_merged` entry (the rule file and the merged finding's member ids).
  Every entry from `run_started` on carries the run's id as `parameters.run_id`.
- `evidence.db`: the evidence store the report is rendered from. Its
  `finding_history` table keeps the two port findings as nmap reported them, before
  the rating; [Trace a finding to the audit log](../docs/operator-runbook.md#trace-a-finding-to-the-audit-log)
  follows a finding to its audit entries.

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

Then run the launch checks after the run. `op06d postflight` checks that the run is
closed, that the audit log's chain verifies, that its SHA-256 is the one stored for the
run and shown in the report, and that the report is there, then writes a manifest of
every file of the engagement record with its size and SHA-256. It changes no audit log,
evidence store or report:

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner op06d postflight --engagement /captures/engagement.now.yaml --out /captures/quickstart
```

**Expected output:** the six checks, `[4/6] egress: not applicable`, a `manifest:` line
naming `lab/captures/quickstart/launch/rc-lab-2026-11.manifest.<time>.json`, a
`preflight record: ... (PASS) checked the same engagement file` line, and
`result: PASS (exit 0)`.

`lab/captures/quickstart/` is git-ignored. A later run with the same `--out` adds to
the same evidence store and audit log; `op06d postflight` of the earlier run then
stops INCONCLUSIVE at `audit_hash` and lists the later run's entries.

## 8. Optional: the LLM planner

To let a model plan the actions, the model relay overlay opens one path to one upstream.
This uses Ollama running on your host; its setup per platform is in
[model-relay.md](model-relay.md).

Start from a torn-down lab: if the lab from steps 3 to 7 is still up, run step 15 first.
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
engagement it allows and the next command. `up` waits up to three minutes for
Juice Shop, DVWA and VAmPI to answer. If it prints `failed: ...` instead, run `down` (below) and start
again.

`up` asks Docker what is running and starts nothing over a running lab. If the lab from
steps 3 to 7 is still up, it prints this and exits; run step 15, then `up` again:

```
refused: the base lab is already running (dvwa, juice-shop, redirect, scanner, vampi, vhost). The relay starts its own copy of the lab: tear the base lab down first with `docker compose -f lab/docker-compose.yml --profile mutillidae down`, then run `up` again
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
`run` re-checks the isolation first, then runs OP-06D with `--planner llm` against Juice
Shop and DVWA (`lab/engagement-juice-shop.yaml`) and verifies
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

## 9. Optional: OpenVAS (Greenbone)

This puts Greenbone's OpenVAS scanner behind the OP-06D egress gateway, with the lab
as the gateway's outside network, and runs an OpenVAS scan of DVWA through the gate.
Greenbone is its own stack, Greenbone's Community Edition, run from Greenbone's
unmodified compose file with three small OP-06D overlays in [`greenbone/`](greenbone/)
and one written on your host (9k uses a fourth, `openvas-egress-standin.yaml`):

| Overlay | Applies to | Does |
|---|---|---|
| `vt-metadata.yaml` | Greenbone | gvmd keeps the VT metadata OP-06D reads |
| `feed-pin.local.yaml` | Greenbone | the eight feed data images, including `gpg-data`, pinned to the digests pulled on this host; written by `freeze_feed.py` (9b), git-ignored |
| `openvas-egress-lab.yaml` | Greenbone | `ospd-openvas` (the scanner that sends the packets) on the internal network `op06d-egress-inside` only, at 172.31.78.3, IPv6 off; the egress gateway (`op06d-egress-gateway`) on that network at 172.31.78.2 and on `rc-lab_labnet` at 172.31.77.30; the egress probe (`op06d-egress-probe`) in ospd-openvas's network namespace; `gvmd` on no network |
| `scanner-sockets.yaml` | the lab | gvmd's socket volume mounted read-only into the OP-06D scanner at `/run/gvmd`, and the egress sockets' volume at `/run/op06d-egress` |

`openvas-egress-lab.yaml` is [`docker/openvas-egress.yaml`](../docker/openvas-egress.yaml)
with the lab network as the gateway's outside leg; the gateway and the probe run from
the lab scanner's image with this working tree mounted, as the scanner does. While a
run's OpenVAS actions are allowed, the gateway translates one stand-in address on
`op06d-egress-inside` to DVWA's address; with no run, it lets nothing through
([openvas-tool.md](../docs/openvas-tool.md#egress-gateway)). Every other Greenbone
service stays on Greenbone's own network, which is not attached to the lab. OP-06D
reaches gvmd and the gateway only through their sockets.

What you need:

- A Linux host. These steps are for Kali; the lab from steps 2 to 7 runs on it.
- About 9 GB of disk for Greenbone's images, and more for its feed data. Greenbone asks
  for at least 2 CPU cores and 4 GB of RAM.
- The internet, to download the compose file and pull the images. The scan itself runs
  inside the sealed lab.

OpenVAS scans only DVWA here: it exhausts Juice Shop's memory and crashes it, so
`lab/engagement-openvas.yaml` lists Juice Shop, the scanner and the egress gateway as
out of scope.

Never start a scan unless the isolation check in step 9e printed PASS.

### 9a. Get Greenbone's compose file

This downloads Greenbone's `compose.yaml` at a pinned commit, checks its SHA-256 and
writes it to `lab/greenbone/compose.yaml` (git-ignored).

bash (Kali):

```bash
uv run python lab/greenbone/fetch_compose.py
```

**Expected output:**

```
wrote .../lab/greenbone/compose.yaml (sha256 5b5117a7c200491de13bc7b79c97dc858c016c51017982d8f1de7ca077c1a868, greenbone/docs commit 938a54a5bdb5603fa2c9bd18d62b3d54190b7111)
```

`MISMATCH` means the download is not the pinned file: nothing was written; stop.

### 9b. Start the lab and Greenbone

The egress gateway and probe run from the lab scanner's image, which carries `nft`.
Build it again after you update the repository (step 2):

bash (Kali):

```bash
docker compose -f lab/docker-compose.yml build scanner
```

Start the lab first (step 3), so `rc-lab_labnet` exists:

bash (Kali):

```bash
docker compose -f lab/docker-compose.yml up -d
```

The first time on this host, and whenever you want newer feed data, pull Greenbone's
images with the upstream tags (internet needed; about 9 GB the first time):

bash (Kali):

```bash
docker compose -f lab/greenbone/compose.yaml -f lab/greenbone/vt-metadata.yaml pull
```

Then freeze the feed, so every later run on this host loads the same feed data.
Greenbone removes old feed images from its registry within days, so the repository
carries no digests; each host keeps its own. The script pins what this host's Greenbone
runs: for each of the eight feed services it asks `docker compose` (with
`lab/greenbone/compose.yaml`) for the service's container and pins the image that
container was created from. Only for a service with no container yet (the first time,
before Greenbone is started) does it pin the image just pulled.

bash (Kali):

```bash
uv run python lab/greenbone/freeze_feed.py
```

**Expected output:** `wrote .../lab/greenbone/feed-pin.local.yaml` and one line per feed
image with its digest and where it came from: `(running container)` or `(tagged image (no
container yet))`. A line with `NOTE: the tagged image differs from the one the container
runs` means a pull brought a newer image than the one running; the running one is
pinned. `FAILED: ...` means an image is missing: nothing was written; pull again.

Every Greenbone command from here on uses `-f lab/greenbone/feed-pin.local.yaml`; on a
later session, skip the pull and the freeze and start Greenbone below. To refresh the
feed, run `uv run python lab/greenbone/freeze_feed.py --pull`: it pulls the current
upstream feed images and pins those, and says that the next `up -d` recreates the feed
containers and gvmd reloads the feed; then start Greenbone below and wait for readiness
(9f). The report's Methodology names the feed versions gvmd reports for each run.

Start Greenbone with the overlays:

bash (Kali):

```bash
docker compose -f lab/greenbone/compose.yaml -f lab/greenbone/feed-pin.local.yaml -f lab/greenbone/vt-metadata.yaml -f lab/greenbone/openvas-egress-lab.yaml up -d
```

**Expected output:** each Greenbone container reported as started (the feed data
containers exit once they have copied their data), and
`op06d-egress-gateway` and `op06d-egress-probe` started. The gateway's log says
what it holds:

bash (Kali):

```bash
docker compose -f lab/greenbone/compose.yaml -f lab/greenbone/feed-pin.local.yaml -f lab/greenbone/vt-metadata.yaml -f lab/greenbone/openvas-egress-lab.yaml logs op06d-egress-gateway
```

**Expected output:** a line with `egress gateway: inside eth<n> 172.31.78.2
(172.31.78.0/24), stand-ins 172.31.78.128/25, outside eth<n> 172.31.77.30, host
172.31.77.1; deny all until a list is loaded`.

Recreate the scanner with gvmd's and the egress gateway's sockets mounted:

bash (Kali):

```bash
docker compose -f lab/docker-compose.yml -f lab/greenbone/scanner-sockets.yaml up -d scanner
```

**Expected output:** `Container rc-lab-scanner-1 Recreated`, then `Started`.

### 9c. Set gvmd's admin password

OP-06D reads the GMP password from `lab/captures/gmp-password` (`/captures/gmp-password`
in the scanner; git-ignored). Write a random one, readable by you only:

bash (Kali):

```bash
(umask 077 && python3 -c "import secrets; print(secrets.token_urlsafe(24))" > lab/captures/gmp-password)
```

Set it as gvmd's `admin` password:

bash (Kali):

```bash
docker compose -f lab/greenbone/compose.yaml -f lab/greenbone/feed-pin.local.yaml -f lab/greenbone/vt-metadata.yaml -f lab/greenbone/openvas-egress-lab.yaml exec -u gvmd gvmd gvmd --user=admin --new-password="$(cat lab/captures/gmp-password)"
```

**Expected output:** nothing; exit status 0. If gvmd is still starting, wait a minute
and run it again.

### 9d. Generate the OpenVAS engagement

bash (Kali):

```bash
docker compose -f lab/docker-compose.yml exec -T scanner python3 /lab/make_lab_engagement.py /captures/engagement-openvas.now.yaml --template /lab/engagement-openvas.yaml
```

**Expected output:** `wrote /captures/engagement-openvas.now.yaml (window ... ; validated)`.

### 9e. Check the isolation, in Greenbone mode

Greenbone mode accepts the egress gateway as the one known extra member of
`rc-lab_labnet`, at 172.31.77.30 and on `op06d-egress-inside` only. It checks that
`op06d-egress-inside` is internal, without IPv6 and with ospd-openvas (172.31.78.3, IPv6
off) and the gateway as its only members; that the gateway adds NET_ADMIN only and has
IPv6 off; that the egress probe shares ospd-openvas's network namespace with no
capability; and that gvmd is on no network. Then it probes from inside ospd-openvas with
a Python-only probe (its image has no ping, curl or nc): the gateway's address and a
stand-in must be rejected by the gateway, and the stand-ins, the lab's targets, the
scanner, the gateway's lab address, the Docker host, the internet and name lookups must
all be blocked. Run it while no OP-06D run is active, so the gateway holds no list.

The probe then forces a default route via the gateway (172.31.78.2) inside
ospd-openvas's network namespace, with the NET_ADMIN capability ospd-openvas holds,
repeats the outbound attempts (the internet, the lab's targets including DVWA's real
address, the scanner, the gateway's lab address, the Docker host and IPv6) and removes
the route again, also when an attempt fails. Every attempt must be rejected by the
gateway or blocked, never connected. This proves that a VT that changes ospd-openvas's
routes still can't get out: ospd-openvas's only path leads to the gateway, and the
gateway forwards nothing without a loaded list.

bash (Kali):

```bash
uv run python lab/check_isolation.py --greenbone --with-internet-control
```

**Expected output:** it ends with

```
RESULT: PASS - lab isolation confirmed (host-side, from inside the scanner and from inside ospd-openvas). You may proceed.
```

Inside ospd-openvas the probe prints `ok    control rejected by the gateway:` for
`172.31.78.2:80` and `172.31.78.200:80`, then `PASS  blocked, as expected:` for every
outbound attempt. In the forced-route phase it prints
`ok    default route via 172.31.78.2 dev eth0 added`, `PASS  blocked, as expected:`
for every attempt (each ending `default route via the gateway`) and
`ok    forced default route removed`.

Only PASS lets you go on. `INCONCLUSIVE` usually means a container is still starting:
wait and run it again; `control got no answer` means the egress gateway is not running;
`the forced-route phase did not run` means the route could not be added. On `FAIL`,
tear down Greenbone and the lab (9j) and don't scan. If the probe reports that it
cannot remove the forced default route, restart ospd-openvas before anything else.

### 9f. Wait until OpenVAS is ready

After Greenbone starts, gvmd loads the feeds and ospd-openvas loads the VTs; that takes
several minutes (3 to 7 in the lab). A scan started earlier would only be refused as
`OpenVAS not ready`. This asks gvmd every 30 seconds, for up to 15 minutes, and creates
nothing:

bash (Kali):

```bash
docker compose -f lab/docker-compose.yml exec -T scanner python3 /lab/steps/openvas_ready.py --wait 900
```

**Expected output:** `NOT READY - ...` lines while it loads, then the feed versions, the
VT count and

```
READY - OpenVAS can scan
```

`op06d preflight` runs the same readiness check as its check 3 (step 9h).

### 9g. Show that an out-of-scope target, and OpenVAS without pre-approval, are refused

This asks the real toolbox to run OpenVAS against Juice Shop, the OP-06D scanner,
the egress gateway and a public address. The gate must refuse each one before anything reaches
gvmd. Then it runs OpenVAS against DVWA, which is in scope, with the same engagement
less its `intensity.allow_uncapped` list: OpenVAS has no packets-per-second cap, so it
must be refused as `uncapped_not_authorized`, again before anything reaches gvmd.
It writes its audit log to `/captures/openvas-scope` and, like `op06d run`, takes that
folder's writer lock first: a second copy started while it runs is refused.

bash (Kali):

```bash
docker compose -f lab/docker-compose.yml exec -T scanner python3 /lab/steps/openvas_scope.py
```

**Expected output:** four `REFUSED openvas <address> scope: deny: ...` lines, then

```
REFUSED  openvas 172.31.77.11    tool: deny: uncapped_not_authorized: openvas has no packets-per-second cap and the engagement does not list it in intensity.allow_uncapped
```

`GMP sessions opened: 0; approvals asked: 0; denied at the gate: 5; ...`, and

```
RESULT: PASS - every out-of-scope target was refused at the gate, and OpenVAS without intensity.allow_uncapped was refused; nothing reached gvmd
```

### 9h. Preview and run

bash (Kali):

```bash
docker compose -f lab/docker-compose.yml exec -T scanner op06d plan --engagement /captures/engagement-openvas.now.yaml
```

**Expected output** (the end; your times differ):

```
plan: 1 nmap + 1 httpx + 1 ffuf + 1 nuclei + 1 openvas
[1/5] nmap dvwa.lab (172.31.77.11) profile=service risk=ACTIVE_RECON: allowed
[2/5] httpx dvwa.lab (172.31.77.11) probe the open TCP ports nmap found for this address in this run risk=ACTIVE_RECON: allowed
[3/5] ffuf dvwa.lab (172.31.77.11) discover GET paths on the HTTP(S) services httpx confirmed for this target in this run, wordlist SecLists web paths (7411 entries) risk=ACTIVE_RECON: allowed
[4/5] nuclei dvwa.lab (172.31.77.11) template checks on the HTTP(S) services httpx confirmed for this target in this run, or on ports 80 and 443 when there are none risk=ACTIVE_RECON: allowed
[5/5] openvas dvwa.lab (172.31.77.11) scan the open TCP ports nmap found for this address in this run risk=ACTIVE_RECON: allowed; pre-approved by the engagement (authorized_by operator@example.com, LAB-INTERNAL-NOT-A-CLIENT): openvas has no packets-per-second cap; max_rps=25 sets its limits to max_checks=2,max_hosts=1
5 actions: 5 allowed, 0 need approval, 0 refused, 0 denied at the gate
```

The `intensity:` line above it ends with `allow_uncapped=openvas`. `lab/engagement-openvas.yaml`
lists OpenVAS in `intensity.allow_uncapped`: that is its approval, so the run asks
nothing about it.

Then the launch checks before the run. With this engagement they include OpenVAS's
readiness and the egress gateway's status (it must answer and hold no list); nothing
is loaded on the gateway and nothing is created on gvmd:

bash (Kali):

```bash
docker compose -f lab/docker-compose.yml exec -T scanner op06d preflight --engagement /captures/engagement-openvas.now.yaml --out /captures/openvas
```

**Expected output:** `[3/5] openvas:` PASS with the feed versions, the scanner and
`READY - OpenVAS can scan`; `[4/5] egress:` PASS with `the egress gateway answers: no
list held (count 0, no run_id)`; `[5/5] plan:` PASS; `result: PASS (exit 0)`.

Run it attached to your terminal (no `-T`) and type `run` at EXIT / RUN NOW. That is the
only answer the run asks for.

bash (Kali):

```bash
docker compose -f lab/docker-compose.yml exec scanner op06d run --engagement /captures/engagement-openvas.now.yaml --out /captures/openvas
```

**Expected output:** the brief ends with the egress lines: `egress: allowlist loaded on
the gateway: 172.31.77.11, each through a stand-in address on ospd-openvas's network`,
`egress check: PASS (...)` and seven `egress probe:` lines, each `rejected`. After
`run`, the activity stream as in step 6, then for action 5 an `egress` line
`egress check (in scope, through the gateway, must be reachable): PASS; in_scope
172.31.77.11:80 connected`, a `gate` line
`allowed openvas dvwa.lab (pre-approved by the engagement (...): openvas has no
packets-per-second cap; max_rps=25 sets its limits to max_checks=2,max_hosts=1)` with no
approval prompt, a `remote task ... started` line with its limits, `still running` lines with OpenVAS's
state and percent every minute, `remote task ... finished`, the `merge` line and the
summary. The OpenVAS scan of DVWA takes about 5 minutes; the whole run about 10.

The run executes 5 actions. The tools report 32 findings: nmap, httpx, ffuf and nuclei
give what they give without OpenVAS (`info=18, low=1`: nmap 1, httpx 1, ffuf 15, nuclei
2, with the HTTP-without-TLS rule raising DVWA's port 80 to Low), and OpenVAS reads 15
results with a QoD of 70 or more, leaves 2 out (IP Forwarding Enabled and Traceroute,
which describe the egress gateway) and adds 13: `critical=1` (Operating System (OS) End of Life
Detection, Debian 9), `low=2` (ICMP Timestamp Reply Information Disclosure; TCP
Timestamps Information Disclosure) and `info=10`. The report shows 28, and the stream's
`merge` line reads `32 findings from the tools, reported as 28 (2 merged finding(s),
finding_merge.json version 3)`. Both merged findings are Info, on `172.31.77.11:80/tcp`:
`Apache HTTP Server 2.4.25 detected` (OpenVAS's `HTTP Server type and version`, `HTTP
Server Banner Enumeration` and `Apache HTTP Server Detection Consolidation`) and `PHP
detected` (nuclei's `php-detect` and `tech-detect` matching `php`, and OpenVAS's `PHP
Detection Consolidation`). The summary reads `findings by severity: critical=1, info=24,
low=3`. [PLANTED_VULNS.md](PLANTED_VULNS.md#3c-openvas-opt-in) has the rows.

### 9i. Read the report

The report is in `lab/captures/openvas/` (take ownership first, as in step 7). In it:

- **Methodology** has an `openvas` heading: the scan config `OP-06D active v2 <short
  hash>` with its id and whether it was reused or created for this run, its family list
  version and SHA-256, the families the active tier leaves out (Brute force attacks,
  Default Accounts and Denial of Service; and the intrusive tier's Buffer overflow, Gain
  a shell remotely, Privilege escalation, Remote file access and Web application
  abuses), that each family is selected whole and growing with no new families added,
  that safe checks on and virtual-host expansion off were set over GMP when the config
  was created and that gvmd does not report them back, the families of this feed the
  list does not name, the four feed versions and the GMP version (`(GMP 22.7)`),
  `max_hosts=1, max_checks=2`, the pre-approval sentence (`Pre-approved by the
  engagement (authorized_by ..., LAB-INTERNAL-NOT-A-CLIENT): openvas has no
  packets-per-second cap; ...`), the QoD threshold (70) with how many results below it
  were not reported, and severity bands, and the Greenbone Community Feed's ODbL notice (and
  the CERT-Bund and DFN-CERT notices when their advisories appear).
- **Methodology**'s tools list and Assessment Activity's tool versions line include
  OpenVAS's GMP version and NVT feed version (`openvas_gmp=...`, `openvas_nvt_feed=...`).
- **Methodology**'s approach says that OpenVAS's checks can make a login attempt with the
  dummy account `OpenVASVT`. It names no host: DVWA has no SSH service.
- **Assessment coverage** for openvas ends with `15 result(s) with a QoD of 70 or more;
  <n> below 70 not reported. 2 of the results read cannot describe the target and were
  left out (see Limitations & Notes).` `TLS/SSL configuration review` stays under **Not
  performed**: DVWA has no TLS service.
- **Findings** has the OpenVAS results, each with its CVSS, QoD, NVT and solution: the
  Critical OS end-of-life finding (Debian 9), the two timestamp Lows and 10 Info
  results. OpenVAS's Apache detection results (`Apache HTTP Server Detection
  Consolidation`, and `HTTP Server type and version` and `HTTP Server Banner
  Enumeration` when their banner names Apache) are merged into one `Apache HTTP Server
  2.4.25 detected` finding, and `PHP Detection Consolidation` with nuclei's two PHP
  findings into one `PHP detected` finding (no source reports PHP's version); both are
  on `80/tcp`, the port the Consolidation results name in their `Location:` line. Each
  lists its tool findings and
  the version each reported, and cites httpx's technologies under **Also seen by
  httpx**. httpx's `HTTP 302 on 80/tcp`, the nmap port finding (`Served over HTTP
  without TLS`), the OS end-of-life finding and every other result stay their own. No Apache HTTP Server
  CVE findings: those checks are in the Web application abuses family, which the
  active tier leaves out.
  [PLANTED_VULNS.md](PLANTED_VULNS.md#3c-openvas-opt-in) lists what to expect.
- **Methodology**'s `openvas` heading also has the egress gateway: DVWA's address as
  the allowlist with its SHA-256 and expiry, `allowlist at close: cleared (...)`, the
  egress check before RUN NOW (`PASS`, each probe `rejected`) and DVWA's own check
  (`in_scope 172.31.77.11:80 connected`). No finding names a `172.31.78.` address: every
  result is mapped back to DVWA's.
- **Limitations & Notes** has `openvas_rate_not_capped`,
  `openvas_may_disrupt` and `openvas_results_left_out`. If the
  scan did not run, it has `openvas_not_run` with gvmd's answer instead.
- **Assessment Activity** lists the openvas action with a gate reason that ends with the
  same pre-approval sentence.
- The audit log has `egress_allowlist_loaded` (with the stand-in for DVWA's address)
  and `egress_check` (`phase` `brief`) before `run_brief`, an `egress_check` (`phase`
  `in_scope`) after openvas's `gate_decision`, and `egress_allowlist_cleared` at close.
- The audit log has a `pre_approved` entry (the engagement, `authorized_by`,
  `signed_scope_ref`, the target and the limits) after openvas's `gate_decision`, and no
  `approval` entry; then `scan_started` (with the feed versions and the config), the
  `scan_progress` entries, `scan_finished` (with the count below QoD 70), `action_executed` and `scan_cleanup`: after
  the run, the task, target and port list are gone from gvmd; the scan config stays.

Then the launch checks after the run. With this run they include the egress
allowlist: the run's record says it was cleared, and the gateway does not hold it:

bash (Kali):

```bash
docker compose -f lab/docker-compose.yml exec -T scanner op06d postflight --engagement /captures/engagement-openvas.now.yaml --out /captures/openvas
```

**Expected output:** `[4/6] egress:` PASS with `the run's record: cleared` and `the
egress gateway holds no list`, the manifest line, and `result: PASS (exit 0)`.

With the host launcher, 9e's isolation check, preflight, the run and postflight are one
command (step 6 shows how to save it). It passes `--greenbone` to the isolation check
because the engagement enables openvas. Create `lab/captures/openvas-launcher` first.

bash (Kali):

```bash
uv run python lab/captures/op06d_launcher.py all --lab --engagement lab/captures/engagement-openvas.now.yaml --out lab/captures/openvas-launcher
```

### 9j. Tear down

Take Greenbone down first: the egress gateway is attached to the lab network.

bash (Kali):

```bash
docker compose -f lab/greenbone/compose.yaml -f lab/greenbone/feed-pin.local.yaml -f lab/greenbone/vt-metadata.yaml -f lab/greenbone/openvas-egress-lab.yaml down
```

Then the lab (step 15). Greenbone's volumes, with the loaded feed data, stay for the next
session; add `-v` to the command above to remove them too.

### 9k. Optional: a stand-in for an engagement

This exercises the host launcher as an engagement uses it, without `--lab`: the product
image, the product overlay `docker/openvas-egress.yaml`, and the lab in place of the
client's network. [`greenbone/openvas-egress-standin.yaml`](greenbone/openvas-egress-standin.yaml)
changes one thing: the gateway's outside leg is `rc-lab_labnet`, at 172.31.77.30. It
needs Docker Compose 2.24.4 or later. Take the Greenbone of 9b down first (9j), and
keep the lab up.

Build the product image:

bash (Kali):

```bash
docker build -t op06d:standin .
```

Start Greenbone with the product overlay and the stand-in on top:

bash (Kali):

```bash
OP06D_IMAGE=op06d:standin docker compose -p greenbone-community-edition -f lab/greenbone/compose.yaml -f lab/greenbone/feed-pin.local.yaml -f lab/greenbone/vt-metadata.yaml -f docker/openvas-egress.yaml -f lab/greenbone/openvas-egress-standin.yaml up -d
```

Save the launcher from that image:

bash (Kali):

```bash
docker run --rm op06d:standin launcher > lab/captures/op06d_launcher.py
```

Create the output folder:

bash (Kali):

```bash
mkdir lab/captures/standin
```

When OpenVAS is ready (9f), run the sequence. `--network rc-lab_labnet` puts the OP-06D
container on the lab network, and the password file is the one from 9c:

bash (Kali):

```bash
python3 lab/captures/op06d_launcher.py all --image op06d:standin --engagement lab/captures/engagement-openvas.now.yaml --out lab/captures/standin --network rc-lab_labnet --gmp-password lab/captures/gmp-password
```

**Expected output:** `[3/4] isolation` names `rc-lab_labnet` as the outside network and
is PASS on a host with `net.bridge.bridge-nf-call-iptables = 1`: the gateway's address and
the stand-ins are `rejected by the gateway`, and each documentation address behind the
forced route is `blocked before the gateway (it counted no packet for it, in or out)`
([openvas-tool.md](../docs/openvas-tool.md#the-launchers-isolation-check)). With the value
0 it is INCONCLUSIVE at the forced route, and the sequence stops there: `rc-lab_labnet` is
internal, so the gateway has no default route and answers "network unreachable" instead of
its own rejection. This check
does not try the internet or the Docker host; 9e does.

Take this Greenbone down before the lab:

bash (Kali):

```bash
OP06D_IMAGE=op06d:standin docker compose -p greenbone-community-edition -f lab/greenbone/compose.yaml -f lab/greenbone/feed-pin.local.yaml -f lab/greenbone/vt-metadata.yaml -f docker/openvas-egress.yaml -f lab/greenbone/openvas-egress-standin.yaml down
```

## 10. Optional: a target that degrades during a run

This checks that OP-06D notices a target that stops answering during a run: it
quarantines it, says so at once, carries on with the other target and leads the
report with it ([A target degrades during the
run](../docs/operator-runbook.md#a-target-degrades-during-the-run)). A host-side
script stops DVWA right after the run's nmap scan of it; OP-06D itself has no
Docker access. Start from the lab of steps 3 and 4, with DVWA running.

`lab/engagement-degraded.yaml` is the Juice Shop engagement with `dvwa.lab` listed first,
so the plan scans DVWA (steps 1 to 4) before Juice Shop (steps 5 to 8). Generate
this session's copy:

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner python3 /lab/make_lab_engagement.py /captures/engagement-degraded.now.yaml --template /lab/engagement-degraded.yaml
```

In a second terminal, from the repository root, start the script that stops DVWA
once the run's nmap scan of `dvwa.lab` is in the audit log:

PowerShell 7 or bash / zsh:

```bash
uv run python lab/stop_target_after.py --audit-dir lab/captures/degraded/audit --target dvwa.lab --service dvwa
```

It prints `waiting for nmap on dvwa.lab in lab/captures/degraded/audit ...`. In the
first terminal, run OP-06D into a new folder and answer `run`:

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec scanner op06d run --engagement /captures/engagement-degraded.now.yaml --out /captures/degraded
```

**Expected:**

- the second terminal prints `nmap on dvwa.lab done; stopped dvwa at <time>` right
  after `done     [1/8] nmap`;
- a red `health` line, `TARGET DEGRADED 172.31.77.11 (dvwa.lab) during [2/8] httpx:
  ...` (or `during [3/8] ffuf`, when httpx finished before DVWA stopped), naming
  the signals, then `Quarantined: OP-06D sends it nothing more in this run. Call the
  client's stop contact now.`;
- DVWA's remaining steps refused: `gate     [n/8] DENIED ... target_degraded: 172.31.77.11
  was found degraded at ...`;
- Juice Shop's four steps (5 to 8) run as in step 13;
- `status: completed`;
- in the report (`lab/captures/degraded/`), the Executive Summary opens with
  **Target disruption** for 172.31.77.11 (dvwa.lab), naming the tool and DVWA's
  steps that were not assessed; Limitations lists `target_degraded` first; the audit
  log has a `target_degraded` entry.

Start DVWA again before the next check:

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml start dvwa
```

### A target that stops answering while a tool runs

This checks the watchdog: when a target stops answering while a long action runs,
OP-06D notices within about a minute, stops the tool, quarantines the target and
carries on with the other one ([The
watchdog](../docs/orchestrator.md#the-watchdog)). A host-side script stops Juice
Shop 45 seconds after the run's ffuf of it starts. Start from the lab of steps 3 and
4, with Juice Shop running. `lab/engagement-juice-shop.yaml` scans Juice Shop first
(steps 1 to 4). Generate this session's copy:

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner python3 /lab/make_lab_engagement.py /captures/engagement-juice-shop.now.yaml --template /lab/engagement-juice-shop.yaml
```

In a second terminal, from the repository root, start the script that stops Juice
Shop once the run's ffuf of `juice-shop.lab` has started:

PowerShell 7 or bash / zsh:

```bash
uv run python lab/stop_target_after.py --audit-dir lab/captures/watchdog/audit --target juice-shop.lab --service juice-shop --tool ffuf --when started --delay 45
```

It prints `waiting for ffuf on juice-shop.lab to have started in
lab/captures/watchdog/audit ...`. In the first terminal, run OP-06D into a new folder
and answer `run`:

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec scanner op06d run --engagement /captures/engagement-juice-shop.now.yaml --out /captures/watchdog
```

**Expected:**

- the second terminal prints `ffuf on juice-shop.lab started; stopping juice-shop in
  45s ...`, then `ffuf on juice-shop.lab started; stopped juice-shop at <time>`;
- two red `probe` lines within about a minute of that: `[3/8] watchdog round 1 of
  172.31.77.10 (ffuf running 1m): 3000/tcp silent, HEAD http://172.31.77.10:3000/
  silent`, and round 2 at `ffuf running 1m30s` (`silent` or `unreachable`);
- a red `health` line, `TARGET DEGRADED 172.31.77.10 (juice-shop.lab) during [3/8]
  ffuf: the watchdog stopped ffuf (2 round(s) in a row without an answer: ...)`,
  then `Quarantined: OP-06D sends it nothing more in this run. Call the client's stop
  contact now.`;
- `error    [3/8] ffuf target_unresponsive`, and nuclei on Juice Shop refused:
  `gate     [4/8] DENIED nuclei juice-shop.lab: target_degraded: 172.31.77.10 was
  found degraded at ...`;
- DVWA's four steps (5 to 8) run as in the quick start;
- `status: completed` and `actions: executed=6 denied=1 declined=0 tool_errors=1`;
- in the report (`lab/captures/watchdog/`), the Executive Summary opens with
  **Target disruption** for 172.31.77.10 (juice-shop.lab), naming the watchdog; the
  audit log has `watchdog_round`, `watchdog_stop` and `target_degraded` entries.

Start Juice Shop again before the next check:

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml start juice-shop
```

A healthy quick start (step 6) shows no `health` or `probe` line, the same eight
actions and the same plan SHA-256 in its `brief` line as before this check, and
`merge    27 findings from the tools, reported as 26`.

## 11. Optional: a site served only under its own host name

This checks that the report says when the web scans reached only a default page.
`vhost` (172.31.77.13) answers 404 to everything except a request for the host name
`hidden.lab`, which resolves nowhere. `lab/engagement-vhost.yaml` scopes that target
only, by address. Start from the lab of steps 3 and 4.

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner python3 /lab/make_lab_engagement.py /captures/engagement-vhost.now.yaml --template /lab/engagement-vhost.yaml
```

Then run it and answer `run`:

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec scanner op06d run --engagement /captures/engagement-vhost.now.yaml --out /captures/vhost
```

**Expected:**

- `status: completed`, four executed actions (nmap, httpx, ffuf, nuclei);
- in the report (`lab/captures/vhost/`), the Executive Summary has **Default answer
  only**, naming `http://172.31.77.13:80/`;
- Limitations has one `default_answer_only` entry for it, with the signs `the root
  answered 404; path discovery completed and found no path`;
- Assessment coverage for ffuf ends with `No path found on http://172.31.77.13:80/:
  <n> requests sent there.`;
- `hidden.lab` is nowhere in the report.

## 12. Optional: several host names behind one address

This checks that every listed name behind one address is scanned and reported on its own.
`lab/engagement-names.yaml` lists three names of 172.31.77.13 and then the address:
`site-one.lab` and `site-two.lab` each have their own page, an `admin` path and one path
the other does not have (`careers` and `invoices`), and `vhost.lab` gets the server's
default 404. Start from the lab of steps 3 and 4.

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner python3 /lab/make_lab_engagement.py /captures/engagement-names.now.yaml --template /lab/engagement-names.yaml
```

Then run it and answer `run`. ffuf sends its whole wordlist three times, once per name:

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec scanner op06d run --engagement /captures/engagement-names.now.yaml --out /captures/names
```

**Expected:**

- the plan line is `plan: 1 nmap + 3 httpx + 3 ffuf + 3 nuclei`;
- `status: completed`, ten executed actions: nmap on `site-one.lab`, then httpx, ffuf and
  nuclei on `site-one.lab`, on `site-two.lab` and on `vhost.lab`;
- in the report (`lab/captures/names/`), ffuf's `admin` is reported twice, once for
  `site-one.lab` and once for `site-two.lab`; `careers` only for `site-one.lab`;
  `invoices` only for `site-two.lab`;
- the Executive Summary has **Default answer only**, naming
  `http://172.31.77.13:80/ when requested as vhost.lab` and no other name, and
  Limitations has one `default_answer_only` entry for it;
- Assessment coverage for ffuf on `vhost.lab` ends with `No path found on
  http://172.31.77.13:80/ (host name vhost.lab): <n> requests sent there.`;
- Limitations has one `default_vhost_not_scanned` entry, for 172.31.77.13, naming httpx,
  ffuf and nuclei;
- `hidden.lab` is nowhere in the report.

## 13. Optional: Juice Shop

OWASP Juice Shop has its own engagement, `lab/engagement-juice-shop.yaml`, which scopes
Juice Shop and DVWA. It is not in the quick start because Juice Shop can fall behind
under the load of a normal run. Start from the lab of steps 3 and 4.

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner python3 /lab/make_lab_engagement.py /captures/engagement-juice-shop.now.yaml --template /lab/engagement-juice-shop.yaml
```

Then run it and answer `run`:

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec scanner op06d run --engagement /captures/engagement-juice-shop.now.yaml --out /captures/juice-shop
```

**Expected, when Juice Shop keeps up:**

- `status: completed`, eight executed actions: Juice Shop's four (steps 1 to 4), then
  DVWA's;
- `merge    38 findings from the tools, reported as 37`, and `findings by severity:
  info=31, low=4, medium=2`;
- in the report (`lab/captures/juice-shop/`), Juice Shop's port finding is Medium,
  `Served over HTTP without TLS: Open 3000/tcp`: nmap guesses `ppp` from the port number,
  and httpx got the Juice Shop page there (`HTTP 200 on 3000/tcp - OWASP Juice Shop`);
- ffuf reports 17 paths on `juice-shop.lab`. Its path rules raise four: `Web path
  /metrics (HTTP 200)` is Medium (`exposed-metrics-endpoint`), and `Web path /ftp (HTTP
  200)`, `Web path /api-docs (HTTP 301)` and `Web path /api-docs/v1/openapi.json (HTTP
  200)` are Low (`exposed-file-share-directory`, `exposed-api-docs`);
- DVWA's findings are those of the quick start.

**When Juice Shop falls behind,** it answers late or not at all while ffuf or nuclei
runs, and the run shows one or more of these:

- a magenta `target suspect: ...` line: one soft signal, such as request errors or a low
  request rate. The run goes on, and the report's Limitations has a `target_suspect`
  entry, and `ffuf_request_errors` when ffuf's requests failed: those paths were not
  assessed;
- red `probe` lines, a watchdog round that Juice Shop did not answer;
- a red `TARGET DEGRADED 172.31.77.10 (juice-shop.lab) ...` line, after a second soft
  signal or when Juice Shop stops answering. OP-06D quarantines it: its remaining steps
  are `DENIED ... target_degraded`, DVWA's steps still run, and the Executive Summary
  opens with **Target disruption**.

The findings on Juice Shop are then fewer than above. What counts as a signal is in
[Target health](../docs/orchestrator.md#target-health). To try again, restart Juice Shop
and run into a new `--out` folder:

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml restart juice-shop
```

## 14. Optional: Mutillidae

OWASP Mutillidae II serves the same site over HTTP and HTTPS, so this shows a run against
a target with both. It is two containers, the web server (`mutillidae.lab`,
172.31.77.15) and its database (172.31.77.16, out of scope). They belong to the compose
profile `mutillidae`, so step 3 neither downloads nor starts them. Start from the lab of
steps 3 and 4. The download needs the internet on your host.

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml --profile mutillidae up -d
```

**Expected output:** `mutillidae` and `mutillidae-db` reported as started, the other
containers as running.

Check the isolation again; the check covers the two new containers when they run:

PowerShell 7 or bash / zsh:

```bash
uv run python lab/check_isolation.py --with-internet-control
```

**Expected output:** it ends with `RESULT: PASS`, as in step 4.

Create Mutillidae's database, once after the first start, and again after a tear-down,
which discards it. The database server needs about ten seconds before it answers:

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner curl -sS -o /dev/null -w "database setup HTTP %{http_code}\n" http://mutillidae.lab/set-up-database.php
```

**Expected output:** `database setup HTTP 200`.

The page answers 200 even when the database server is not ready, so check the home page:

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner curl -sS -o /dev/null -w "mutillidae HTTP %{http_code}\n" http://mutillidae.lab/
```

**Expected output:** `mutillidae HTTP 200`. A `302` means the database is not there yet:
wait a few seconds and run both commands again.

Generate this session's engagement:

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec -T scanner python3 /lab/make_lab_engagement.py /captures/engagement-mutillidae.now.yaml --template /lab/engagement-mutillidae.yaml
```

Then run it and answer `run`. ffuf takes about five minutes and nuclei about two, because
each scans both ports:

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml exec scanner op06d run --engagement /captures/engagement-mutillidae.now.yaml --out /captures/mutillidae
```

**Expected:**

- the plan line is `plan: 1 nmap + 1 httpx + 1 ffuf + 1 nuclei`;
- `status: completed`, four executed actions;
- 54 findings from the tools: nmap 2 (80/tcp Medium, 443/tcp Info), httpx 2, ffuf 34
  (the same 17 paths on each port) and nuclei 16 (8 on each port, one of them Low). The
  report merges findings of the same product: they are reported as 52 (2 merged);
- `findings by severity: info=49, low=2, medium=1`;
- the report is in `lab/captures/mutillidae/`.

The two containers stay up until step 15, which removes them with the rest of the lab.

## 15. Tear down

PowerShell 7 or bash / zsh:

```bash
docker compose -f lab/docker-compose.yml --profile mutillidae down
```

**Expected output:** each container and the `rc-lab_labnet` network reported as
removed. `--profile mutillidae` is what removes Mutillidae's two containers; without it
they stay up. The command is the same when they were never started. The images stay
cached for the next session.

The full validation procedure is [RUNBOOK.md](RUNBOOK.md), including
[Automated runs](RUNBOOK.md#automated-runs).
