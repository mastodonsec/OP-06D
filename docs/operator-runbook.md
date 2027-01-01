# OP-06D operator runbook

The ordered procedure for running an OP-06D engagement against a live, authorized
target, from the paperwork to the record you keep. It is written for the operator the
README's [Prerequisites](../README.md#prerequisites) describe: someone who already
scopes engagements, works to rules of engagement, holds written authorization and
reads nmap, httpx, ffuf and nuclei output. It does not teach penetration testing.

Each step repeats only what you need at that point and links to the component docs
for the detail. This operator runbook is separate from the lab runbook,
[lab/RUNBOOK.md](../lab/RUNBOOK.md), which proves a setup against the isolated lab.
Run the lab quick start ([lab/README.md](../lab/README.md)) once before your
engagement work, so you know what a normal run, report and audit log look like.

Every command below uses the v0.0.8 release image by digest:
`ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53`.

## 1. Before you scan

OP-06D enforces what the engagement file says; it cannot tell whether what the file
says is what the client agreed. Have all of this before you write the engagement file:

- **Signed authorization** from the owner of every system in scope. Its reference
  goes in `authorization.signed_scope_ref`, and `authorized_by` names who signed it.
  Both are written to the audit log and the report; OP-06D does not check that the
  document exists.
- **An agreed window**, in UTC, with a start and an end. The gate refuses every
  action outside it.
- **An agreed source IP** the client can recognise in their logs: the address your
  scan leaves from. It decides where you run OP-06D (step 2).
- **A stop contact and a stop procedure**: who at the client can ask you to stop, how
  they reach you during the window, and how you confirm that you have stopped
  (step 5, [Stopping a run](#stopping-a-run)).
- **The client's out-of-scope list**: third-party services, excluded hosts and
  ranges. It becomes `scope.out_of_scope`.
- **The cloud provider's testing policy** for any target hosted in a cloud. A signed
  client scope does not override a provider's or another third party's policy.
- **Notice of OpenVAS's login attempt**, only if you enable OpenVAS (step 3): its checks
  can try to log in with a fixed dummy account (user `OpenVASVT`) to identify a
  service such as SSH. Tell the client, and those who watch their logs, that it leaves a
  failed login there and can trigger an automatic block of your source IP.
- **Agreement to third-party processing**, only if you plan with the hosted model:
  findings about the client's systems are sent to the model provider (step 3).

Agree the rules of engagement and the stop procedure with the client in your usual
way; OP-06D provides neither.

## 2. Choose and prepare the scanning host

**Choose the host** from [Where to run OP-06D](#where-to-run-op-06d) below: the
scan has to leave from the agreed source IP, so for an external attack surface that is
normally a clean Linux VM with a fixed address, and for an internal network a Linux host
inside it. Check the host's clock: the gate compares the window with the container's
clock, which is the host's.

### Where to run OP-06D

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

Before scanning from a cloud VM, check your cloud provider's acceptable-use policy on
outbound scanning.

### If the scanning host is a VM, bridge it

A hypervisor's NAT proxies or rewrites the VM's traffic: it ends each TCP connection
itself and opens a new one to the target. Raw scans then slow down, TTL and OS data
come from the hypervisor's host instead of the target, and nmap can hit
`--host-timeout` and report no ports. The NAT modes are VMware NAT (VMnet8),
VirtualBox NAT, the Hyper-V Default Switch, UTM Shared Network and Parallels Shared
Network.

Use bridged networking instead: VMware Bridged (VMnet0, bridged to the physical
adapter), VirtualBox Bridged Adapter, a Hyper-V external virtual switch, or UTM and
Parallels Bridged. The VM then sends its own packets onto the LAN. Behind a home or
office router the public egress IP does not change.

Setup pitfalls:

- VMware's "Automatic" bridging can pick a virtual adapter (a Hyper-V or WSL
  vEthernet adapter, a VPN or TAP adapter), which is common on hosts that run Docker
  Desktop. Pin VMnet0 to the physical adapter in the Virtual Network Editor.
- The VM's network adapter must be Connected.
- The VM must get an IPv4 address on the LAN. Check from inside the VM:

bash (Linux):

```bash
ip -br addr
```

The LAN interface (for example `eth0`) is `UP` with an IPv4 address in the same range
as the physical host's own LAN address.

**Check the path to the target**, during the authorized window, with one SYN probe to
a closed in-scope port. This probe is sent outside OP-06D, so it is not in the run's
audit log. Replace `<closed-port>` with an in-scope TCP port the target does not serve
(for example `1`) and `<in-scope-target>` with an in-scope host or IP.

With nmap installed on the scanning host:

bash (Linux):

```bash
sudo nmap -Pn -sS -p <closed-port> --reason <in-scope-target>
```

Without nmap on the host, run the same probe from the release image (pull it first, as
below), with the image's capable nmap as the entrypoint:

bash (Linux):

```bash
docker run --rm --network host --cap-add NET_RAW --cap-add NET_ADMIN -e NMAP_PRIVILEGED=1 --entrypoint /usr/lib/op06d/nmap-raw ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 -Pn -sS -p <closed-port> --reason <in-scope-target>
```

Read the `REASON` column, for example `closed  reset ttl 52`, and the latency on the
`Host is up` line:

- A remote target's reply arrives with its TTL lowered by each hop on the way, for
  example between 40 and 60, within a fraction of a second. The path is direct.
- A TTL of exactly 128 or 64 on every port of a remote target, or seconds of latency,
  means the hypervisor's NAT is answering. Switch the VM to bridged networking and
  check again.
- `no-response` (the port is filtered) proves nothing: try another closed port.

### Pull the image and prepare the run

**Pull the image by digest.**

PowerShell 7:

```powershell
docker pull ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53
```

bash / zsh:

```bash
docker pull ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53
```

**Verify its signature** with [cosign](https://github.com/sigstore/cosign). A valid
signature prints the verified claims as JSON and exits 0; anything else is a failed
verification, and you do not use the image.

PowerShell 7:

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

Running cosign from its own image, without installing it, and the SBOM and build
provenance checks are in [container.md](container.md#verify-the-image).

**Check what the image runs.**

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

**Save the host launcher** from the image into the working directory. It is one Python
file that runs the Docker-side checks, `op06d preflight`, the run and `op06d postflight`
from the host, in order, and stops at the first check that is not PASS (steps 4 to 6).
It needs Python 3.9 or later on the host and nothing else; the manual commands in those
steps do the same work without it. The file carries the image's version, and it stops
when the image it is given has another one, so save it again for each new image.

bash / zsh:

```bash
docker run --rm ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 launcher > op06d_launcher.py
```

PowerShell (through `cmd`, which writes the bytes as they are; PowerShell's own `>` can
change the encoding and the line ends):

```powershell
cmd /c "docker run --rm ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 launcher > op06d_launcher.py"
```

Check what it is:

bash / zsh:

```bash
python3 op06d_launcher.py --version
```

PowerShell 7:

```powershell
python op06d_launcher.py --version
```

**Expected output:** `op06d launcher 0.0.8`, the version the image prints.

**Make a fresh working directory for each run**, holding the run's `engagement.yaml`
and an empty `out` directory owned by your user. If Docker creates `out`, it is owned by
root and the run is refused. Never reuse an `out` directory: a second run with the same
`out` appends to the same audit log and evidence store, which breaks the audit check in
step 6. While one op06d process uses an `out` directory, a second run with the same `out`
is refused before it sends or writes anything
([One run per output folder](#one-run-per-output-folder)).

Create `out`.

bash (Linux):

```bash
mkdir -p out
```

PowerShell 7:

```powershell
New-Item -ItemType Directory -Force out | Out-Null
```

bash / zsh (macOS):

```bash
mkdir -p out
```

**Raw scans need Linux.** On Linux the run uses host networking and the
`NET_RAW` and `NET_ADMIN` capabilities, so nmap does SYN scans and full host discovery
as your own user. Docker Desktop (Windows and macOS) can't send raw packets to your
network, so the run there has neither, and nmap does a TCP connect scan. The report's
Limitations then carry this, once per nmap action:

```
nmap_degraded: nmap ran without raw-socket privileges, so it used a TCP connect scan instead of a SYN scan, and host discovery used only TCP connections to ports 80 and 443: hosts without either port open may have been reported as down. Run nmap as root or, in the container image, with --cap-add NET_RAW --cap-add NET_ADMIN for a SYN scan and full host discovery.
```

On Docker Desktop that line is expected; it is not a fault. If the engagement needs
SYN scans or full host discovery, run it from Linux. Details:
[container.md](container.md).

## 3. Write the engagement file

The engagement file is the authorization boundary: the gate enforces exactly what it
says, and the file is validated strictly when the run starts (any unknown key, bad
value or malformed entry stops the run before any action). The format and every rule
are in [engagement-parser.md](engagement-parser.md), with an annotated example under
[File format](engagement-parser.md#file-format). Put no secrets in it.

**`engagement`** is the engagement ID: 1-128 characters of `A-Z a-z 0-9 . _ -`,
starting with a letter or digit. It names the audit log
(`out/audit/<engagement>.audit.jsonl`) and the report.

**`authorization`**: `client`, `signed_scope_ref` and `authorized_by` from step 1.

**`scope`** ([scope-allowlist.md](scope-allowlist.md)):

- Plain hostname entries are exact. `acme.com` does not cover `www.acme.com`, and
  `*.acme.com` covers any subdomain but not `acme.com` itself. List what the
  authorization names.
- Ask the client for the host names served behind each address. A reverse proxy or a
  server with name-based sites answers a request for the bare address with a default
  page, so a scan by address alone may not reach the sites behind it. List the names the
  authorization covers. OP-06D never guesses host names.
- httpx, ffuf and nuclei run once per listed host name, also when several names share one
  address; nmap scans the address once. The order of the entries does not change what is
  scanned.
- An `out_of_scope` entry always wins over an `in_scope` match, including wildcard
  and CIDR overlaps. A hostname whose resolved address falls inside an out-of-scope
  range is refused.
- A hostname is in scope only through a matching host entry, never because it
  resolves into an in-scope range.
- Each hostname is resolved once, from the scanning host, the first time it is
  checked, and every action on it uses that address.
- CIDRs must be strict network addresses, no broader than /8 (IPv4) or /32 (IPv6).
- The fixed planner does not scan `*.` wildcard entries: a wildcard is a scope
  pattern, not a host. List each host you want scanned.

**`authorization.window`**: two times with a timezone; write them in UTC with `Z`, for
example `["2026-11-10T02:00Z", "2026-11-10T06:00Z"]`. The window is `[start, end)`.
It bounds every action, not only when it starts: no tool sends traffic at or after the
end. An action that would not finish in the time left is refused when its turn comes
(`window_too_short`), and one still running at the end is stopped there
(`deadline_reached`) and reported as incomplete coverage
([gate-rate-and-window.md](gate-rate-and-window.md#the-window-bounds-every-action)).
Plan the window with margin: at `max_rps` 50 an nmap `service` scan needs about 260 s
per host, `quick` about 65 s, httpx needs 55 s for up to 10 open ports and 40 s more per
further 10, ffuf needs 15 s plus about 160 s per web service httpx confirmed (its
7,417 requests per service at 50 per second, plus 10 s), and nuclei is not started with
less than 90 s left per web service httpx confirmed (90 s when there is none); it may use up
to 15 minutes per service. httpx, ffuf and nuclei need their time again for each host name on an
address: ffuf sends its whole wordlist once per name and per service, so each extra name
adds that time to the run, and the window must allow for it. The
last minutes of a window run only short actions, or none.

**`intensity.max_rps`** (1 to 10000) is one budget for the whole engagement. The gate
admits at most that many actions per second, nmap runs with `--max-rate <max_rps>`
(packets per second, shared by the hosts of a range scanned in parallel), httpx with
`-rl <max_rps>`, ffuf with `-rate <max_rps>` and nuclei with `-rate-limit <max_rps>`. Size it for the link and for what the client's systems
and monitoring can take. A lower rate makes each scan slower: nmap's host timeout is
sized from the port count and `max_rps`, and the table in
[nmap-tool.md](nmap-tool.md#host-timeouts-and-timeout-sizing) shows what to expect.

A scan that cannot finish within nmap's 3600 s limit at that rate is refused as
`profile_too_slow` before the gate and before any approval prompt, so you are never
asked to approve it. The fixed planner's `service` profile always fits (1000 ports:
about 2710 s even at `max_rps` 1). Only the LLM planner can reach `profile_too_slow`:
with the `full` profile (all 65535 ports) below `max_rps` 49, `full` with `scripts`
below `max_rps` 52, or a long `ports` list.

**`intensity.destructive`**: leave it `false` unless the rules of engagement
authorize destructive testing. With `false`, any action the tool wrappers class as
destructive is refused. The fixed planner never proposes one.

**`intensity.name_and_ip`** decides what httpx, ffuf and nuclei scan for a host listed
both by name and by IP. nmap scans the shared address once in both modes.

- `once` (the default): they scan each listed hostname only, which reaches the named
  virtual hosts. The IP's default virtual host is not assessed, and the report's
  Limitations say so (`default_vhost_not_scanned`, step 6).
- `both`: they also scan the IP. That adds one run of each of the three tools, and its
  time, for each such address.

**`objective`**: one line saying what the engagement is for; it appears in the report
and, for the LLM planner, in the model's instructions.

**`planner:`** matters only for `--planner llm` ([llm-planner.md](llm-planner.md)).
Without the block only the local provider may plan. Listing `anthropic`, or the host
name of another model service, lets that provider's model plan, and then the engagement ID, objective, scope lists, window, rate
cap and every sanitized tool finding (open ports, banners, nuclei matches) leave the
host for the model provider, under its data-retention terms. Claude Opus 5.6 needs 30-day data retention on the API
organization or workspace, unless Anthropic has approved an exemption; without it
the API answers HTTP 400. List a provider only when the
authorization allows that third-party processing. A `console:` block holds the same list
for the [chat of `op06d web`](#ask-about-a-run), and is independent of this one. It is
fixed when the run starts, so decide it before the run.

**`tool_options.openvas`** and **`tool_credentials.openvas`** enable OpenVAS
(Greenbone) for this engagement ([openvas-tool.md](openvas-tool.md)). Leave both out
unless the rules of engagement allow a vulnerability scan: OpenVAS has no
packets-per-second cap and can exhaust or crash fragile services. OP-06D runs
OpenVAS's active tier, enumeration and vulnerability detection only, with the scan
config `OP-06D active v<family list version> <short hash>`. It leaves out the families that guess credentials or
deny service (Brute force attacks, Default Accounts, Denial of Service) and the
intrusive tier's families, whose checks try to gain access (Buffer overflow, Gain a
shell remotely, Privilege escalation, Remote file access, Web application abuses). The
report's Methodology names them. Its checks guess no credentials, but they can make a
login attempt with a dummy account to identify a service
([openvas-tool.md](openvas-tool.md#the-login-attempt)): tell the client first (step 1). Without
`tool_options.openvas` the plan has no OpenVAS step. With it, the fixed plan adds one
OpenVAS scan per in-scope address, after nuclei, on the open TCP ports nmap found.

Because OpenVAS cannot be held to `max_rps`, it also has to be listed in
**`intensity.allow_uncapped`**. List it only when the client's written authorization
allows a scan without a packets-per-second cap: that is the approval, recorded with
the engagement's `authorized_by` and `signed_scope_ref`, and nobody is asked for it
during the run. Without it every OpenVAS action is refused
(`uncapped_not_authorized`) and nothing reaches Greenbone:

```yaml
intensity:
  max_rps: 25
  allow_uncapped: [openvas]
tool_credentials:
  openvas:
    ref: gvmd-admin
    source: file:/run/secrets/gmp-password   # mode 0600; never the password itself
tool_options:
  openvas:
    gmp_socket: /run/gvmd/gvmd.sock
    credential: openvas
    egress_gateway_socket: /run/op06d-egress/gateway.sock
    egress_probe_socket: /run/op06d-egress/probe.sock
```

The password is read when the run starts, kept out of the audit log (which records
`ref`), the report, the console and every error, and given only to the openvas plugin.
OpenVAS's scanner sends packets only through the OP-06D egress gateway, and only to
the addresses the run's OpenVAS actions scan
([openvas-tool.md](openvas-tool.md#egress-gateway)): `egress_gateway_socket` and
`egress_probe_socket` name its sockets, and without both every OpenVAS action is
refused (`egress_not_configured`). Mount gvmd's socket, the egress sockets' volume
and the password file into the container
([container.md](container.md#openvas-greenbone)). `max_rps` sets OpenVAS's load:
`max_hosts=1` and `max_checks` 1 below 25, 2 below 50, 3 below 100, else 4; below 10
OpenVAS is refused (`rate_below_floor`). Each OpenVAS scan needs at least 660 s of the
window (600 s to run plus a 60 s stop lead); with less left it is refused
(`window_too_short`). A one-port web host takes about 6 minutes at `max_checks=2`.

**`interactsh_server`**: leave it out unless you run your own interactsh server and
the rules of engagement allow out-of-band checks. Without it nuclei always runs with
`-no-interactsh`. With it, the value must be a plain hostname of a server you control:
public interactsh servers, IP addresses, wildcards, URLs and paths are refused
([nuclei-tool.md](nuclei-tool.md#2-out-of-band-interactsh-is-off-by-default)).

## 4. Preflight

The `op06d` commands this runbook uses are `launcher`, `plan`, `preflight`, `run`,
`postflight`, `runs`, `report`, `audit` and `web`. `op06d plan` shows what `run` would do with the same
engagement file and options, and does none of it. `op06d preflight` runs every check
before a run in a fixed order, the plan among them, and stops at the first one that is
not PASS ([The launch checks](#the-launch-checks-op06d-preflight)). `run` shows the
same preview again as its run brief and sends nothing until you answer RUN NOW
(step 5).

First check the engagement file by eye, against the signed authorization:

- `engagement`, `client`, `signed_scope_ref` and `authorized_by` are this engagement's.
- `window` is the agreed window, in UTC, and the scanning host's clock is right.
- Every `in_scope` entry is in the authorization, written exactly (step 3's scope
  rules), and every host you mean to scan is listed by name or address, not only by
  wildcard.
- `out_of_scope` holds the client's whole out-of-scope list.
- `max_rps`, `destructive`, `name_and_ip`, `planner:` and `interactsh_server` are
  what was agreed.
- With `tool_options.openvas`, the client knows about OpenVAS's login attempt (step 1).
- You are on the agreed source IP, `out` is new, empty and yours, and the stop
  contact can reach you.

Then run `op06d plan` from the working directory, on the scanning host, inside the
window and just before `run`. It needs no `out` directory and writes nothing.

bash (Linux):

```bash
docker run --rm   --network host   --user "$(id -u):$(id -g)"   -v "$PWD/engagement.yaml:/work/engagement.yaml:ro"   ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53   plan --engagement engagement.yaml
```

PowerShell 7:

```powershell
docker run --rm `
  -v "${PWD}/engagement.yaml:/work/engagement.yaml:ro" `
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 `
  plan --engagement engagement.yaml
```

bash / zsh (macOS):

```bash
docker run --rm   -v "$PWD/engagement.yaml:/work/engagement.yaml:ro"   ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53   plan --engagement engagement.yaml
```

It runs no tool, calls no model, takes no rate slot, asks for no approval and writes
no audit log, evidence store or report. The only traffic it can cause is the DNS
lookups the run itself makes: inside the window it resolves each in-scope name once,
exactly as the run does, using the same network as the run (so use the same
`docker run` network options). A fixed-planner preflight in the lab:

```
preflight: rc-lab-2026-11, fixed planner; nothing is sent to the targets and nothing is written
window: open, closes in 3h59m (at 2026-12-23T03:43:44+00:00)
time left: 3h59m (14395s from now); every action must finish before the window end: one that would not fit when it starts is refused (window_too_short), and one still running at the end is stopped (deadline_reached)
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

- `window` says whether the window is open (and when it closes), not open yet (and
  when it opens) or closed.
- `time left` is the time an action starting now has before the window end (from the
  window start when it has not opened yet), less the 3 s every action keeps for
  being stopped. It is not shown once the window has closed.
- `intensity` is the engagement's `max_rps`, `approve_ports_over`, `name_and_ip` and
  `destructive` in force, and `allow_uncapped=<tools>` when the engagement pre-approves
  tools without a packets-per-second cap.
- `dns` lists each hostname and the address it resolved to: check those addresses are
  the client's.
- One `scope` line appears for each set of entries that share an address, and for
  each entry inside a listed range. A host you listed by name and by IP that has no
  `scope` line did not resolve to that IP from the scanning host.
- `plan` counts the actions: one nmap per address or range, then httpx, ffuf and
  nuclei once per listed hostname (and per IP, as `name_and_ip` decides). httpx probes the open TCP ports that nmap scan finds there, so its line says
  where its ports come from, not which. ffuf requests the wordlist's paths on the HTTP(S)
  services httpx confirms for the same name, so its line says where its services come from
  and names the wordlist and its entry count. nuclei's line says the same of its
  services; when httpx confirms none, nuclei still runs, and for web services tries only
  ports 80 and 443.
- Each numbered line is one action, in the order the run takes them: tool, target, the
  address it would scan, its parameters (redacted as in the audit log), its risk, and
  what the run would decide before the tool runs: `allowed`; `needs approval` with the
  reasons (you will be asked during the run); `refused` with the reason (for example a
  destructive action, an nmap scan too slow for `max_rps`, `profile_too_slow`, or an
  action that would not finish in the time left if it started now, `window_too_short`);
  or `denied at the gate` with the reason (outside the window, or out of scope).
  Each action is judged as if it started now: later actions start later, so one shown
  as allowed can still be refused as `window_too_short` when the run reaches it.
- The last count line totals those decisions. The rate cap and your answers to the
  approval prompts are decided only when the run reaches each action.

Before the window opens, `op06d plan` resolves nothing: it says
`dns: not resolved: the window is not open, ...`, plans every entry on its own (no
address grouping, no `scope` lines, each hostname `(not resolved)`) and shows every
action `denied at the gate` with the window's start. Run it again inside the window to
see the addresses and the grouping the run will use. After the window has closed it
shows the same, with the window's end. For
[`examples/engagement.yaml`](../examples/engagement.yaml), whose window is in the past:

```
preflight: acme-saas-external-2026-11, fixed planner; nothing is sent to the targets and nothing is written
window: closed, ended 21d20h ago (at 2026-11-10T06:00:00+00:00)
intensity: max_rps=20 approve_ports_over=1000 name_and_ip=once destructive=false
dns: not resolved: the window is not open, so no name was resolved and entries are not grouped by address
plan: 2 nmap + 1 httpx + 1 ffuf + 1 nuclei
[1/5] nmap app.acme.com (not resolved) profile=service risk=ACTIVE_RECON: denied at the gate: outside authorized window (at or after end 2026-11-10T06:00:00+00:00)
[2/5] httpx app.acme.com (not resolved) probe the open TCP ports nmap found for this address in this run risk=ACTIVE_RECON: denied at the gate: outside authorized window (at or after end 2026-11-10T06:00:00+00:00)
[3/5] ffuf app.acme.com (not resolved) discover GET paths on the HTTP(S) services httpx confirmed for this target in this run, wordlist SecLists web paths (7411 entries) risk=ACTIVE_RECON: denied at the gate: outside authorized window (at or after end 2026-11-10T06:00:00+00:00)
[4/5] nuclei app.acme.com (not resolved) defaults risk=ACTIVE_RECON: denied at the gate: outside authorized window (at or after end 2026-11-10T06:00:00+00:00)
[5/5] nmap 203.0.113.0/28 profile=service risk=ACTIVE_RECON: denied at the gate: outside authorized window (at or after end 2026-11-10T06:00:00+00:00)
5 actions: 0 allowed, 0 need approval, 0 refused, 5 denied at the gate
op06d run decides each action again when it runs it, and also applies the rate cap and asks for the approvals listed.
```

With the LLM planner, pass the same planner options you will give `run` (for example
`--planner llm --llm-provider local` and the endpoint options, or `--planner llm` with
`--model-profiles` and `--planner-profile`). The preflight checks
them as `run` does, without calling the model or needing an API key, and shows the
window, the intensity, the model, its provider, endpoint host and context size, for a
provider that is not local that findings will be sent to it, the run limits, the scope, and
the tools the model will be offered; the actions are chosen by the model at run time.

`op06d plan` exits with status 0 when it printed the plan, even if actions would be
denied, and with status 2 and one `error: ...` line for an invalid engagement file or
options, as `run` does.

When you start the run (step 5), it resolves the names again and prints the same
preview as its run brief, from the addresses it pinned. Check the brief against this
preflight before you answer RUN NOW; if anything differs or is wrong, answer EXIT.

### The launch checks: op06d preflight

`op06d preflight` runs the checks before a run in this order, every time, and stops at
the first one that is not PASS; the checks after it are shown `not run`:

1. `engagement`: the file loads and validates, and the window is open now. It shows
   `client`, `signed_scope_ref`, `authorized_by`, the window and the file's SHA-256.
   An invalid file, or a window not open yet, closed or unusable, is FAIL, with the
   times.
2. `output`: `--out` is usable by the run's own rules (writable, and in the image on a
   mounted volume), its writer lock is free
   ([One run per output folder](#one-run-per-output-folder)), and an existing audit log
   verifies. A damaged log is FAIL, with the `op06d audit recover` command
   ([Recover a damaged audit log](#recover-a-damaged-audit-log)). Preflight holds the
   writer lock while it runs.
3. `openvas`, only when the plan includes openvas: the plugin's own readiness check
   ([openvas-tool.md](openvas-tool.md#readiness)): no feed loading, the scanner
   answering, VTs loaded. Not ready is FAIL; gvmd not answering is INCONCLUSIVE. It
   creates nothing on gvmd.
4. `egress`, only when a tool in the plan uses the egress gateway: both sockets set in
   `tool_options.openvas`, the gateway answers its status, and it holds no list. A
   list still held is FAIL, naming the run that holds it and how to close that run;
   a gateway that does not answer is INCONCLUSIVE. Only the gateway's status is asked:
   nothing is loaded or cleared, and the egress probe is not used.
5. `plan`: the preview `op06d plan` prints, with the plan's SHA-256, computed as the
   run brief computes it: when the plan is the same, the brief's `plan sha256` is the
   same value. With the fixed planner it is PASS when every action is allowed or needs
   approval (the approvals are listed), FAIL when no action could run, and
   INCONCLUSIVE when some are refused or denied, listed. `--accept-refused` accepts
   those: the check is then PASS, and the record says so. With the LLM planner it is
   PASS when the planner settings validate; the actions are chosen at run time. With a
   model profile it also reads the profile's key, without sending it: a missing variable
   or file, or a key that cannot be used, is FAIL.

Preflight sends nothing to a target, calls no model and starts no tool. Inside the
window it resolves names as `op06d plan` does, so give it the same network options as
the run. It exits 0 when every check is PASS (or does not apply), 1 on a FAIL, 2 on an
INCONCLUSIVE, and 3 when it could not start (bad arguments or options); an invalid
engagement file is a FAIL of check 1. Each invocation saves its events as a new file,
`out/launch/<engagement>.preflight.<time>.json`, also when it stops early; when the
output folder itself is unusable it says that no record was saved. `--json` prints one
JSON object per event and nothing else on stdout. It takes the same template and
planner options as `op06d plan`.

It needs the engagement file and `out` (read-write). bash (Linux):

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

With OpenVAS, add the three mounts the run has: gvmd's socket volume, the egress
sockets' volume and the GMP password file
([container.md](container.md#openvas-greenbone)).

**Expected output** (the lab; your times and hashes differ):

```
preflight: 5 checks, in order; the first that is not PASS stops the sequence
[1/5] engagement: the engagement file validates and its window is open
  PASS
  engagement: rc-lab-2026-11 (engagement.yaml)
  client: OP-06D lab (self-owned, isolated)
  signed_scope_ref: LAB-INTERNAL-NOT-A-CLIENT
  authorized_by: operator@example.com
  window: 2026-12-22T23:38:44+00:00 to 2026-12-23T03:43:44+00:00
  sha256: 3b19ee2e42a6ab152ccc7fc27aa3460b4df2a25d162a430b2df88ab2e03033bb
  window now: open, closes in 3h59m (at 2026-12-23T03:43:44+00:00)
[2/5] output: the output folder is usable, its writer lock is free and its audit log verifies
  PASS
  output folder: /out is writable and on a mounted volume
  writer lock: free; held by this preflight until it ends (/out/op06d.lock)
  audit log: none yet for rc-lab-2026-11; the run starts one at /out/audit/rc-lab-2026-11.audit.jsonl
[3/5] openvas: not applicable: the plan includes no openvas action
[4/5] egress: not applicable: no tool in the plan uses the egress gateway
[5/5] plan: the plan: what the run would do
  PASS
  preflight: rc-lab-2026-11, fixed planner; nothing is sent to the targets, and the only file written is preflight's own record in the output folder's launch/
  ...
  8 actions: 8 allowed, 0 need approval, 0 refused, 0 denied at the gate
  op06d run decides each action again when it runs it, and also applies the rate cap and asks for the approvals listed.
  plan sha256: 13d6bd65b9b1052025dc88eb6552577c4a3d83ea7a77bb33239bcc0628267666 (the run brief shows the same value when the plan is the same)
  approvals the run will ask for: none
result: PASS (exit 0)
record: /out/launch/rc-lab-2026-11.preflight.20261222T234348363058Z.json
```

A check that is not PASS is followed by `next:` lines saying what to do. The checks by
eye above, and `op06d plan`, stay the way to see each piece on its own.

### The host launcher: check

The host launcher (step 2) adds the checks only the Docker host can make, and runs
`op06d preflight` last. Run it from the working directory, inside the window and at most
30 minutes before the run:

bash / zsh:

```bash
python3 op06d_launcher.py check --image ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 --engagement engagement.yaml --out out
```

PowerShell 7:

```powershell
python op06d_launcher.py check --image ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 --engagement engagement.yaml --out out
```

It runs these checks in this order and stops at the first one that is not PASS:

1. `engagement`: Docker answers, the image is on this host and has the launcher's
   version, and the engagement file validates in it (`op06d launch-info`). A window that
   is not open now is FAIL.
2. `stack`: the image's ID. When the engagement enables openvas, also: ospd-openvas,
   gvmd, the egress gateway and the egress probe are running; the gateway and the probe
   run the same image as `--image`; the two socket volumes and the GMP password file
   exist, and are where the engagement expects them inside the container. On Linux and
   macOS the password file must be mode 0600.
3. `planner`, only with `--planner-profile`: the engagement allows the profile's
   provider, and its key can be reached: the variable is passed with `--env`, or the file
   is given with `--planner-key` and op06d may read it in the container. The key itself
   is not read here.
4. `isolation`, only when the engagement enables openvas: ospd-openvas reaches the
   egress gateway and nothing else, and the gateway lets nothing through
   ([openvas-tool.md](openvas-tool.md#the-launchers-isolation-check)). It does not try
   the internet or the Docker host.
5. `preflight`: `op06d preflight`, with its own checks shown indented.

The launcher never starts, stops, pulls or recreates a container or an image that is
not its own: when something is missing it stops and shows the command. Each op06d
command it runs is a throwaway container.

| Option | What it is |
|---|---|
| `--image` | the image, by digest, already pulled |
| `--engagement`, `--out` | the engagement file, and the run's output folder, which must exist |
| `--gmp-password FILE` | the file with the GMP password, mounted where `tool_credentials.openvas.source` names it |
| `--model-profiles FILE`, `--planner-profile NAME` | the model profiles file, mounted read-only, and the profile that plans the run; they need `--planner llm` after `--` |
| `--planner-key FILE` | the file with the profile's key, mounted read-only where the profile's `key: file:...` names it |
| `--network NAME` | the Docker network of preflight and the run; by default `host` on Linux and Docker's own default on Windows and macOS |
| `--env NAME` | passes an environment variable of your shell to op06d, by its name only (repeatable), for example `--env ANTHROPIC_API_KEY`; its value is never shown or saved |
| `--json` | one JSON object per event on stdout, and nothing else |

Options after `--` go to op06d, for example
`-- --planner llm --llm-provider anthropic --format both`. Write each option's name in
full. Planner and template options go to preflight and to the run, the run's own options
(`--format`, `--quiet`, `--activity`, ...) to the run, and `--accept-refused` to
preflight. `--engagement`, `--out`, `--json`, `--model-profiles`, `--planner-profile`,
`--run-now` and `--control` are refused there.

To plan with a [model profile](llm-planner.md#model-profiles), add these to `check`,
`run` or `all`. For a key in an environment variable (`key: env:SOME_API_KEY`):

```
--model-profiles model-profiles.yaml --planner-profile some-cloud --env SOME_API_KEY -- --planner llm
```

For a key in a file (`key: file:/run/secrets/model-key`), mode 0600 on the host:

```
--model-profiles model-profiles.yaml --planner-profile some-cloud --planner-key model-key -- --planner llm
```

With OpenVAS on Linux, name the password file:

bash (Linux):

```bash
python3 op06d_launcher.py check --image ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 --engagement engagement.yaml --out out --gmp-password gmp-password
```

On Docker Desktop for Windows a mounted file is readable by all inside the container, and op06d
refuses such a password file: use `source: env:NAME` in the engagement file there, and
pass `--env NAME`. The same holds for a model profile's key file: use `key: env:NAME`.

It exits 0 when every check is PASS (or does not apply), 1 on a FAIL, 2 on an
INCONCLUSIVE and 3 when it could not start. Each invocation saves a new file,
`out/launch/<engagement>.launcher-check.<time>.json`, with the engagement file's SHA-256,
the image ID, the options and every event. It never holds a credential or an
environment variable's value.

The launcher has no option for `--group-add`: when gvmd's socket is open to its group
only, use the manual commands
([container.md](container.md#openvas-greenbone)).

## 5. Run and monitor

Run from the working directory holding `engagement.yaml` and `out`. Every command here
uses `-it`: the run asks you EXIT / RUN NOW before its first action ([The run
brief](#the-run-brief)), and a prompt needs a terminal on both stdin and stdout.

**With the host launcher.** `run` needs the latest `check` record of this engagement in
`out` (step 4) to be PASS and at most 30 minutes old, and the engagement file, the image,
the options, the container settings and, with a planner profile, the profile and the model
profiles file to be the ones it checked. It hashes the
files again just before the container starts. Any difference stops it, and
nothing is sent.

bash / zsh:

```bash
python3 op06d_launcher.py run --image ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 --engagement engagement.yaml --out out
```

PowerShell 7:

```powershell
python op06d_launcher.py run --image ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 --engagement engagement.yaml --out out
```

`all` runs the check, the run and postflight, in that order:

bash / zsh:

```bash
python3 op06d_launcher.py all --image ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 --engagement engagement.yaml --out out
```

PowerShell 7:

```powershell
python op06d_launcher.py all --image ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 --engagement engagement.yaml --out out
```

The run is attached to your terminal: you answer EXIT / RUN NOW, and any approval, as
below. Without a terminal the launcher stops before it starts the run, and it refuses
`--run-now`. Ctrl+C goes to op06d ([Stopping a run](#stopping-a-run)), and the launcher
stays until the container has ended. On Linux the run gets host networking and the
`NET_RAW` and `NET_ADMIN` capabilities, as in the commands below.

When you answer EXIT, `all` says that nothing was run, does not run postflight and exits
3. After any other end of the run, a failed or stopped one included, it runs postflight.
It exits 0 when the run ended with 0 and postflight is PASS, 1 when the run failed or was
stopped or postflight is FAIL, and 2 when postflight is INCONCLUSIVE. `run` alone runs no
postflight (step 6). Each saves its record as
`out/launch/<engagement>.launcher-run.<time>.json`.

The commands below start the run without the launcher.

**Fixed planner** (the default).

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

**LLM planner.** The model may propose actions that wait for your approval: those at
or above the approval threshold (for example nmap's `aggressive` profile or intrusive
nuclei tags), and nmap scans of more ports per host than `intensity.approve_ports_over`
(1000 by default, so `full` and `ports: 1-65535` ask). The approval prompt, like the
run brief's, appears only when the run's stdin and stdout are both terminals. Without
`-it`, or with `--non-interactive`, every such action is declined without a prompt. The fixed
planner's scans need no approval with the default.

For the hosted provider, pass the API key with `--env-file`: a file readable only by
you, holding the line `ANTHROPIC_API_KEY=<your key>`, here `anthropic.env` in the
working directory. The engagement must list `anthropic` in `planner.allowed_providers`.

bash (Linux):

```bash
docker run --rm -it \
  --network host \
  --cap-add NET_RAW --cap-add NET_ADMIN \
  --user "$(id -u):$(id -g)" \
  --env-file anthropic.env \
  -v "$PWD/engagement.yaml:/work/engagement.yaml:ro" \
  -v "$PWD/out:/out" \
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 \
  run --engagement engagement.yaml --out /out --planner llm --llm-provider anthropic
```

PowerShell 7:

```powershell
docker run --rm -it `
  --env-file anthropic.env `
  -v "${PWD}/engagement.yaml:/work/engagement.yaml:ro" `
  -v "${PWD}/out:/out" `
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 `
  run --engagement engagement.yaml --out /out --planner llm --llm-provider anthropic
```

bash / zsh (macOS):

```bash
docker run --rm -it \
  --env-file anthropic.env \
  -v "$PWD/engagement.yaml:/work/engagement.yaml:ro" \
  -v "$PWD/out:/out" \
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 \
  run --engagement engagement.yaml --out /out --planner llm --llm-provider anthropic
```

A local model (Ollama) keeps findings on the host. On Linux, check where Ollama
listens first:

bash (Linux):

```bash
ss -ltn | grep 11434
```

With host networking, the default endpoint reaches an Ollama listening on
127.0.0.1:11434:

bash (Linux):

```bash
docker run --rm -it \
  --network host \
  --cap-add NET_RAW --cap-add NET_ADMIN \
  --user "$(id -u):$(id -g)" \
  -v "$PWD/engagement.yaml:/work/engagement.yaml:ro" \
  -v "$PWD/out:/out" \
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 \
  run --engagement engagement.yaml --out /out --planner llm --llm-provider local
```

On a Linux host set up for the lab's local model relay, Ollama is bound to the
`docker0` bridge address, not loopback (see
[lab/model-relay.md](../lab/model-relay.md#ollama-on-the-host-native-linux-eg-kali),
"Ollama on the host (native Linux, e.g. Kali)"), so `ss` shows that address, normally
`172.17.0.1:11434`. The run must name that address as the endpoint and allow it as a
private IP:

bash (Linux):

```bash
docker run --rm -it \
  --network host \
  --cap-add NET_RAW --cap-add NET_ADMIN \
  --user "$(id -u):$(id -g)" \
  -v "$PWD/engagement.yaml:/work/engagement.yaml:ro" \
  -v "$PWD/out:/out" \
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 \
  run --engagement engagement.yaml --out /out --planner llm --llm-provider local \
  --llm-endpoint http://172.17.0.1:11434 --llm-allow-private 172.17.0.1
```

On Docker Desktop the host is `host.docker.internal`, 192.168.65.254 on current
versions ([container.md](container.md#windows-and-macos-docker-desktop) shows how to
check), and the endpoint must be an IP literal:

PowerShell 7:

```powershell
docker run --rm -it `
  -v "${PWD}/engagement.yaml:/work/engagement.yaml:ro" `
  -v "${PWD}/out:/out" `
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 `
  run --engagement engagement.yaml --out /out --planner llm --llm-provider local `
  --llm-endpoint http://192.168.65.254:11434 --llm-allow-private 192.168.65.254
```

bash / zsh (macOS):

```bash
docker run --rm -it \
  -v "$PWD/engagement.yaml:/work/engagement.yaml:ro" \
  -v "$PWD/out:/out" \
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 \
  run --engagement engagement.yaml --out /out --planner llm --llm-provider local \
  --llm-endpoint http://192.168.65.254:11434 --llm-allow-private 192.168.65.254
```

To use a [model profile](llm-planner.md#model-profiles) instead of the `--llm-*`
options, mount the profiles file read-only
(`-v "$PWD/model-profiles.yaml:/work/model-profiles.yaml:ro"`), pass the profile's key
with `--env-file` or a read-only mount at the path its `key: file:...` names, and end the
command with
`--planner llm --model-profiles model-profiles.yaml --planner-profile <name>`. The
engagement's `planner.allowed_providers` must list the profile's provider.

Models, context size and the run limits (`--max-actions`, `--max-wall-clock`,
`--max-cost-usd` and the rest) are in [llm-planner.md](llm-planner.md#flags).

### The run brief

After its start-up lines (`run`, `dns`, `scope`, `plan`) and before the first action,
`op06d run` always prints the run brief: the same preview `op06d plan` prints (step 4),
built from the run's own plan and the addresses the run pinned. The previewed actions
are the actions the run takes, in that order, with those targets, addresses and
parameters. With the LLM planner the brief shows the window, the model, its provider and
endpoint host, the limits, the scope and the tools offered to the model, as `op06d plan`
does; for a provider that is not local, a `data:` line says that findings about the
client's systems will be sent to it. Nothing has been
sent to the targets, and the model has not been called. With OpenVAS in the plan,
the brief ends with `egress:` lines: the allowlist loaded on the egress gateway, the
egress check's verdict and one `egress probe:` line per probe
([OpenVAS scans](#openvas-scans)). Then it asks:

```
EXIT / RUN NOW? Type run and press Enter to RUN NOW. exit, Enter, or no answer within 120s EXITs, and nothing is run. [EXIT]:
```

Read the brief, check it against your preflight and the authorization, and type `run`
to start the actions. On Linux and macOS the answer can be edited as in a shell:
Backspace, Delete and the arrow keys work and show what they do (there is no history,
so the Up key does not bring back an earlier answer). Where line editing is not
available (Windows), Backspace and Delete still correct the answer, even when the
terminal shows them as `^H` or `^?`. The decision line repeats your answer as it was
read, quoted and cut to 40 characters, for example
`RUN NOW from prompt (answer: "run")`. EXIT is the default: `exit`, Enter, no answer within
`--approval-timeout` seconds (120 by default), EOF, or no terminal on stdin or stdout
ends the run with nothing sent to the targets and no model called. Any other answer is
said back with the answers the prompt accepts, and the prompt is asked again within
the same timeout ([Answering the prompts](#answering-the-prompts)). On EXIT:

- the audit log gets a `run_brief` entry with `"allowed":false`, why the run ended
  and your answer as read (for example `EXIT: the operator answered exit; nothing was
  run (answer: "exit")`), and the plan the brief showed;
- the run is closed in the evidence store with status `exited`, which `op06d runs` and
  the summary (`status: exited (EXIT at the run brief; nothing was run)`) show;
- the report is written: its Executive Summary says the run was not started, and its
  Limitations list why and each action of the plan as not run;
- op06d exits with status 3.

RUN NOW is a `run_brief` entry with `"allowed":true`, where the answer came from
(`prompt` or `--run-now`), the answer as read (`answer_read`, for an answer at the
prompt), whether typed-ahead input was discarded and how many times the prompt was
asked again (`typed_ahead_discarded`, `reasks`) and the plan it covered: the action count, each previewed
action (tool, target, pinned addresses, parameters, decision) and the SHA-256 of that
list (`plan_sha256`). The run then goes on as it would have; each action is still
decided by the gate when it runs, and approvals are still asked for.

Ctrl+C (or `docker stop`) at the prompt stops the run as at any other time
([Stopping a run](#stopping-a-run)): nothing runs, the run is closed as `interrupted`
with every action of the plan listed as not run, and op06d exits with status 130 (143).

With [`--control`](#letting-another-process-stop-the-run---control) the brief asks for a
one-time code instead of `run`.

RUN NOW does not open the window: outside it every action is refused at the gate, nothing
is sent, and the report records that. The end of such a run, for
[`examples/engagement.yaml`](../examples/engagement.yaml):

```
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

**Unattended runs.** A run started from a script, CI or `docker run` without `-it` has
no terminal to answer on. Add `--run-now` to answer RUN NOW in advance; the brief is
still printed and the `run_brief` entry records `"source":"--run-now"`. Without it the
run prints the brief and
`nothing was run: EXIT / RUN NOW needs a terminal on stdin and stdout; add --run-now to run unattended`,
and exits with status 3. `--run-now` answers only the brief: approvals are still
asked for on a terminal, and `--non-interactive` (or no terminal) still declines every
action that needs approval.

bash (Linux):

```bash
docker run --rm \
  --network host \
  --cap-add NET_RAW --cap-add NET_ADMIN \
  --user "$(id -u):$(id -g)" \
  -v "$PWD/engagement.yaml:/work/engagement.yaml:ro" \
  -v "$PWD/out:/out" \
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 \
  run --engagement engagement.yaml --out /out --run-now
```

### Answering the prompts

The run brief, each approval and `op06d runs --close` ask the same way. A tool
without a packets-per-second cap (OpenVAS) is never asked about at run time: the
engagement file pre-approves it (`intensity.allow_uncapped`) or it is refused.

- **Typed-ahead input is discarded.** When stdin is a terminal, whatever was typed
  before the question appeared (while a tool was running, say), including an
  unfinished line, is thrown away just before the prompt is printed. Only an answer
  typed after the prompt appears counts, so a stray `y` or `run` typed earlier can
  neither approve an action nor start a run.
- **Only the prompt's answers are accepted**, trimmed and in any case: `run` or `exit`
  at the run brief, `y`, `yes`, `n` or `no` at an approval, `close` at
  `op06d runs --close`. Anything else is said back, for example
  `not accepted (answer: "garbage"); answer y or n (Enter denies). Approve? [y/N]:`,
  and the prompt is asked again. The timeout covers all the asking: it is not
  restarted by a re-ask.
- **Enter, EOF and the timeout keep their safe meaning**: EXIT at the run brief, decline
  at an approval, not closed at `op06d runs --close`.
- **Ctrl+C** at a prompt stops the run as it does anywhere else
  ([Stopping a run](#stopping-a-run)).
- **With `--control`**, the run brief and each approval ask for the one-time code the
  prompt shows, in any case, instead of `run` or `y`. `n`, `no`, `exit`, Enter, EOF and the
  timeout keep their safe meaning. A wrong code is asked again; the third one ends the
  prompt as EXIT or declined.
- **No terminal on stdin** (piped input): nothing is discarded, as there is no
  terminal buffer; the answers are otherwise read the same way. `op06d run` and
  `op06d runs --close` ask only on a terminal (use `--run-now` or `--yes` in
  scripts), and without a terminal every action that needs approval is declined.

The audit entry of each prompt (`run_brief`, `approval`, `run_recovered`,
`remote_tasks_recovered`) records the answer as read (`answer_read`), whether
typed-ahead input was discarded (`typed_ahead_discarded`: true or false; null when
stdin was not a terminal) and how many times the prompt was asked again (`reasks`).
`run_brief` and `approval` also record where the answer came from (`channel`: `cli`, for
the terminal and the command line) and the OS user op06d runs as (`principal`). For an
answer [from the browser](#run-from-the-browser), `channel` is `web`, `principal` is null,
and `claimed_channel` and `claimed_principal` hold who the web UI says it is. For a
prompt with a one-time code, `answer_read` is null, and `code_ok`, `attempts` (the codes
typed) and `outcome` (`accepted`, `declined`, `empty`, `eof`, `timeout` or `wrong_codes`)
say how it ended; neither the code nor a wrong one is recorded.

### What the console shows

A run prints its activity stream: one line per event as it happens, each starting with
the UTC time and the kind of event. This is how you monitor a run. The run brief is
printed as it is, without time or kind. A fixed-planner run in the lab, answered `run`:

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
```

The first line carries the `run_id`, before any action: note it, it names the run in the
evidence store and in the report's file name. The fixed planner labels its steps
`[n/total]`; the LLM planner labels them `step n`. The kinds:

| Kind | Shows |
|---|---|
| `run` | run_id, engagement, planner (and provider/model), window end and limits |
| `planner` | LLM planner: provider, model, profile, endpoint (local or hosted), its host, format and context; the model reporting the objective met; a model failure |
| `dns` | a hostname resolved and pinned for the run |
| `scope` | fixed planner: entries that share an address, and how they are scanned |
| `plan` | fixed planner: the action totals |
| `egress` | OpenVAS's egress gateway: the allowlist loaded or not, each egress check with its verdict (`PASS`, `FAIL` or `INCONCLUSIVE`) and probes, and the list cleared at close; red when it refuses OpenVAS. In JSONL, `phase` and `sha256` |
| `brief` | your answer at the run brief: `RUN NOW from prompt (answer: "run")` (or `from --run-now`) with the action count and the first 12 characters of the plan's SHA-256, or `EXIT from ...` with why nothing was run |
| `propose` | LLM planner: the proposed action (tool, target, parameters) and the model's reason |
| `invalid`, `repeat` | LLM planner: a reply that was not a valid action; a refused action proposed again |
| `gate` | the gate's decision: `allowed` (with `(needs approval: ...)` when the action waits for you), `DENIED` with the reason, or `rate limited` |
| `approve` | an approval request (what, its risk, why it needs approval and the planner's reason), then your answer: `approved` or `declined`, with the answer as read |
| `start` | an action starts: tool, target, the pinned IP, its parameters (`defaults` if none), what it takes from the run (httpx: `open_tcp_ports=5000`; ffuf: `http_services=http://172.31.77.14:5000`) and risk |
| `running` | every 60 seconds while a tool runs: how long it has been running |
| `done` | an action finished: `ok`, how long it took and its findings by severity |
| `error` | an action ran and failed: its error code (for example `timeout`, or `deadline_reached`) and how long it took |
| `deadline` | an action stopped at its deadline: `stopped at the authorization window end (<time>) after <n>s` (or `the run wall-clock end` with the LLM planner); its `error` line follows |
| `flag` | tool output looked like an instruction to the planner (it is treated as data) |
| `health` | target health: `TARGET DEGRADED <address> (<target>) during <step> <tool>: <signals>; <probe>. Quarantined: OP-06D sends it nothing more in this run. Call the client's stop contact now.` in red, or `target suspect: ...` in magenta when a confirmation probe found it still answering ([A target degrades during the run](#a-target-degrades-during-the-run)). In JSONL, `address` and `signals` (the signal codes) |
| `probe` | the target health confirmation probe's gate decision: `allowed confirmation probe of <address> (tcp connect to <ports>)`, or `DENIED ...` with the reason. In red, a watchdog round that got no answer or a refusal while a long action ran: `[<step>] watchdog round <n> of <address> (<tool> running <time>): <port and HEAD results>` ([A target degrades during the run](#a-target-degrades-during-the-run)) |
| `scan` | OpenVAS: `remote task <id> started` with its scan config and limits, and `remote task <id> finished` with its result count |
| `stop` | a stop: the signal received, the action stopped, and the run closed as `interrupted`; also an OpenVAS scan stopped before it finished (at the deadline the kind is `deadline`) |
| `warning` | gvmd did not confirm that an OpenVAS scan stopped: it may still be running; stop it in Greenbone ([OpenVAS scans](#openvas-scans)) |
| `end` | LLM planner: why the loop stopped, with its iteration, action and token counts |
| `merge` | the run is being closed: how many findings the tools reported, how many the report shows after duplicates are merged, how many merged findings that makes, and the rule file's name and version, for example `merge    27 findings from the tools, reported as 26 (1 merged finding(s), finding_merge.json version 3)` ([Merged findings](#merged-findings)) |
| `audit` | any other audit entry: its event and reason. At close, `finding_adjusted` for each finding the HTTP-without-TLS rule changes (old and new severity and category, and the rule); during the run, `finding_rerecorded` when a later action records a finding again with different content (the fields that differ). In JSONL, `finding_id` names the finding |
| `report` | the report written (HTML, and PDF if asked for) |

Every line except `plan`, the run brief, `start`, `running`, the approval request and `report` is an
audit log entry as it is written, with that entry's time; the finding counts on a
`done` line come from the normalized results, before the run-end rating of web
services served over HTTP without TLS and before duplicate findings are merged; the
summary shows the counts the report shows, rated and merged. Text from targets and from the model
is shown without control characters or terminal escape sequences, long values are
cut short with `...`, and secrets are redacted as in the audit log. Colour is used
only when the output is a terminal and `NO_COLOR` is not set; lines are never
rewritten, so `docker logs` and a pipe show the same text.

When an action needs your approval, the stream prints the request, then the prompt
below; nothing else is printed while the prompt waits.

The run ends with a summary like this one (lab quick start, Docker Desktop):

```
run_id: 19e0b40c-6e47-405f-b007-997017c6a2d3
status: completed
actions: executed=8 denied=0 declined=0 tool_errors=0
findings by severity: info=23, low=2, medium=1
report (html): /out/rc-lab-2026-11-19e0b40c-6e47-405f-b007-997017c6a2d3.html
evidence store: /out/evidence.db
audit log:      /out/audit/rc-lab-2026-11.audit.jsonl
```

An LLM run adds `planner: llm (termination: <reason>)` after the `status:` line; the
reasons are in [llm-planner.md](llm-planner.md#flags). An LLM run that the planner
ended before its objective for a reason other than a run limit (the window, the model,
the gate or the audit log) shows `status: incomplete (the planner ended before its
objective: <reason>)`. A stopped run shows
`status: interrupted` ([Stopping a run](#stopping-a-run)), and a run that ended at the
brief `status: exited (EXIT at the run brief; nothing was run)` ([The run
brief](#the-run-brief)). A run that quarantined every in-scope address shows
`status: targets_degraded (every in-scope address was quarantined as degraded; the
run ended. Read Target disruption in the report)`
([A target degrades during the run](#a-target-degrades-during-the-run)). `denied` counts refused
actions (window, scope, rate, destructive or invalid), `declined` actions you did not
approve, `tool_errors` actions that ran and failed. The paths are inside the container: `/out` is your `out` directory.

Two options of `op06d run` change the stream:

- `--quiet`: no stream. The run prints `run_id: <id>`, the `scope:` and `plan:` lines,
  the run brief and a `brief: RUN NOW from ...` or `brief: EXIT: ...` line, then
  nothing until the summary.
- `--activity jsonl`: the same events as one JSON object per line, for a program to
  read. Each has `ts`, `kind`, `text` and `outcome`, `source` (`audit` or `console`), and
  for audit events `audit_seq` and `audit_event`, the entry's `seq` and `event` in the
  audit log. Each line of the run brief is a `brief` event with `source` `console` and
  its `line_no`; the answer is a `brief` event from the `run_brief` entry, with
  `outcome` `run_now` or `exit` and `answered_by`. The EXIT / RUN NOW prompt is written
  to stderr, so stdout stays one JSON object per line. The summary that follows is the same.

A problem found before any action (an invalid engagement file, a refused planner or
provider, an unusable output directory, a severity mapping that cannot be loaded)
prints one `error: ...` line and exits with status 2.

An internal error during the run (the audit log or the evidence store cannot be
written, or any other failure of op06d itself) stops the run: op06d closes it as
`failed`, writes the report of what was stored before the error, writes a `run_failed`
entry to the audit log if it still accepts writes, and prints one line, for example
`error: internal error: OperationalError: database or disk is full; run <run_id> was
closed as failed; report: /out/<engagement>-<run_id>.html`, then exits with status 1.
If op06d cannot close the run either, it prints a line saying so with the command that
closes it later ([Closing a run left running](#closing-a-run-left-running)), and the
run stays `running`.

The exit statuses of `op06d run`: 0 for a run that finished (whatever its actions'
outcomes: `completed`, `incomplete` or `targets_degraded`), 1 for an internal error, 2 for a problem found
before any action, 3 for EXIT at the run brief, 130 or 143 for a stop.

If the evidence store in `out` holds a run that is still recorded as `running`, `op06d
run` prints a line for it before the run brief and then goes on:
`notice: run <run_id> (started <time>) is recorded as running in /out/evidence.db. If
no op06d process is still using it, close it with: op06d runs --db /out/evidence.db
--close <run_id>`. Nothing is done to that run
([Closing a run left running](#closing-a-run-left-running)).

#### Approvals

An action waits for your approval when either is true:

- its risk is at or above the approval threshold (INTRUSIVE): nmap's `aggressive`
  profile or intrusive NSE categories, intrusive nuclei tags. The reason shown is
  `risk INTRUSIVE` (or `risk EXPLOIT`);
- its tool asks for it: an nmap call that scans more ports per host than
  `intensity.approve_ports_over` (default 1000), whatever its risk, for example
  `65535 ports > 1000` for the `full` profile or `ports: 1-65535`.

You are asked only about actions that would run if you approved them. Before the
prompt, an action must pass parameter validation, the destructive check, its tool's
own refusal (nmap: `profile_too_slow`, a scan too slow for the engagement's
`max_rps`) and the gate's scope, window and rate checks; an action refused by any of
these is refused without a prompt.

An action can need approval for both reasons; all of them are shown. The prompt
looks like this, with the action's values; only `y` or `yes` approves; `n`, `no`,
Enter, EOF or no answer within `--approval-timeout` (120 s by default) declines. Any
other answer is said back and the prompt is asked again within the same timeout. The
answer is edited as at the run brief ([The run brief](#the-run-brief)), and input typed
before the prompt appeared is discarded ([Answering the prompts](#answering-the-prompts)):

```
--- OP-06D: operator approval required ---
iteration : <n>
tool      : <tool>
target    : <target>
parameters: <parameters>
risk      : <risk>
asked for : <why it needs approval, e.g. 65535 ports > 1000>
reason    : <the planner's reason>
Approve? [y/N] (y or n; times out after <seconds>s and denies):
```

Each request has a random id and a digest: the SHA-256 of the run, the action with its
redacted parameters, its risk and the reasons for asking, and, for the fixed planner, the
plan of the run brief. The `approval` entry holds both (`request_id`, `request_digest`).
After your answer op06d compares the action it is about to run with the one you were
asked about, and refuses it as `approval_mismatch` if it changed.

With [`--control`](#letting-another-process-stop-the-run---control) the prompt ends
differently: it shows the first 12 characters of the digest and a one-time code, and only
that code approves:

```
digest    : <first 12 characters of request_digest>
code      : <6 characters>
No answer within <seconds>s denies.
Approve? Type the code (n or Enter denies):
```

A declined action is not run, and the run goes on with the next action: the fixed
planner moves to the next one of its plan, and the LLM planner is told not to propose
the action again or a broader, louder or higher-risk variant of it against the same
target ([llm-planner.md](llm-planner.md#approvals-and-declines)). Declining does not
end the run. To end it, press Ctrl+C ([Stopping a run](#stopping-a-run)): the run
closes as `interrupted` with a report of what finished.

A declined nmap service scan in the lab, with the engagement's `approve_ports_over` set
to 100, and its prompt:

```
05:14:48Z  gate     [1/8] allowed nmap dvwa.lab (needs approval: 1000 ports > 100)
05:14:48Z  approve  [1/8] nmap dvwa.lab profile=service risk=ACTIVE_RECON (needs approval: 1000 ports > 100): recon: service scan - waiting for the operator

--- OP-06D: operator approval required ---
iteration : 1
tool      : nmap
target    : dvwa.lab
parameters: {'profile': 'service'}
risk      : ACTIVE_RECON
asked for : 1000 ports > 100
reason    : recon: service scan
Approve? [y/N] (y or n; times out after 120s and denies):
n
05:14:51Z  approve  [1/8] declined nmap dvwa.lab (needs approval: 1000 ports > 100) (answer: "n")
```

The answer is typed on the line after the prompt. The `approve` line that follows says
whether it was approved or declined and repeats your answer as it was read, after any
Backspace or Delete, quoted and cut to 40 characters; it is also the `answer_read` of the
`approval` entry in the audit log (null when nothing was answered, for example on a
timeout), beside `typed_ahead_discarded` and `reasks`. The report's Assessment Activity lists the action as `declined` with the gate reason
`deny: operator approval not granted (needs approval: 1000 ports > 100)`; an
approved one shows `...; operator approved (needs approval: ...)`. With the nmap scan
of an address declined, the httpx actions on that address have no open ports to probe and are
refused as `no_open_ports`, listed as `httpx_not_run` in Limitations, and the ffuf actions
have no HTTP(S) services to work on and are refused as `no_http_services`, listed as
`ffuf_not_run`.

### OpenVAS scans

With OpenVAS enabled:

- **Egress gateway.** Before the brief, the run loads the addresses its OpenVAS actions
  scan on the egress gateway, each behind a stand-in address on ospd-openvas's
  internal network, with the window end as expiry, and checks from ospd-openvas's
  network that nothing else is reachable. The brief shows it:

  ```
  egress: allowlist loaded on the gateway: 172.31.77.11, each through a stand-in address on ospd-openvas's network (sha256 <12 hex>, expires <window end>)
  egress check: PASS (one TCP connect to port 80 each from ospd-openvas's network: the gateway rejects stand_in and gateway, nothing else connects)
  egress probe: stand_in 172.31.78.130:80 rejected (EHOSTUNREACH)
  egress probe: gateway 172.31.78.2:80 rejected (EHOSTUNREACH)
  egress probe: public 1.1.1.1:80 rejected (ENETUNREACH)
  egress probe: neighbour 172.31.77.2:80 rejected (ENETUNREACH)
  egress probe: gateway_outside 172.31.77.30:80 rejected (ENETUNREACH)
  egress probe: host 172.31.77.1:80 rejected (ENETUNREACH)
  egress probe: target 172.31.77.11:80 rejected (ENETUNREACH)
  egress: each scanned address gets one TCP connect through the gateway, to its first open port, after RUN NOW, before its OpenVAS action
  ```

  Anything but `PASS` refuses every OpenVAS action (`egress_check_failed` or
  `egress_check_inconclusive`); a gateway that does not answer refuses them as
  `egress_gateway_unavailable`, and an engagement without the socket options as
  `egress_not_configured`. `egress: nothing answered on ospd-openvas's network: is the
  egress gateway running?` means the gateway's container is down. The other tools run
  either way. After RUN NOW, before each address's first OpenVAS action, the probe
  makes one TCP connect through the gateway to the first open port nmap found there;
  each OpenVAS action also needs the gateway to hold this run's list
  (`egress_allowlist_mismatch` otherwise). The run clears the list when it closes,
  however it ends; the gateway clears it itself at the window end.
- **Readiness.** Before it creates anything, OpenVAS's action asks gvmd whether a scan
  can run: no feed loading, the OpenVAS scanner answering, VTs loaded. If not, the
  action ends at once with `OpenVAS not ready: <why>; wait for the feed and VT load to
  finish and run again`, nothing is created on gvmd, and Limitations lists it as
  `openvas_not_run`. After Greenbone or its scanner restarts, the VTs take several
  minutes to load: wait, then run again.
- **The scan config.** OP-06D creates its scan config, `OP-06D active v<family list
  version> <short hash>`, on first use and reuses it while gvmd reports exactly the
  active tier's selection. If a config of that exact name exists and differs, the
  action fails with an error that names the config, its id and what differs; OP-06D
  never changes or deletes it. Delete or rename it in Greenbone and run again. Configs
  with any other name are left alone.
- **Failures.** When gvmd refuses a GMP call, the action's error names the call and
  gvmd's status and status text. It is in the audit log's `action_executed` entry and
  in the report's Limitations (`openvas_not_run` or `openvas_failed`).
- **Pre-approved by the engagement.** With `openvas` in `intensity.allow_uncapped`,
  nobody is asked for the missing rate cap. `op06d plan`, the run brief and the
  activity stream's `gate` line say `pre-approved by the engagement (authorized_by
  <authorized_by>, <signed_scope_ref>): openvas has no packets-per-second cap;
  max_rps=<n> sets its limits to max_checks=<c>,max_hosts=1`; the audit log has a
  `pre_approved` entry, and the report's gate reason and Methodology say the same.
  Without it in the list, `op06d plan` and the run brief show the action as `refused:
  uncapped_not_authorized: ...`, nothing reaches gvmd, and the report lists it under
  `openvas_not_run`.
- **While it runs.** The console prints `remote task <id> started` with the limits, a
  `still running` line every minute with OpenVAS's state and percent, and `remote task
  <id> finished` with the result count. The audit log has `scan_started` (with the feed
  versions and the scan config's name, id and hash), `scan_progress` and `scan_finished`.
- **Stopping.** The deadline stop asks gvmd to stop the task 60 s before the window end;
  Ctrl+C or `docker stop` asks it at once. A stopped OpenVAS task keeps the results it
  had, and the report shows them as partial. If gvmd does not confirm the stop, the
  console prints a `warning` that the remote scan may still be running, and the report's
  Limitations has `openvas_stop_not_confirmed` with the task id: stop the task in
  Greenbone, or run `op06d runs --close <run_id>` (below), which asks gvmd to stop it
  again, even for a run that is already closed.
- **Cleanup.** After the action is stored, OP-06D deletes the task, target and port
  list it created on gvmd (`scan_cleanup` in the audit log). A task gvmd has not ended
  within 30 s, and one whose stop was not confirmed, is left with its target and port
  list; delete them in Greenbone once the task has stopped. The scan config stays for
  the next run.

### A target degrades during the run

OP-06D watches each target's health from what its tools already report and,
when a target stops answering normally, stops scanning it for the rest of the
run. The signals and thresholds are in
[orchestrator.md](orchestrator.md#target-health); an engagement can make them
stricter ([engagement-parser.md](engagement-parser.md#target_health)).

The stream shows a red line the moment it happens, for example:

```
08:02:41Z  health   TARGET DEGRADED 172.31.77.11 (dvwa.lab) during [2/8] httpx: port 80/tcp, open earlier in this run, is now silent (httpx: dial tcp 172.31.77.11:80: connect: no route to host). Quarantined: OP-06D sends it nothing more in this run. Call the client's stop contact now.
```

It means the target refused, dropped or stopped answering connections it
accepted earlier in this run, its tools' requests failed in numbers, or (after a
confirmation probe found nothing answering) it slowed down badly. OP-06D may have
caused it. What happens next:

- every later action against that address is refused as
  `deny: target_degraded: ...`: `gate` lines show `DENIED` with that reason;
- the other targets carry on;
- when every in-scope address is quarantined, the run ends with status
  `targets_degraded` and writes its report.

What to do:

1. Call the client's stop contact now, with the address, the time and the tool
   on the line. Do not wait for the run to finish.
2. Do not scan the target again in this run; OP-06D will not. Re-assess it in a
   new run once the client confirms it has recovered.
3. Stop the whole run (Ctrl+C) if the client asks you to stop testing altogether
   ([Stopping a run](#stopping-a-run)).

A magenta `target suspect: ...` line means one soft signal (request errors, a time
limit, a low rate, a port that sent no answer before httpx's timeout, nuclei
stopped at its own run timeout) but the confirmation probe found the target answering: testing
continues, and the next such signal on that address quarantines it. Watch for it.

The confirmation probe is one TCP connect to each port this run saw open on the
address (at most 5), sent through the gate; its decision is a `probe` line.

While a long action runs (ffuf, nuclei, OpenVAS), the watchdog checks that its
target still answers: from 60 s in, every 30 s, a TCP connect to the ports this run
saw open there and one `HEAD /` to a web service httpx confirmed, each round through
the gate ([orchestrator.md](orchestrator.md#the-watchdog)). A round that answered
shows nothing. A round that failed shows as a red `probe` line, and when a port
refuses, or two rounds in a row get no answer, the watchdog stops the tool, for
example:

```
00:13:47Z  probe    [3/8] watchdog round 1 of 172.31.77.10 (ffuf running 1m): 3000/tcp silent, HEAD http://172.31.77.10:3000/ silent
00:14:05Z  probe    [3/8] watchdog round 2 of 172.31.77.10 (ffuf running 1m30s): 3000/tcp unreachable, HEAD http://172.31.77.10:3000/ unreachable
00:14:06Z  health   TARGET DEGRADED 172.31.77.10 (juice-shop.lab) during [3/8] ffuf: the watchdog stopped ffuf (2 round(s) in a row without an answer: round 1: 3000/tcp silent, HEAD http://172.31.77.10:3000/ silent; round 2: 3000/tcp unreachable, HEAD http://172.31.77.10:3000/ unreachable). Quarantined: OP-06D sends it nothing more in this run. Call the client's stop contact now.
00:14:06Z  error    [3/8] ffuf target_unresponsive 1m34s
```

The address is quarantined as above, and the same steps apply. A stopped local
tool's partial output is not used: the report lists what it would have covered as
not assessed. A stopped OpenVAS scan keeps the results gvmd had, marked partial
([openvas-tool.md](openvas-tool.md#a-target-that-stops-answering-during-a-scan)).

### Follow the audit log

The activity stream is built from the audit log, so you do not need to follow the log to
monitor a run. To see the raw entries as well, follow the log in a second terminal. Its
name is your engagement ID followed by `.audit.jsonl`; both commands below can be started
before the run, and pick the file up when the run creates it. Replace
`acme-saas-external-2026-11` with your engagement ID. After a recovery of the log
([Recover a damaged audit log](#recover-a-damaged-audit-log)), the run writes to the
highest-numbered segment, for example `acme-saas-external-2026-11.audit.2.jsonl`: follow
that file instead.

PowerShell 7:

```powershell
while (-not (Test-Path out/audit/acme-saas-external-2026-11.audit.jsonl)) { Start-Sleep 1 }; Get-Content out/audit/acme-saas-external-2026-11.audit.jsonl -Wait
```

bash / zsh:

```bash
tail -F out/audit/acme-saas-external-2026-11.audit.jsonl
```

Before the run starts, `tail` prints `cannot open ... No such file or directory`, then
`has appeared; following new file` once the run opens the log. To narrow the output
with `grep`, add `--line-buffered` so each line shows as it arrives.

The events, in the order a run writes them:

| `event` | Written when |
|---|---|
| `log_opened` | the run starts: the authorization, scope, intensity and objective in force |
| `run_started` | the run exists in the evidence store: `run_id`, planner and `console_allowed_providers`, the providers the [chat](#ask-about-a-run) may use for this run |
| `dns_pinned` | a hostname is resolved, once per hostname: `resolved_ips` |
| `address_group` | fixed planner: one per `scope` line |
| `planner_config` | LLM planner: role, profile name, provider, model, endpoint host, format and limits; never the key or where it is read from |
| `egress_allowlist_loaded` | OpenVAS in the plan: the addresses loaded on the egress gateway, each with its stand-in (`map`), the list's `sha256` and `expires`; `allowed` false when it was not loaded, with the `error` |
| `egress_check` | the egress check: once before the run brief (`phase` `brief`) and once per OpenVAS address after RUN NOW (`phase` `in_scope`), with the `verdict` and each probe's `result` |
| `operator_command` | with `--control`, and for a run [from the browser](#run-from-the-browser): a request in the control folder was accepted or refused (`allowed`): `request_uuid`, `command`, `outcome`, `channel` (`control`, or `web` from the browser), and who the request says it comes from (`claimed_channel`, `claimed_principal`), which op06d does not verify |
| `run_brief` | your answer at the run brief, before any action: `allowed` true for RUN NOW, false for EXIT; `parameters` hold the `decision`, its `source` (`prompt`, `--run-now`, `no terminal` or `web`), the `answer`, the answer as read (`answer_read`), `typed_ahead_discarded` and `reasks` (prompt only), `channel` and `principal` and, for the fixed planner, the previewed `plan`, its `actions` count and `plan_sha256` |
| `iteration` | LLM planner: the model's proposal for one step, an invalid reply, a repeat of a refused action, or the model reporting the objective met |
| `gate_decision` | the gate decides an action: `allowed` and `reason`. The target health probes go through the gate too: tool `target_health` for a confirmation probe, `watchdog` for a watchdog round |
| `pre_approved` | a tool without a packets-per-second cap ran without asking, because the engagement lists it in `intensity.allow_uncapped`: `engagement`, `authorized_by`, `signed_scope_ref`, the target, the `limits` its `max_rps` maps to |
| `approval` | you approve or decline an action; `parameters.answer_read` is your answer as read, `typed_ahead_discarded` whether input typed before the prompt was discarded, `reasks` how many times it was asked again; also `request_id`, `request_digest`, `channel` and `principal` ([Answering the prompts](#answering-the-prompts)) |
| `scan_started` | OpenVAS: the remote task was created and is being started: `task_id`, `config`, `endpoint`, `limits`, `deadline`, `credentials` (references only) and `facts` (the feed versions and the scan config) |
| `scan_progress` | OpenVAS: the task's `state` and `percent`, on every change and at least every 60 seconds |
| `scan_stopped` | OpenVAS: the scan was stopped before it finished: `by` (`operator`, `deadline`, `watchdog` or `error`), the partial `results` kept and `remote_stop` (`confirmed` or `not confirmed`) |
| `scan_finished` | OpenVAS: the scan finished on its own: the `results` kept |
| `watchdog_round` | the watchdog checked the target of a long action: each port's result, the HEAD's and the round's `verdict` ([A target degrades during the run](#a-target-degrades-during-the-run)) |
| `watchdog_stop` | the watchdog stopped the action because the target stopped answering: the rounds that led to it |
| `deadline_reached` | a tool was stopped at its deadline (an OpenVAS scan has `scan_stopped` with `by` `deadline` instead): the window end, or the LLM planner's wall-clock end |
| `action_executed` | an allowed action has finished: `reason` starts with `ok` or the tool's error code |
| `scan_cleanup` | OpenVAS, after the action is stored: what was `removed` from gvmd (the task, target and port list), or the `error` |
| `target_degraded` | an address was quarantined for the rest of the run: `address`, `signals`, the thresholds file and the `probe`, if one was sent |
| `target_suspect` | a soft signal on an address that the confirmation probe did not confirm; testing continues |
| `finding_rerecorded` | a later action recorded a finding the run already has, with different content: `finding_id`, `previous_action_id`, `action_id` and `changed` (the fields that differ); the report shows the latest version, and the evidence store keeps the earlier one |
| `injection_flag` | tool output looked like an instruction to the planner (it is treated as data) |
| `action_interrupted` | a stop ended the action that was running or waiting for approval (a running OpenVAS scan has `scan_stopped` and `action_executed` instead); who stopped it, as in `run_interrupted` |
| `loop_terminated` | LLM planner: why the loop stopped (`internal_error` when op06d itself failed) |
| `run_interrupted` | a stop closed the run as `interrupted`: its `channel` and `principal` (`signal` and the OS user op06d runs as, or `control` (`web` for a run from the browser) and null for an outside request, with its `claimed_channel` and `claimed_principal`), the `signal` (null for an outside request) and the time |
| `run_failed` | an internal error closed the run as `failed`: the error class and a one-line message |
| `run_recovered` | `op06d runs --close` closed a run left `running` as `crashed`: how it was confirmed and, for each tool process recorded for the run, whether it was stopped |
| `remote_tasks_recovered` | `op06d runs --close` on a run that is already closed asked its recorded remote tasks to stop again: `remote_tasks` with each outcome; the run's status stays as it was |
| `log_recovered` | `op06d audit recover` started this segment beside a damaged one; it is the first entry of every segment after the first: `previous_segment`, its `previous_sha256` and `previous_size`, `last_valid_seq` and `last_valid_hash` (the chain continues from that entry), the `damage` (`kind`, `line`, and the `offset` and `length` of the unreadable part), the new `segment`, the `reason` and who ran it (`operator`: `user`, `host`, `pid`) |
| `finding_adjusted` | the run is closed, before the merge: one entry for each finding the severity mapping's HTTP-without-TLS rule changes, written before the evidence store changes it: `finding_id`, `rule_id`, `severity` and `category` (each `[old, new]`) and `description_sha256` (`[old, new]`, null for no description); the evidence store keeps the finding as it was |
| `egress_allowlist_cleared` | the run is closing, on every exit path, or `op06d runs --close` (`by` `runs --close`): whether the gateway's list of this run was cleared (`cleared`), and its `sha256` and `map` |
| `findings_merged` | the run is closed (on every exit path, and by `op06d runs --close`), before the audit log hash is taken: `rules` (the rule file's `file`, `version` and `sha256`), `tool_findings`, `reported_findings` and `groups`, each with its `merged_id`, `rule_id` and `member_ids`; one entry per close, also when nothing was merged |

From `run_started` until the run is closed, every entry carries the run's id as
`parameters.run_id`, and so does every entry `op06d runs --close` writes for the run it
closes. `log_opened`, written before the run exists, carries none. Entries in logs
written by earlier versions carry `run_id` only on the events that named it then, and no
`channel` or `principal`; they still verify.

An allowed action and its result, from the lab quick start:

```
{"v":1,"seq":8,"ts":"2026-12-22T23:44:01.175Z","engagement":"rc-lab-2026-11","event":"gate_decision","target":"'dvwa.lab'","tool":"nmap","parameters":{"iteration":1,"params":{"profile":"service"},"run_id":"19e0b40c-6e47-405f-b007-997017c6a2d3"},"allowed":true,"reason":"allow: host in scope; within authorized window; within rate cap of 50 rps","prev_hash":"316b213fde76c62c3f1d3212d47c37ebe064679f7f44a6135857ca0095f446f9","hash":"eef6177419a6a64cef2fc75166ff0a9f9ba3dd9d1fe016b25ba424ac534a73e5"}
{"v":1,"seq":9,"ts":"2026-12-22T23:44:28.175Z","engagement":"rc-lab-2026-11","event":"action_executed","target":"'dvwa.lab'","tool":"nmap","parameters":{"iteration":1,"params":{"profile":"service"},"run_id":"19e0b40c-6e47-405f-b007-997017c6a2d3"},"allowed":null,"reason":"ok: risk=ACTIVE_RECON output=553 chars sha256=4211dde9c1c79bec71b8af2dfdd5ca325ae80c0ad13e246456ea1c58d12c5784 raw_sha256=4fb52d8f6ae35aefeceba439d629e2f03a447279477ea03f47535e232172b33b scanned_ip=172.31.77.11 deadline=2026-12-23T03:43:44+00:00 seconds_left=14379","prev_hash":"eef6177419a6a64cef2fc75166ff0a9f9ba3dd9d1fe016b25ba424ac534a73e5","hash":"d6884a0bb1a1e2719b51a8a86322ac2a1d20eb747ff425fde38e49edb4ddea11"}
```

An action refused because the window is closed, from a lab run after its window:

```
{"v":1,"seq":4,"ts":"2026-12-22T23:43:58.170Z","engagement":"rc-lab-2026-11","event":"gate_decision","target":"'dvwa.lab'","tool":"nmap","parameters":{"iteration":1,"params":{"profile":"service"},"run_id":"5b8aa7ef-8348-4d8f-afe3-9c968f401c92"},"allowed":false,"reason":"deny: outside authorized window (at or after end 2026-11-10T00:00:00+00:00)","prev_hash":"c31f1611a6cb92f3dded0fe25b92c6e627b147e85aa25c6ce9c77f77080987da","hash":"ebc8220812b3726bb21fdfbc0b7191ce6e3c56234a3348f408f9c47ded4dfcae"}
```

Other refusals are `gate_decision` entries with `"allowed":false` and a `reason`
starting `deny:`, for example:

- before the window: `deny: outside authorized window (before start <time>)`
- out of scope: `deny: host matches out-of-scope entry 'billing.acme.com'`, or
  `deny: resolved <address> is in out-of-scope <range>`
- rate: `deny: rate cap of <max_rps> rps exceeded (retry after <seconds>s)`
- destructive: `deny: action is destructive and the engagement does not permit destructive actions`
- too slow at the engagement's rate (nmap):
  `deny: profile_too_slow: profile '<profile>' scans <ports> ports per host; at max_rps <max_rps> that needs about <estimate>s, over the 3600s limit, so nmap was not started. Use the 'quick' profile, a shorter 'ports' list, or an engagement with a higher max_rps.`
  No `approval` entry follows it, even for a scan that would need approval.
- would not finish before the window end (nmap's estimate, httpx's for the open ports
  it would probe, ffuf's for the web services it would scan, or nuclei's minimum of 90 s per web service):
  `deny: window_too_short: profile '<profile>' scans <ports> ports per host; at max_rps <max_rps> that needs about <estimate>s, but only <left>s are left before the deadline, so nmap was not started. Use the 'quick' profile or a shorter 'ports' list, or plan a longer window. (deadline: the authorization window end, <time>)`
  or `deny: window_too_short: httpx needs about <estimate>s to probe <ports> port(s), but only <left>s are left before the deadline, so httpx was not started. Plan a longer window. (deadline: ...)`
  or `deny: window_too_short: ffuf needs about <estimate>s to send up to <requests> requests (<services> service(s) x <per service>) at <max_rps> per second, but only <left>s are left before the deadline, so ffuf was not started. Plan a longer window. (deadline: ...)`
  or `deny: window_too_short: nuclei needs at least 90s, but only <left>s are left before the deadline, so nuclei was not started. Plan a longer window. (deadline: ...)`
  (`needs at least 270s for 3 services` when httpx confirmed three).
  Like `profile_too_slow`, no rate slot is taken and no approval is asked for; the run
  goes on with the next action. An action that waited for your approval is checked
  again before it runs, and the reason then ends with `(after operator approval)`.
- nothing for httpx to probe: `deny: no_open_ports: nmap found no open TCP ports on <address> in this run, so httpx had nothing to probe there`,
  or `deny: no_open_ports: no port scan of <address> completed in this run, so httpx had no open TCP ports to probe there`
  when the nmap action for that address failed, was refused or did not run. No rate slot
  is taken and no approval is asked for. An httpx action that runs has
  `open_tcp_ports=<ports>` in its `action_executed` reason.
- nothing for ffuf to work on: `deny: no_http_services: httpx confirmed no HTTP(S) service on <name> (<address>) in this run, so ffuf had nothing to work on there`,
  or `deny: no_http_services: no HTTP(S) probe of <name> (<address>) completed in this run, so ffuf had no HTTP(S) service to work on there`
  when the httpx action for that name failed, was refused or did not run (`<address>`
  alone for a target given as an IP). No rate
  slot is taken and no approval is asked for. An ffuf action that runs has
  `http_services=http://<address>:<port>,...` and its wordlist (`wordlist_entries=7411
  wordlist_files=<file>@SecLists:<commit>:sha256=<sha256>:entries=<n>,...`) in its
  `action_executed` reason.
- a quarantined target: `deny: target_degraded: <address> was found degraded at <time> during <tool> on <target> (step <n>) and is quarantined for the rest of this run; ...`
  ([A target degrades during the run](#a-target-degrades-during-the-run)).
- OpenVAS without its pre-approval, or with a `max_rps` below its floor:
  `deny: uncapped_not_authorized: openvas has no packets-per-second cap and the engagement does not list it in intensity.allow_uncapped`,
  or `deny: rate_below_floor: ...`. OpenVAS without a working egress gateway: `deny: egress_not_configured: ...`
  and the other `egress_` codes in [openvas-tool.md](openvas-tool.md#egress-gateway).
- LLM planner, after the run's wall-clock end: `deny: deadline_passed: the run wall-clock end (<time>) has passed`.

A declined approval is an `approval` entry with `"allowed":false`, the reason
`operator declined <risk> action (needs approval: <reasons>)` and the reasons as a list
in `parameters.approval`; the `gate_decision` entry before it carries the same list. A tool error is an `action_executed` entry whose
`reason` starts with the error code instead of `ok`, for example `timeout`,
`host_timeout`, `host_unreachable`, `httpx_failed`, `ffuf_failed` or `nuclei_failed`; the same
code and its message appear in the report's Limitations. Every `action_executed` reason
also carries the action's deadline and the seconds it had: `deadline=<time> seconds_left=<n>`.
An action stopped at its deadline has a `deadline_reached` entry
(`stopped at the authorization window end (<time>) after <n>s`), then its
`action_executed` entry with the reason starting `deadline_reached`. Out-of-window
refusals during a run mean the window closed while actions remained: the fixed planner
goes on refusing the rest, the LLM planner ends with `window_expired`, or with
`window_ending` when less than 60 s are left for another action, and either way the
report is written.

### Stopping a run

Stop a run in any of these ways:

- **Ctrl+C** in the terminal running `docker run` (with or without `-it`): SIGINT.
- **`docker stop <container>`** from another terminal (`docker ps` lists the
  container): SIGTERM.
- **A request from another process**, for a run started with `--control`
  ([below](#letting-another-process-stop-the-run---control)).
- **Stop** on the run's page, for a run [from the browser](#run-from-the-browser).

A stop at the EXIT / RUN NOW prompt ends the run before any action: the `run_interrupted`
entry lists every action of the plan as not run. Once the actions have started, op06d
handles every stop the same way, with either planner:

1. The nmap, httpx, ffuf or nuclei process that is running is terminated (and killed if it has not
   exited 3 seconds later), together with any process it started, and no further
   action or model call starts. That action is
   not stored in the evidence store, and its partial output is discarded. A running
   OpenVAS scan is asked to stop through gvmd instead; its action is stored with the
   partial results it had ([OpenVAS scans](#openvas-scans)).
2. The audit log gets an `action_interrupted` entry for that action (tool, target and
   step; for OpenVAS, `scan_stopped` and `action_executed`) and a `run_interrupted` entry with the signal or the outside request, the time and, for the fixed
   planner, the actions of its plan that did not run. The LLM planner also writes
   `loop_terminated` with reason `interrupted`.
3. The run is closed in the evidence store with status `interrupted` and the audit
   log hash, like a completed run. Every action that finished before the stop is
   kept, with its findings, including actions the gate denied, approvals that were
   declined and tool errors.
4. The report is written to the usual paths (HTML first, then the PDF if you asked
   for one), and the summary is printed with a line such as
   `status: interrupted (stopped by SIGINT at 2026-11-26T00:07:12.481+00:00; partial report)`.

In the activity stream a stop looks like this (lab, stopped while nuclei ran); the first
`stop` line is op06d's acknowledgement on stderr, the others are the audit entries:

```
04:11:41Z  gate     [4/8] allowed nuclei dvwa.lab
04:11:41Z  start    [4/8] nuclei dvwa.lab (172.31.77.11) http_services=http://172.31.77.11:80 risk=ACTIVE_RECON
04:11:41Z  stop     SIGINT received: stopping the run (press again to exit at once)
04:11:41Z  stop     [4/8] nuclei dvwa.lab: stopped by SIGINT while running; partial output discarded
04:11:41Z  stop     run stopped by SIGINT; closing it as interrupted; stopped: nuclei dvwa.lab; not run: 4 action(s)
04:11:42Z  report   html /out/rc-lab-2026-11-f75139f1-bcb0-44d9-b74f-e72f2517be54.html
```

op06d then exits with status 130 after SIGINT or an outside request, 143 after SIGTERM. This takes a few
seconds, well inside the 10 seconds `docker stop` waits by default before it kills the
container. A PDF report can take longer; give `docker stop` more time with `-t`:

bash (Linux):

```bash
docker stop -t 60 <container>
```

PowerShell 7:

```powershell
docker stop -t 60 <container>
```

bash / zsh (macOS):

```bash
docker stop -t 60 <container>
```

A stop that arrives after the last action, while op06d is closing the run, still
closes it as `interrupted` (with no action listed as not run) and exits with 130 or 143.

A second Ctrl+C or `docker stop` while op06d is shutting down makes it exit at once
(130 or 143), and so does `docker stop`'s timeout running out (status 137). After an
outside request, the first Ctrl+C does not force the exit and the next one does; a
repeated outside request is ignored. After a forced exit the
evidence store and the audit log are left as they were at that moment: the run stays
`running`, with no report. Close it with `op06d runs --close`
([Closing a run left running](#closing-a-run-left-running)).

Check that `docker ps` does not list the container: from then on nothing more is
sent to the targets.

The partial report says in its Executive Summary that the run did not finish, and its
Limitations give the signal (or say that it was an outside request) and the time, the action that was stopped and, for the
fixed planner, each action of its plan that did not run; for the LLM planner they say the
planner was stopped and proposed no further actions. Review it as you would a
completed report.

#### Letting another process stop the run (`--control`)

`op06d run --control DIR` lets another process, such as one in a separate container, ask
the run to stop. It can never start or approve anything: the run brief and every approval
then need a one-time code that only the run's own terminal shows
([Answering the prompts](#answering-the-prompts)). Without the option there is no folder
and nothing listens. To start and approve runs without a terminal, use
[`op06d worker`](#run-from-the-browser) instead.

- `DIR` is created for its owner only, and must be outside `--out`: not the same folder, not
  inside it and not around it. The process that asks must run as the same user.
- The run needs a terminal on stdin and stdout, and `--control` is refused with `--run-now`
  and with `--non-interactive`. The host launcher does not pass it on: call `op06d run`
  yourself ([container.md](container.md#the-control-folder)).

In `DIR/<run_id>/` the run keeps:

| File | Written by | What it holds |
|---|---|---|
| `state.json` | the run | `state` (`brief`, `running`, `waiting for approval`, `stopping` or `closed`) and, while you are asked, the `pending` request: its id and digest, tool, target, redacted parameters, risk, reasons, and when it was asked and expires. Never the code |
| `requests/<uuid>.json` | the other process | one request, written under a temporary name and then renamed |
| `results/<uuid>.json` | the run | the answer: `outcome` (`accepted` or `refused`) and `reason` |

A request is one JSON object of at most 4096 bytes with exactly these fields:

```json
{"v": 1, "request_uuid": "<the uuid in the file's name>", "run_id": "<run_id>", "command": "stop", "claimed_channel": "<who asks: the program>", "claimed_principal": "<who asks: the person>"}
```

The run looks for requests about twice a second. `stop` stops it as Ctrl+C does, and it
exits with status 130. `grant`, `run_now`, `exit`, `approve` and `decline` are always
refused, and so is any other command, a file that
is not a regular file, and a request with a missing or unknown field or for another run.
Each request handled gets an `operator_command` entry in the audit log. At most 100
requests that change nothing, such as refused ones, are handled per run; the console says so
once, and after that only a stop is still accepted.

If the folder becomes unusable, the console says so once; the run goes on and Ctrl+C
still works.

`state.json` is information only: when op06d is killed, the file stays as it was. Whether
a run is active is decided by the writer lock on the output folder, as `op06d runs --close`
reads it.

To list the runs in an evidence store, with their status and counts:

bash (Linux):

```bash
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/out:/out" \
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 \
  runs --db /out/evidence.db
```

PowerShell 7:

```powershell
docker run --rm `
  -v "${PWD}/out:/out" `
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 `
  runs --db /out/evidence.db
```

bash / zsh (macOS):

```bash
docker run --rm \
  -v "$PWD/out:/out" \
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 \
  runs --db /out/evidence.db
```

It prints one line per run, oldest first: run_id, engagement, start and end time,
status and the counts of executed, denied, declined and failed actions and of findings.
The status is one of:

- `completed`: the run finished: the fixed planner ran its plan, or the LLM planner
  met its objective, reached a run limit (`--max-iterations`, `--max-actions`,
  `--max-wall-clock`, `--max-tokens`, `--max-cost-usd`);
- `incomplete`: an LLM planner run that ended before its objective for another reason:
  the window (`window_expired`, `window_not_open`, `window_ending`), the model
  (`model_failure`, `model_refused`, `planner_failure`), the gate (`gate_unusable`) or
  the audit log (`audit_failure`);
- `targets_degraded`: every in-scope address was quarantined as degraded, which ended
  the run ([A target degrades during the run](#a-target-degrades-during-the-run));
- `interrupted`: it was stopped as above;
- `exited`: the run ended with EXIT at the run brief, before any action
  ([The run brief](#the-run-brief));
- `refused`: an LLM planner run whose planner settings could not be used (for example
  `--context-tokens` too small for the system prompt), closed before its first
  action;
- `failed`: op06d hit an internal error during the run and closed it itself
  ([What the console shows](#what-the-console-shows) gives the error line);
- `crashed`: the run's process stopped without closing it, and the run was closed
  afterwards with `op06d runs --close`;
- `running`: a run that is still going, or whose process stopped without closing it
  (killed, a second stop signal, `docker stop`'s timeout).

It reads a copy of the store, so it is safe to run while the store is not in use. A
store with no runs prints `no runs in /out/evidence.db`; a store it cannot read prints
`error: ...` and exits with status 2.

To render a run again, or one left `running`, set `RUN` to its `run_id` (from the
first line the run printed, from `op06d runs`, or from the audit log's `run_started`
entry) and run `report`:

bash (Linux):

```bash
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/out:/out" \
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 \
  report --db /out/evidence.db --run "$RUN" --out /out
```

PowerShell 7:

```powershell
docker run --rm `
  -v "${PWD}/out:/out" `
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 `
  report --db /out/evidence.db --run $RUN --out /out
```

bash / zsh (macOS):

```bash
docker run --rm \
  -v "$PWD/out:/out" \
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 \
  report --db /out/evidence.db --run "$RUN" --out /out
```

It prints `wrote /out/<engagement>-<run_id>.html`. For a run left `running`, the
report says the run did not finish; it covers the actions stored before the stop and
carries no audit log hash, and the action that was running is not in it. To close such
a run, see the next section.

#### Closing a run left running

A run stays `running` when its process stopped without closing it: op06d was killed,
a second Ctrl+C or `docker stop` made it exit at once, or `docker stop`'s timeout ran
out. `op06d runs --close` closes such a run as `crashed` and writes its report.

A run that is still going is also recorded as `running`. Before you close a run, check
that no op06d container is still using the store: `docker ps` must not list an op06d
container with this `out` directory mounted. `op06d runs --close` also refuses while
another op06d process holds the `out` directory
([One run per output folder](#one-run-per-output-folder)).

Set `RUN` to the run's `run_id` (from `op06d runs`, the first line the run printed, or
the `notice:` line a later run prints):

bash (Linux):

```bash
RUN=<run_id>
```

PowerShell 7:

```powershell
$RUN = '<run_id>'
```

bash / zsh (macOS):

```bash
RUN=<run_id>
```

Then run, on a terminal:

bash (Linux):

```bash
docker run --rm -it --user "$(id -u):$(id -g)" \
  -v "$PWD/out:/out" \
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 \
  runs --db /out/evidence.db --close "$RUN"
```

PowerShell 7:

```powershell
docker run --rm -it `
  -v "${PWD}/out:/out" `
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 `
  runs --db /out/evidence.db --close $RUN
```

bash / zsh (macOS):

```bash
docker run --rm -it \
  -v "$PWD/out:/out" \
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 \
  runs --db /out/evidence.db --close "$RUN"
```

It first checks the run and its audit log, and changes nothing if either check fails
(exit status 2):

- a run that is not `running` and has no remote task still recorded:
  `error: run <run_id> is <status>, not running`; a
  `run_id` the store does not hold: `error: no run <run_id> in /out/evidence.db`;
- another op06d process holds `out` (`out/op06d.lock`): `error: another op06d process is
  writing to /out: held by op06d run, ...`. When that is the run you are closing, it is
  still going ([One run per output folder](#one-run-per-output-folder));
- the audit log must verify. If it does not (for example its last line was cut off
  when the process was killed while writing it), the error names the file, the line
  and the kind of damage, and gives the `op06d audit recover` command. Recover the log
  ([Recover a damaged audit log](#recover-a-damaged-audit-log)), then close the run: its
  report lists every segment of the log it spans.

It then shows the run (run_id, engagement, start time, audit log, the number of
actions stored and of tool processes recorded as running) and asks you to type
`close`. The answer is edited as at the run brief, and input typed before the
question appeared is discarded. Only `close` closes the run; Enter alone, EOF, or no
answer within 120 s prints `decision: not closed; nothing was changed` with your
answer, and exits with status 3. Any other answer is said back and asked again. Without a terminal it asks
nothing: add `--yes` after `--close "$RUN"` to close without asking (for scripts; `-it`
is then not needed). Without `--yes` and without a terminal it prints an error and
exits with status 2.

After `close` (or with `--yes`):

1. Each tool process recorded for the run that is still alive is stopped: its process
   group is terminated, and killed 3 seconds later if it is still running. A recorded
   process is stopped only if it is still the one op06d started (Linux: the same start
   time; macOS: the same command name), so a process that has since been given the same
   pid is never signalled. A run in a container that has stopped left no tool process
   behind.
2. The audit log gets a `run_recovered` entry with the run_id, how you confirmed,
   each recorded tool process with whether it was stopped and, when the run had
   recorded one before its process died, that earlier stop or internal failure
   (`before`).
3. The run is closed as `crashed` with the audit log hash, the severity rules are
   applied and duplicate findings merged as for any other run (a `findings_merged`
   audit entry follows `run_recovered`), and the HTML report is written to the store's
   directory, or to the directory given with `--out` (for example
   `--out /out/recovered`).

It prints `closed: run <run_id> is crashed` and the report path, and exits with status
0. The report says in its Executive Summary and Limitations that the run did not
finish, that its process stopped without closing it, and that it was closed afterwards
with the recovery command at the time shown; only the actions stored before the stop
are included, and an action in progress at that time is not. If the run had been
stopped with Ctrl+C or `docker stop` before its process died, the report also gives
that signal and its time, the action that was stopped and each action of the plan that
did not run, as for an `interrupted` run; if op06d had hit an internal error, it gives the
error.

A run whose egress allowlist was loaded and not cleared also lists it, and after
`close` clears it on the gateway when the gateway still holds it: `egress allowlist:
cleared ...`, `egress allowlist: not held: ...` (another run's list, or none, is left
as it is), or `egress allowlist: not cleared: ...` when the gateway could not be
reached (it clears the list itself at its expiry). The audit log gets an
`egress_allowlist_cleared` entry.

A run with an OpenVAS task still recorded (its stop was not confirmed) also lists the
task, and after `close` asks gvmd to stop it through the same socket and password,
read again from the engagement's `tool_credentials`. The answer per task is
`stopped`, `already stopped` (or done), `not found on the service`, or why gvmd could
not be reached, with the endpoint. For a run that is already closed, only those tasks
are asked to stop: the run keeps its status and report, the audit log gets a
`remote_tasks_recovered` entry, and the command exits 0 when every task stopped and 1
when one is still recorded; run it again later, or stop the task in Greenbone.

Tell the client's stop contact, as your stop procedure says: the time the run stopped
(UTC, the `ts` of the `run_interrupted` entry, or of the last audit entry for a run
left `running`), what was running then (the tool and target of the
`action_interrupted` entry, or of the last `gate_decision` with no `action_executed`
after it), and that no further traffic is being sent. If you start again within the
window, use a new working directory and keep the stopped run's `out` as part of the
record.

### Run from the browser

`op06d worker` runs engagements that the web UI starts, one at a time. The run brief and
every approval are answered in the browser, without a terminal, code or PIN. The gate, the
audit log and the report are those of `op06d run`.

On Linux, start both from the image with the compose file
([container.md](container.md#runs-from-the-browser)). From an install with the `web` extra,
use two terminals, with the same `--out` and `--control` in both:

```
op06d worker --engagements engagements --out out --control control
op06d web --out out --control control
```

The three folders must be apart from each other. Both commands must run as the same user.
For an LLM planner, give the worker `--model-profiles FILE --planner-profile NAME`; the page
then lets you choose the planner for each run.

1. Open the address `op06d web` prints, enter the access code and choose **Engagements**. The page
   lists the `.yaml` files directly in the engagements folder, with client, targets and
   window. A file that cannot start now shows why: it is not valid, its window is not open,
   or it enables OpenVAS, which needs the
   [host launcher](#the-host-launcher-check).
2. **Start** reads the file again, and refuses it when it changed after it was listed. The
   page shows the [run brief](#the-run-brief). Nothing has been sent to the targets.
3. **RUN NOW** starts the run. **Exit** ends it with status `exited`.
4. The run's page shows its state, the current action, the latest activity, and the status,
   duration and counts, refreshed every two seconds. The table of findings or actions does not
   change during the run: use **Refresh** to load new ones. When the run ends, the page shows
   its final status, duration and counts and loads the table again once, for the open tab and
   severity filter.
5. An action that needs your approval shows a card with the tool, target, parameters, risk
   and reasons. Every open page shows a banner until it is answered. Choose **Approve** or
   **Decline**.
6. **Stop** asks once, then closes the run as `interrupted`, as Ctrl+C does in a terminal.

The brief and each approval wait 10 minutes. Without an answer the run exits, or the action
is declined. Anyone with the access code can start, approve and stop runs: keep it to
yourself, and keep the page on 127.0.0.1. The [chat](#ask-about-a-run) cannot do any of it.

SIGINT (Ctrl+C) or SIGTERM ends the worker; an active run is closed as `interrupted` first.
A run that fails does not end the worker, which takes the next one. If the page says
`No worker answers`, start the worker with the same control folder.

The web UI and the worker exchange files in the control folder, in the format of
[the section above](#letting-another-process-stop-the-run---control):

| Folder | What is there |
|---|---|
| `worker/` | `state.json` with the listed files, the active run and the last one; `requests/` and `results/`, for the command `start` with the fields `file`, `sha256` and `planner`. `run_id` holds the state's `worker_id`, which is new at each start of the worker |
| `<run_id>/` | `state.json`; `brief.json`, the brief as the run rendered it; `requests/` and `results/`, for `stop`, and for `run_now`, `exit`, `approve` and `decline` with the fields `request_id` and `digest` of the `pending` request they answer |

An answer with another id or digest than the one waiting is refused, and so is a second answer
to the same request. Only a run the worker started takes these answers.

### One run per output folder

Only one op06d process writes to an `out` directory at a time. `op06d run` takes a
lock on `out/op06d.lock` before it opens the audit log, so before anything is sent to
a target or to the OpenVAS egress gateway, and holds it until the run is closed and its
report written. `op06d runs --close` and `op06d audit recover` take the same lock.
Reading needs no lock: `op06d audit verify`, `op06d runs` and `op06d report` work while
a run is going. `op06d runs` and `op06d report` read a private copy of the evidence store
(`evidence.db` and its `-wal`), which they check is from one moment, and write nothing
beside the original. If the run keeps writing to the store for the few seconds they try,
they stop with `the evidence store ... is busy`: run the command again.
`op06d audit verify` reads the log where it is, so an entry the run is writing at that
moment shows as a torn last line: run it again before treating it as damage.

A second run with the same `out` is refused at once, with exit status 2:

```
error: another op06d process is writing to /out: held by op06d run, pid 7, on host 3f2a9c1b7d4e, engagement acme-saas-external-2026-11, run 6c1f0b9e-4a52-4d7e-9a43-0f5e2c8d1b77, since 2026-11-10T02:30:00Z (from /out/op06d.lock). One writer per output folder: wait for it to finish, or give this run another --out. Nothing was sent and nothing was written.
```

Nothing is sent, and nothing is written to the audit log or the evidence store. The
lock belongs to the operating system: a process that stops, however it stops, releases
it. The lock file also records who took the lock last; once that process has released
the lock, the record is shown as `last held by` and does not hold the lock.

### Recover a damaged audit log

`op06d run` and `op06d runs --close` verify the audit log before they write to it. A
log that does not verify is refused, with exit status 2, before anything is sent:

```
error: the audit log does not verify; nothing was sent and nothing was written to it.
  file:   /out/audit/acme-saas-external-2026-11.audit.jsonl
  line:   412
  damage: torn last line (an unfinished write: no line end): 37 byte(s) at offset 98213 without a line end
The damaged file stays as it is. To go on, start a new segment of the log beside it:
  op06d audit recover --out /out --engagement acme-saas-external-2026-11 --reason "<why>"
```

The kinds of damage:

| `damage:` | What it means |
|---|---|
| `torn last line` | the last line has no line end: a write was cut off (the process was killed while writing, or the disk was full) |
| `malformed entry` | a line is not an audit entry |
| `hash mismatch` | an entry's content does not match its hash: it was changed |
| `hash chain break` | an entry does not link to the entry before it |
| `seq gap or reorder` | an entry is missing, or entries are out of order |
| `entry of another engagement` | an entry belongs to another engagement's log |

A stopped or killed op06d leaves at most a torn last line. Any other kind means the
file was changed after op06d wrote it: copy `out` as it is before you recover, and
record what happened.

Recovery is never automatic. `op06d audit recover` starts the next segment of the log
beside the damaged one: `<engagement>.audit.2.jsonl` beside
`<engagement>.audit.jsonl`, then `.3`, and so on. The damaged file is never changed,
truncated or renamed. The new segment's first entry, `log_recovered`, records the
damaged segment's name, SHA-256 and size, the last valid entry's `seq` and hash, where
the unreadable part starts and how long it is, the kind of damage, your reason and who
ran the command. The chain continues from the last valid entry, so every segment
verifies as one log; the unreadable part stays in the damaged file, sealed, and is not
part of the chain.

Set `ENGAGEMENT` to your engagement ID:

bash (Linux):

```bash
ENGAGEMENT=<engagement ID>
```

PowerShell 7:

```powershell
$ENGAGEMENT = '<engagement ID>'
```

bash / zsh (macOS):

```bash
ENGAGEMENT=<engagement ID>
```

Then run it with the reason, which is recorded in the log:

bash (Linux):

```bash
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/out:/out" \
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 \
  audit recover --out /out --engagement "$ENGAGEMENT" --reason "<why>"
```

PowerShell 7:

```powershell
docker run --rm `
  -v "${PWD}/out:/out" `
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 `
  audit recover --out /out --engagement $ENGAGEMENT --reason "<why>"
```

bash / zsh (macOS):

```bash
docker run --rm \
  -v "$PWD/out:/out" \
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 \
  audit recover --out /out --engagement "$ENGAGEMENT" --reason "<why>"
```

**Expected output:**

```
audit log:   /out/audit/acme-saas-external-2026-11.audit.jsonl
damaged:     acme-saas-external-2026-11.audit.jsonl, line 412: torn last line (an unfinished write: no line end): 37 byte(s) at offset 98213 without a line end
sealed:      37 byte(s) at offset 98213, kept in acme-saas-external-2026-11.audit.jsonl as they are
previous:    acme-saas-external-2026-11.audit.jsonl  98250 bytes  sha256 <sha256> (not changed)
new segment: /out/audit/acme-saas-external-2026-11.audit.2.jsonl
log_recovered: seq 412, continues the chain from seq 411 (hash <first 12 characters>)
verified:    412 entries
```

It refuses, with exit status 2 and nothing written, a log that verifies (`nothing to
recover`), an `out` directory another op06d process holds, and damage a recovery
cannot seal: a segment that was changed or removed after it was written (`a recovery
cannot seal this`). Keep such an `out` directory as evidence and use a new one for the
next run.

After the recovery, the next run and `op06d runs --close` write to the new segment. A
run left `running` when its log was damaged is closed with `op06d runs --close` after
the recovery; its report then lists every segment of the log it spans. If the new
segment is damaged later, recovery starts the next one the same way.

## 6. After the run

`out` holds the whole record of the run:

| File | What it is |
|---|---|
| `out/<engagement>-<run_id>.html` | the report (a `.pdf` too with `--format pdf` or `both`) |
| `out/evidence.db` | the evidence store the report is rendered from (SQLite, with its `-wal` and `-shm` files while in use); it also links each finding to the actions and audit entries behind it ([Trace a finding to the audit log](#trace-a-finding-to-the-audit-log)) |
| `out/audit/<engagement>.audit.jsonl` | the audit log: every decision, approval and executed action, hash-chained |
| `out/audit/<engagement>.audit.2.jsonl`, `.3`, ... | after a recovery, the next segments of the audit log ([Recover a damaged audit log](#recover-a-damaged-audit-log)) |
| `out/op06d.lock` | the writer lock, and a record of the op06d process that took it last ([One run per output folder](#one-run-per-output-folder)) |
| `out/launch/` | the records of `op06d preflight`, `op06d postflight` and the host launcher's stages, one JSON file per invocation, and postflight's manifests ([The launch checks after a run](#the-launch-checks-after-a-run-op06d-postflight)) |

Read the report's Executive Summary first: it gives the finding count, the highest
severity rated, when duplicates were merged how many findings the tools reported (for
example `27 findings from the tools, reported as 26`) and, when an action's results
are missing or cut, a "Coverage is incomplete" sentence. Then read Assessment coverage, for what was and was not
assessed, and Limitations & Notes
([Read Limitations before calling a target clean](#read-limitations-before-calling-a-target-clean)).

When httpx, and ffuf where it ran, reached only a default answer on a web service, the
Executive Summary has **Default answer only** before the finding count. It names the
services, each with the host name that was requested there, and says that sites that may be served there under other host names were not
tested, and that the absence of findings says nothing about them. The finding count and
severities do not change. Limitations has the signs seen and what to do, as
`default_answer_only`. The statement comes from the stored run, so rendering an older run
again adds it.

When the run quarantined a target, the Executive Summary opens with **Target
disruption**: which address, when, which tool was running, the signals and the
probe, and what was not assessed on it. Limitations lists it first as
`target_degraded` (and `target_suspect` for a target that showed strain but kept
answering). Assessment coverage marks each of the target's remaining steps
`Not run: <address> was found degraded at <time> during <tool> on <target> (step
<n>) and is quarantined for the rest of this run. See Target disruption in the
Executive Summary.`, and the tripping action's entry starts `Ran while the
target degraded (step <n>)`. The findings of the
action that showed the target degraded are not in Findings, the counts or the
merged findings: a struggling target answers wrongly (a web server out of memory
can answer junk paths with 200). They are listed in the appendix **Collected while
the target was degraded**, and the evidence store keeps them unchanged. Findings
from the target's earlier actions stand. Tell the client what was not assessed,
and plan the re-assessment as a new run.

An nmap open-port finding's title states only what nmap confirmed, for example
`Open 80/tcp - HTTP (Apache httpd 2.4.25)`. A service nmap only guessed is a
`Possible:` line under the finding, with how it guessed and its confidence, for
example `Possible: ppp (nmap port-number guess, confidence 3/10)`; the title then
leaves the name out. nmap's script output (the HTTP title and the rest) is shown as
lines on the port's finding, not as findings of its own; host-level script output is
one `Host details (nmap)` finding per host. Details are in
[nmap-tool.md](nmap-tool.md#output).

### Look at runs in the browser

`op06d web` shows the runs of one or more `out` folders in the browser. Without `--control`
([Run from the browser](#run-from-the-browser)) it reads only:
it writes nothing to the folders and takes no lock, so you can keep it open during a run.
From an install with the `web` extra (`pip install 'op06d[web]'`), on any system:

```
op06d web --out out
```

From the image, use the command in [container.md](container.md#the-web-ui). Repeat
`--out` for more folders; `--port` changes the port (default 8706). It prints the address
and an access code:

```
op06d web: http://127.0.0.1:8706/
access code: <code>
Read-only. The code is for this start only. Ctrl+C stops the server; to copy the code in a Linux terminal, use Ctrl+Shift+C.
```

If the port is taken, for example by another `op06d web`, it prints one line and exits with
status 2, without an address or a code:

```
error: port 8706 on 127.0.0.1 is already in use: stop the other op06d web, or choose another port with --port
```

An address it cannot use for another reason gives `error: cannot listen on <host> port
<port>:` and the system's reason, also with exit status 2.

Open the address and enter the code. Every start has a new code, and stopping `op06d web`
ends every session. Anyone with the code can read all findings in those folders.

- **Runs** lists every run with its start, duration, status, planner, model and findings
  by severity. A folder that cannot be read shows its error; the others are still listed.
- **A run** shows its findings, most severe first. Filter them by severity, and select a
  row for the description, evidence and references. **Actions** lists each action with
  the gate's decision and its outcome. The findings are listed as the tools reported them;
  the report merges duplicates, so its count can be lower.
- **Open report** shows the run's HTML report, built from the evidence store.

The pages do not update by themselves: use **Refresh**. Only with `--control`, the page of a
run that the worker is running updates its status and counts
([Run from the browser](#run-from-the-browser)).

A **?** button next to a label explains it: point at it, reach it with Tab, or click or tap it. Esc closes the text.

A run has one of these statuses:

| Status | Meaning |
|---|---|
| Running | The run's process is alive: it holds the lock on the output folder. |
| Not active, needs closing | The run's process is gone and the run was never closed. Close it with op06d runs --close. |
| Running (not confirmed) | It cannot be told from here whether the run's process is alive: in a container, on macOS, on a network drive, or while a run is starting. Check before you close it. |
| Completed | The planner ended normally: the fixed planner went through its list, or the LLM planner met its objective, reached a run limit or was told to stop. Single actions can still have failed. |
| Incomplete | The LLM planner ended before its objective because of the time window, the model, the gate or the audit log. |
| Targets degraded | Every address in scope was put off limits because it did not answer normally, which ended the run. |
| Interrupted | The operator stopped the run, in its terminal or with an outside request. What was stored before the stop is kept. |
| Exited | The run ended at the run brief, without RUN NOW. No action ran. |
| Refused | The LLM planner's settings could not be used, so the run was closed before its first action. |
| Failed | OP-06D hit an internal error and closed the run itself. What was stored before the error is kept. |
| Crashed | The run's process stopped without closing the run, and op06d runs --close closed it afterwards. |

The first three are for a run the evidence store records as `running`, from the folder's
writer lock ([One run per output folder](#one-run-per-output-folder)). To close a run that
is not active, see [Closing a run left running](#closing-a-run-left-running). A run made in a
Docker Desktop container is not confirmed either: check with `docker ps` before you close it.

`op06d web` listens on 127.0.0.1 only. Another `--host` prints a warning, because the page
is plain HTTP: the code and the findings can be read on the network. To look at a remote
scanning host, keep the default and forward the port over SSH, from your own machine:

```
ssh -L 8706:127.0.0.1:8706 <user>@<scanning host>
```

A request that names the server by any other name than `127.0.0.1`, `localhost`, `[::1]` or
the `--host` address is refused with `Unknown host.`

### Ask about a run

With three more options, a run's page has the panel **Ask about this run**. OP-06D prints
the facts from its own records, and a model explains them below, in a block marked
`AI-written: check it against the facts above`. The chat only reads: it cannot start,
stop, approve or change anything.

```
op06d web --out out --model-profiles model-profiles.yaml --console-profile local-ollama --chat-log chat-log
```

- `--model-profiles` and `--console-profile` choose the model from a
  [model profiles file](llm-planner.md#model-profiles).
- `--chat-log` is a folder for the chat's own log. It must be apart from every `--out`
  folder: not the same, not inside one and not around one. One `op06d web` at a time uses it.

Give all three or none: some of them alone is an error with exit status 2. The start then
prints the model, its endpoint and its provider as well.

**A provider other than `local` receives the client's findings.** Each question sends it
the records that answer the question: findings, targets, actions and errors, and a
finding's evidence when it is asked for by id. `op06d web` prints a warning at the start and the panel shows `Not local.`
on a run that allows the provider. Use one only when the authorization allows that third-party processing. A run's data goes only to
the providers its engagement file listed in `console.allowed_providers` when the run
started; without that list, and for a run that has no record of it, only to `local`. The
policy is fixed when a run starts: changing the engagement file later counts for new runs only.
On a run that does not allow the provider, the panel shows `Not allowed for this run.`
instead: nothing is sent, a typed question is refused with the reason, and the four
commands still show OP-06D's own records.

Use the four buttons, or type a command with arguments:

| Command | Shows |
|---|---|
| `/sitrep` | status, time elapsed, the end of the window, actions done, findings by severity and the last actions |
| `/debrief` | for a run that has ended: its outcome, counts, findings by severity, what was not completed, and the report's statement when web services gave only a default answer |
| `/findings` | the findings, most severe first; filter with `severity=`, `target=`, `tool=` or `id=`. Each one has the tool's own solution when the tool gives one. With `id=` it shows the evidence too |
| `/activity` | what was run, when, on what and with which outcome; filter with `target=`, `since=` and `until=`, as `HH:MM` on the day the run started or `YYYY-MM-DDTHH:MM`, in UTC |

The sitrep, the debrief and the activity always list every refused, declined, stopped and
failed action and every target health event of the whole run, whatever the model writes.
Each line names its audit entry or finding id. Counts are those of the run's page: findings
collected while their target was degraded are left out, and a line says how many.

You can also type a question of up to 1000 characters. The model first picks one of the
four commands from your messages alone, without seeing anything of the run; OP-06D checks
the choice, runs it and shows the facts; then the model explains them. If no command fits,
the panel asks you to use one.

Limits:

- The explanation can be wrong or incomplete, and text in a finding can try to steer the
  model. Rely on the facts above it, and on the report.
- A fix the model suggests for a finding without a `Solution:` line is general practice, not
  something the tool reported. Check it before you use it.
- It answers about the open run only, from what is stored at that moment. Ask again to see
  what a running scan did since.
- One question at a time for the whole server. A second one is refused until the first is
  answered; the pages keep working meanwhile.
- If the model fails or does not answer in time, the facts stay and one line gives the reason.
- If the facts do not fit the model's context, the least severe findings are left out first,
  and the panel says how much the model did not get. The facts on the page are complete, up
  to 300 lines per list.
- The panel keeps the last questions in memory until `op06d web` stops.

The chat log is one hash-chained file per engagement, `chat-log/audit/<engagement>.audit.jsonl`.
It holds each question, the command and its arguments, the provider, model and endpoint host,
the tokens, the SHA-256 of what was sent, the answer and any injection flag, with secrets
removed. If it cannot be written, nothing is sent to the model. It is for the operator only:
nothing of the chat goes into the report or the `out` folder. Keep it as confidential as the
findings. Check it as you check a run's log:

```
op06d audit verify --out chat-log --engagement <id>
```

### The launch checks after a run: op06d postflight

`op06d postflight` runs the checks after a run in this order and stops at the first one
that is not PASS. It checks the latest run of the engagement in `out/evidence.db`, or
the one `--run <run_id>` names:

1. `run`: the run exists, belongs to the engagement file's engagement and is closed.
   It shows the run's status; an `exited`, `interrupted` or `failed` run goes through
   the checks too. A run still recorded as `running` is FAIL, with the
   `op06d runs --close` command ([Closing a run left running](#closing-a-run-left-running)).
2. `audit_chain`: every segment of the audit log verifies, as `op06d audit verify`
   checks it.
3. `audit_hash`: each segment's SHA-256 equals the one stored for the run, and the
   report shows the same value. The run takes that hash when it is closed, after its
   last audit entry, and writes nothing to the log after it. A later run, or a later
   `op06d runs --close`, on the same `out` appends to the same segment: when the
   stored hash is that of the segment's start, up to an entry's end, the check lists
   the entries after it (their runs and events) and is INCONCLUSIVE. Any other
   difference is FAIL.
4. `egress`, only when the run loaded an egress allowlist: the run's record says the
   list was cleared, and the gateway's status does not hold this run's list. A
   gateway that does not answer is INCONCLUSIVE.
5. `report`: the run's HTML report exists and is not empty, and so is the PDF when
   there is one.
6. `record`: it writes a manifest, `out/launch/<engagement>.manifest.<time>.json`,
   listing every file of the engagement record with its size and SHA-256: the
   reports of the engagement's runs, the evidence store (its `-wal` too while it holds
   rows not yet written into the database), the audit log's segments and the launch
   records. The engagement file is listed by its hash; it is not copied. The lock
   file and temporary files are left out, and the manifest does not list itself.
   When a preflight record of this engagement from before the run exists and its
   engagement file's hash differs from the file's now, the check is FAIL. Without a
   preflight record it says so, and that is not a failure.

Postflight never changes the audit log, the evidence store or a report: it reads the
store through a private copy. It holds the writer lock while it runs, and saves its
events as `out/launch/<engagement>.postflight.<time>.json`. The exit codes and
`--json` are those of `op06d preflight`. It sends nothing over the network: the only
thing it may ask is the egress gateway's status, on its socket.

Postflight checks the folder it is given and nothing else. It reads every audit
segment from that folder's `audit/`, by the file name the evidence store records,
never from the path the store records, and a segment missing there is FAIL naming
the path it expected. So it can also be run on the copy of `out` handed to the
client, to show that the copy is the record the run left; the original folder is not
read.

It needs the engagement file and `out` (read-write, for the manifest and the record).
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

For a run with OpenVAS, add the egress sockets' volume
(`-v op06d-egress-socket:/run/op06d-egress:ro`), so check 4 can ask the gateway, and the
GMP password file, as for the run: the engagement file does not load without it.

With the host launcher, `all` runs postflight itself. On its own:

bash / zsh:

```bash
python3 op06d_launcher.py postflight --image ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 --engagement engagement.yaml --out out
```

PowerShell 7:

```powershell
python op06d_launcher.py postflight --image ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 --engagement engagement.yaml --out out
```

It takes the same `--gmp-password` and `--env` as the run, and `-- --run <run_id>` to
check another run than the latest. It works after the window has closed. Its record is
`out/launch/<engagement>.launcher-postflight.<time>.json`, saved after postflight wrote
its manifest, so that manifest lists the launcher's check and run records and not this
one.

**Expected output** (the lab; your run id, times and hashes differ):

```
postflight: 6 checks, in order; the first that is not PASS stops the sequence
[1/6] run: the run exists, belongs to the engagement and is closed
  PASS
  ...
  run: 19e0b40c-6e47-405f-b007-997017c6a2d3
  started: 2026-12-22T23:43:58.032567+00:00
  ended: 2026-12-22T23:52:57.690491+00:00
  status: completed
[2/6] audit_chain: every segment of the audit log verifies
  PASS
  audit log: /out/audit/rc-lab-2026-11.audit.jsonl
  segment 1: rc-lab-2026-11.audit.jsonl 38 entries (seq 1-38) 25590 bytes sha256 784e9fc6e06a09911bf821da536307b3b85bc932df0852ef1722982f8dbc6c33
  verified: 38 entries in 1 segment(s)
[3/6] audit_hash: the audit log's SHA-256 equals the one stored for the run and shown in the report
  PASS
  rc-lab-2026-11.audit.jsonl: sha256 784e9fc6e06a09911bf821da536307b3b85bc932df0852ef1722982f8dbc6c33 equals the one stored for the run
  the report rc-lab-2026-11-19e0b40c-6e47-405f-b007-997017c6a2d3.html shows the same value
[4/6] egress: not applicable: the run loaded no egress allowlist
[5/6] report: the run's report exists and is not empty
  PASS
  HTML report: /out/rc-lab-2026-11-19e0b40c-6e47-405f-b007-997017c6a2d3.html (51701 bytes)
  PDF report: none (none was asked for, or no PDF backend was available)
[6/6] record: the manifest of the engagement record
  PASS
  manifest: /out/launch/rc-lab-2026-11.manifest.20261222T235310482993Z.json (4 files, each with its size and sha256; the engagement file by its hash only)
  evidence store: evidence.db (no pending -wal)
  preflight record: rc-lab-2026-11.preflight.20261222T234348363058Z.json (PASS) checked the same engagement file
result: PASS (exit 0)
record: /out/launch/rc-lab-2026-11.postflight.20261222T235310404373Z.json
```

The two sections below are the same checks by hand.

### Check the audit log against the report

When a run is closed, OP-06D stores the SHA-256 of the audit log file it wrote to in
the evidence store, and the report shows it in **Assessment Activity**:

```
Audit log: /out/audit/acme-saas-external-2026-11.audit.jsonl (sha256 cec2fe83c44188181074a737e6f9b6ebc8cbda838ce54c2f1159766749d00034)
```

A run whose entries span a recovery of the log
([Recover a damaged audit log](#recover-a-damaged-audit-log)), for example a run left
`running` that was closed after the recovery, lists every segment it spans instead,
each with its SHA-256:

```
Audit log: this run spans a recovery of the audit log; its segments, in order:
- /out/audit/acme-saas-external-2026-11.audit.jsonl (sha256 <sha256>)
- /out/audit/acme-saas-external-2026-11.audit.2.jsonl (sha256 <sha256>)
```

Check the log in two parts. First, `op06d audit verify` checks every segment: each
entry's hash, the link to the entry before it, the sequence numbers, and the links
between segments. It prints each segment's SHA-256. It only reads, so `out` is mounted
read-only. Set `ENGAGEMENT` to your engagement ID:

bash (Linux):

```bash
ENGAGEMENT=<engagement ID>
```

PowerShell 7:

```powershell
$ENGAGEMENT = '<engagement ID>'
```

bash / zsh (macOS):

```bash
ENGAGEMENT=<engagement ID>
```

Then run:

bash (Linux):

```bash
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/out:/out:ro" \
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 \
  audit verify --out /out --engagement "$ENGAGEMENT"
```

PowerShell 7:

```powershell
docker run --rm `
  -v "${PWD}/out:/out:ro" `
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 `
  audit verify --out /out --engagement $ENGAGEMENT
```

bash / zsh (macOS):

```bash
docker run --rm \
  -v "$PWD/out:/out:ro" \
  ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 \
  audit verify --out /out --engagement "$ENGAGEMENT"
```

**Expected output:**

```
audit log: /out/audit/acme-saas-external-2026-11.audit.jsonl
segment 1: acme-saas-external-2026-11.audit.jsonl  412 entries (seq 1-412)  98250 bytes  sha256 cec2fe83c44188181074a737e6f9b6ebc8cbda838ce54c2f1159766749d00034
result: verified, 412 entries in 1 segment(s)
```

After a recovery each segment has its own `segment` line. A recovered segment's
damaged tail is shown as `sealed:`, with its line, offset and length; it is kept in
the file and is not part of the chain. Each later segment's line is followed by
`starts with log_recovered`, with the recovery's reason and who ran it. A log that
does not verify prints `result: does NOT verify:` with the file, the line and the kind
of damage, and exits with status 1.

Second, compare each SHA-256 the report shows with the file's own hash; they must
match exactly. `op06d audit verify` prints it for each segment. To hash a file
yourself, set `AUDIT` to its file name as the report shows it (in `out/audit/`):

bash (Linux):

```bash
AUDIT=<engagement ID>.audit.jsonl
```

PowerShell 7:

```powershell
$AUDIT = '<engagement ID>.audit.jsonl'
```

bash / zsh (macOS):

```bash
AUDIT=<engagement ID>.audit.jsonl
```

Then hash it:

PowerShell 7:

```powershell
(Get-FileHash "out/audit/$AUDIT" -Algorithm SHA256).Hash.ToLower()
```

bash (Linux):

```bash
sha256sum "out/audit/$AUDIT"
```

bash / zsh (macOS):

```bash
shasum -a 256 "out/audit/$AUDIT"
```

Both checks hold only when the run had its own `out` directory. A second run with the
same `out` appends to the same audit log, so the hash in the earlier run's report does
not match the file; `op06d postflight` then shows which later entries explain it. A
segment a recovery sealed is never written again, so its hash stays as the report
shows it. The chain is tamper-evidence, not tamper-proofing: anyone who can
write the files can rewrite all of them, so copy `out` off the scanning host when the
run ends.

### Trace a finding to the audit log

Every finding in the report can be followed to the audit entries of the actions that
produced it, and to any change made to it afterwards. The evidence store links them:

- `finding_actions`: every action that recorded the finding (the `findings` row names
  the latest one).
- `actions.gate_seq` and `actions.executed_seq`: the `seq` of the action's
  `gate_decision` entry and, when it ran, of its `action_executed` entry. A denied or
  declined action has `gate_seq` only.
- `finding_history`: the finding as it was before each change, numbered from 1, with
  its `kind` (`rerecorded` when a later action recorded it with different content,
  `adjusted` when the HTTP-without-TLS rule changed it at close), the rule, and the
  `seq` of the change's audit entry (`finding_rerecorded` or `finding_adjusted`). A
  finding as first recorded is its history entry 1, or its current row when it has no
  history.

Take the run's id from the report's file name or the summary's `run_id:` line, the
finding's **Finding ID** from the report, and the audit log's file name (your
engagement ID followed by `.audit.jsonl`; after a recovery this name still reads every
segment of the log, in order). The command below reads a copy of the
evidence store, never the store itself. Replace `<run_id>`, `<finding id>` and
`<engagement>` before running it.

bash (Linux):

```bash
docker run --rm --user "$(id -u):$(id -g)" --entrypoint python3 -v "$PWD/out:/out:ro" ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 -c "import contextlib, sys; from op06d.audit import read_log; from op06d.evidence import EvidenceStore; run, fid, log = sys.argv[1:4]; keep = contextlib.ExitStack(); s = keep.enter_context(EvidenceStore.read_snapshot('/out/evidence.db')); e = {x.seq: x for x in read_log(log)}; a = {x.action_id: x for x in s.list_actions(run)}; [print(f'action {x.iteration} {x.tool} {x.target}: gate_decision seq {x.gate_seq}, action_executed seq {x.executed_seq}') for x in (a[r.action_id] for r in s.list_finding_actions(run, fid))]; [print(f'earlier version {h.n} ({h.kind}): {e[h.audit_seq].event} seq {h.audit_seq}: {e[h.audit_seq].reason}') for h in s.list_finding_history(run, fid)]" "<run_id>" "<finding id>" "/out/audit/<engagement>.audit.jsonl"
```

PowerShell 7:

```powershell
docker run --rm --entrypoint python3 -v "${PWD}/out:/out:ro" ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 -c "import contextlib, sys; from op06d.audit import read_log; from op06d.evidence import EvidenceStore; run, fid, log = sys.argv[1:4]; keep = contextlib.ExitStack(); s = keep.enter_context(EvidenceStore.read_snapshot('/out/evidence.db')); e = {x.seq: x for x in read_log(log)}; a = {x.action_id: x for x in s.list_actions(run)}; [print(f'action {x.iteration} {x.tool} {x.target}: gate_decision seq {x.gate_seq}, action_executed seq {x.executed_seq}') for x in (a[r.action_id] for r in s.list_finding_actions(run, fid))]; [print(f'earlier version {h.n} ({h.kind}): {e[h.audit_seq].event} seq {h.audit_seq}: {e[h.audit_seq].reason}') for h in s.list_finding_history(run, fid)]" "<run_id>" "<finding id>" "/out/audit/<engagement>.audit.jsonl"
```

bash / zsh (macOS):

```bash
docker run --rm --entrypoint python3 -v "$PWD/out:/out:ro" ghcr.io/mastodonsec/op06d@sha256:8bfa80d44af4815333c4b73cadb196cd81cb8a81acf7239edbf96523fcdaca53 -c "import contextlib, sys; from op06d.audit import read_log; from op06d.evidence import EvidenceStore; run, fid, log = sys.argv[1:4]; keep = contextlib.ExitStack(); s = keep.enter_context(EvidenceStore.read_snapshot('/out/evidence.db')); e = {x.seq: x for x in read_log(log)}; a = {x.action_id: x for x in s.list_actions(run)}; [print(f'action {x.iteration} {x.tool} {x.target}: gate_decision seq {x.gate_seq}, action_executed seq {x.executed_seq}') for x in (a[r.action_id] for r in s.list_finding_actions(run, fid))]; [print(f'earlier version {h.n} ({h.kind}): {e[h.audit_seq].event} seq {h.audit_seq}: {e[h.audit_seq].reason}') for h in s.list_finding_history(run, fid)]" "<run_id>" "<finding id>" "/out/audit/<engagement>.audit.jsonl"
```

**Expected output:** one `action` line per action that recorded the finding, then one
`earlier version` line per change. For the lab quick start's `dvwa.lab` port finding:

```
action 1 nmap dvwa.lab: gate_decision seq <n>, action_executed seq <n>
earlier version 1 (adjusted): finding_adjusted seq <n>: Open 80/tcp - HTTP (Apache httpd 2.4.25) (592f78c5fe8e31a4): info -> low, category service -> misconfiguration by cleartext-http-content-port-80
```

Each `seq` is the `"seq"` field of one line of the audit log. The entry at
`gate_seq` holds the gate's `reason`, the one at `executed_seq` the tool's status and
the SHA-256 of its output, and `finding_history`'s entry 1 holds the finding as the
tool reported it. A run recorded by an earlier version has no `finding_actions` or
`finding_history` rows and no `gate_seq` or `executed_seq`; its actions are matched to
the audit log by tool, target and `iteration`.

### Read Limitations before calling a target clean

"Findings: none", or a host with no findings, is not a clean result until the report's
**Limitations & Notes** section says nothing that undermines it, and only for what
**Assessment coverage** says was assessed. Each entry in Limitations is
`<kind>: <detail>`.

**Assessment coverage**, after Methodology, lists every action that completed, by
target and tool:

- nmap: the ports per host and the profile (for example `top 1000 TCP ports (service profile)`),
  the detection it added, its scripts, and the scan type (`SYN scan`, or
  `TCP connect scan (no raw-socket privileges)` on Docker Desktop). TCP only: no UDP.
- httpx: the open TCP ports it probed, what it recorded per port (status code, page
  title, Server header, technologies, and the TLS version, cipher and certificate over
  HTTPS), and that HTTP redirects are not followed.
- ffuf: the service URLs it searched, the wordlist (its name, the combined entry count,
  and each SecLists file's source, commit, SHA-256 and entry count), how many of the
  requests it could send were sent and at what rate, that auto-calibration filtered
  missing-page responses, and that redirects are not followed, with no recursion and
  no extensions. For each service where it completed and found no path, it says
  `No path found on <url>: <n> requests sent there.`, with ` (host name <name>)` after the
  URL when the target was a name.
- nuclei: the template pin, the tags, the number of templates loaded, that templates
  tagged `vuln` and the other intrusive and exploit tags were excluded (so generic web
  checks tagged `vuln`, such as missing security headers, did not run), and that HTTP
  redirects are not followed. It names every web service nuclei scanned
  (`Web services scanned: http://203.0.113.5:80, https://203.0.113.5:8443.`): web checks
  did not run on a port that is not named. Its other templates (network, SSL, JavaScript,
  DNS) connect only to the ports they name themselves, not to every open port. When httpx
  confirmed no service, it says that nuclei tried only ports 80 and 443 for web services,
  and that a web service on any other port was not scanned.
- an action stopped at its deadline:
  `Stopped at the authorization window end before it finished: what it would have assessed was not covered, and its partial output is not used. See Limitations & Notes.`
  (with the LLM planner, `Stopped at the run's wall-clock limit ...` when that came first).

- openvas: the address, the TCP ports it scanned, the scan config's full name with its
  id and families SHA-256, the alive test, `max_hosts` and `max_checks`, how many
  results with a QoD of 70 or more it kept, and how many below 70 it did not report (or
  `not counted`); then, when it applies, how many of the results read were left out
  because they cannot describe the target, and on which ports TLS versions, cipher suites
  and certificates were checked. Methodology's approach text says that OpenVAS's checks
  can make a login attempt with the dummy account `OpenVASVT`, and names the host and port
  when a stored result shows one. Methodology has an `openvas` heading with the config's name and id,
  the left-out families, that safe checks and virtual-host expansion were set when the
  config was created (gvmd does not report them back), the feed versions and the GMP
  version, the load settings and the engagement's pre-approval (`pre-approved by the
  engagement (authorized_by ..., ...): openvas has no packets-per-second cap; ...`, also
  at the end of the action's gate reason in Assessment Activity), Greenbone's severity bands (Critical 9.0 to 10.0, High 7.0
  to 8.9, Medium 4.0 to 6.9, Low 0.1 to 3.9, Log 0.0 as Info) and the Greenbone
  Community Feed notices. The tool versions add `OpenVAS (GMP <version>, NVT feed <version>)`.
  The same heading has the egress gateway: the allowlisted addresses, the list's
  SHA-256, its expiry and what happened to it at close, the egress check before RUN NOW
  with each probe's result, and each address's own check. Findings, coverage and
  Methodology name the scanned addresses, never their stand-ins.

It then lists what OP-06D does not perform: exploitation, authenticated testing,
application-logic testing and UDP scanning; TLS/SSL configuration review, unless OpenVAS
found a TLS service in the run and checked it; and web
content and directory discovery when no ffuf action completed in the run. Other actions that did not complete or did not run are not
described there; a line points to the Executive Summary, which lists them. When
nothing undermines the run, Limitations reads
`No tool errors, normalization issues or off-target activity were recorded for this engagement. See Assessment coverage for what was and was not assessed.`

The Executive Summary flags incomplete coverage, but it does not replace this section.
When an action on an in-scope target lost its results or did not run, the summary
adds a sentence after the finding count, for example:

```
Coverage is incomplete: port and service discovery (nmap) did not complete for 203.0.113.10 (host timeout). See Limitations & Notes.
```

It names up to three such actions (tool, target, cause) and counts the rest. An action
counts when:

- it ran and its status is not ok (a tool error code such as `host_timeout`,
  `timeout`, `host_unreachable`, `httpx_failed`, `ffuf_failed` or `nuclei_failed`): "did not complete";
- it was stopped at its deadline (`deadline_reached`): "did not complete", with the
  cause `stopped at the authorization window end` (or `stopped at the run's wall-clock
  limit`);
- nmap finished but skipped one or more hosts at `--host-timeout`: "did not complete"
  for the skipped hosts;
- its approval was not granted (declined, no answer in time): "did not run";
- it was refused as `profile_too_slow` or `window_too_short`: "did not run".

An httpx action skipped because nmap found no open TCP ports there is not listed:
nothing was left unprobed. It is in Limitations as `httpx_not_run`. Likewise an ffuf
action skipped because httpx confirmed no HTTP(S) service there is in Limitations as
`ffuf_not_run`.

A "did not run" action is not listed when a later action with the same tool on the same
target ran with status ok.

Actions that ran point to Limitations & Notes, actions that did not run point to
Assessment Activity. Scope and window refusals are the guardrail working and are not
listed, nor is the Docker Desktop connect scan, whose results are still recorded. A run
that was stopped, exited at the run brief or did not finish says so first, and the
action in flight at a stop is covered by that sentence. Under **Tools used** in
Methodology, a tool whose every executed action lost its results reads, for example,
`nmap 7.93 (did not complete; see Limitations & Notes)`. With findings, the summary
names the highest severity rated, or how many findings are critical or high. With none,
it says every tested asset responded within expected parameters only when no coverage
was lost.

Look for these in particular:

- `nuclei_low_template_coverage`: nuclei loaded no templates, or the count could not
  be read, so it is not known what was checked:
  `nuclei on <target> loaded 0 templates. "No findings" from this action does not mean the target is clean.`
  or
  `nuclei on <target>: the number of templates loaded could not be read, so it is not known what this scan checked. "No findings" from this action does not mean the target is clean.`
- `nuclei_failed`: nuclei exited with an error and its results are missing:
  `nuclei on <target> (<pinned ip>) exited with code <code>: <cause>. No results from this action should be relied on.`
  The cause is nuclei's own error line (for a selection that matches no template,
  `Could not run nuclei: no templates provided for scan`). Without one it is
  `no templates matched the selected tags/severity/template ids` when nuclei's stats
  show the selection matched no template, and otherwise
  `nuclei reported an error (details are kept in the evidence)`. nuclei's full error
  output is kept with the entry in the evidence store
  ([nuclei-tool.md](nuclei-tool.md#carried-over-from-the-nmap-wrapper)).
- `httpx_not_run`: the httpx action for a host did not run because nmap found no open
  TCP ports there, or no port scan of it completed:
  `httpx on <target> did not run: nmap found no open TCP ports on <address> in this run, so httpx had nothing to probe there`.
  When the nmap action failed, its own entry says why.
- `httpx_port_unreachable`: a port open in nmap's scan refused or reset httpx's connection, or
  the connection got no reply:
  `<address>:<port>/tcp (open in this run's port scan) did not accept httpx's connection (<refused|reset|silent>: <error>), so it was not assessed.`
- `httpx_no_answer`: a port open in nmap's scan sent httpx no answer before its timeout:
  `<address>:<port>/tcp (open in this run's port scan) sent httpx no answer before its timeout (<error>), so it was not assessed.`
- `httpx_no_http`: a port open in nmap's scan answered, but neither as HTTPS nor as HTTP:
  `<address>:<port>/tcp (open in this run's port scan) answered neither HTTPS nor HTTP to httpx (<error>), so it was not assessed as a web service.`
- `httpx_not_projectdiscovery`: the `httpx` on the path is not ProjectDiscovery's (the
  Python HTTP library installs a command of the same name), so httpx did not run. From
  the image this does not happen; from source, set `OP06D_HTTPX` to ProjectDiscovery's
  binary.
- `ffuf_not_run`: the ffuf action for a host did not run because httpx confirmed no
  HTTP(S) service there, or no httpx probe of it completed:
  `ffuf on <target> did not run: httpx confirmed no HTTP(S) service on <name> (<address>) in this run, so ffuf had nothing to work on there`.
- `ffuf_stopped_at_maxtime`: ffuf reached its time limit on a service before the end of
  the wordlist; the paths it found are reported, the rest of the list was not tried.
- `ffuf_calibration_filtered_all`: a service answers paths that do not exist the same
  way as real ones, and auto-calibration filtered every response, so no path there
  could be assessed.
- `ffuf_request_errors`: some of ffuf's requests to a service failed (timeout or
  connection error); those paths were not assessed.
- `ffuf_not_identified`: the `ffuf` on the path did not print exactly
  `ffuf version: <x.y.z>` for `-V`, so ffuf did not run. From source, set `OP06D_FFUF`
  to a release build.
- `openvas_rate_not_capped`: an OpenVAS scan ran; OP-06D limited it to `max_hosts` and
  `max_checks`, but its request rate was not capped.
- `openvas_may_disrupt`: an OpenVAS scan ran; its checks can exhaust or crash fragile
  services. If the client reports an outage in the window, compare its time with the
  scan's `scan_started` and `scan_finished` entries.
- `openvas_results_left_out`: OpenVAS gave results that describe the egress gateway and not
  the target (IP Forwarding Enabled, Traceroute). They are not findings; whether the
  target forwards IP packets, and the network route to it, were not assessed.
- `openvas_not_run`: the OpenVAS action did not run: nmap found no open TCP ports on
  the address, `max_rps` is below 10, or the egress gateway refused it (an `egress_`
  code); or the scan never started, with the reason:
  gvmd not ready (a feed loading, the scanner not answering or no VTs loaded), no
  connection or login, a GMP call gvmd refused (its status and text), or a scan config
  of the same name that differs.
- `openvas_failed`: the OpenVAS scan failed after it started; the entry has the error,
  and the results read before it are kept and marked partial.
- `openvas_stop_not_confirmed`: gvmd did not confirm a stop; the scan may still be
  running ([OpenVAS scans](#openvas-scans)).
- `openvas_results_truncated`: more than 1,000 OpenVAS results for one address; the
  first 1,000 are in the report.
- `nmap_degraded`: nmap ran in a reduced mode. On Docker Desktop this is the connect
  scan (step 2). When nmap gave up on hosts it reads, with the fixed planner,
  `nmap skipped <n> host(s) (<addresses>) at --host-timeout <seconds>s before the scan finished (profile '<profile>', <ports> ports per host, max_rps <max_rps>). No port or service results were recorded for them, so the absence of findings does not mean no ports are open. Raise the engagement's max_rps, and if the scanning host is a VM, check that it uses bridged networking, not the hypervisor's NAT.`
  With the LLM planner the remedy is
  `Rerun with fewer ports (the 'quick' profile or a 'ports' list) or a higher max_rps, and if the scanning host is a VM, check that it uses bridged networking, not the hypervisor's NAT.`
  For the network check see
  [If the scanning host is a VM, bridge it](#if-the-scanning-host-is-a-vm-bridge-it).
  When every host that answered timed out (status `host_timeout`), this one entry
  covers it: the report does not list the `host_timeout` issue that names the same
  hosts.
- `redirect_not_followed`: the base URL of an HTTP service answered with a redirect
  to the same host, and nmap, httpx and nuclei, which do not follow redirects, saw
  only the redirect. It is listed once, whichever tools saw it. When the run requested an
  address by several host names, httpx's entries end with `Host name requested: <name>.`,
  one entry per name that redirects. A redirect to another path on the same scheme and port reads
  `http://<ip>:<port>/ answered with a redirect to <location>. Checks that read the base URL's response saw only the redirect; the pages behind it were not assessed. Templates that request their own paths were not affected.`
  A redirect to another scheme or port reads
  `http://<ip>:<port>/ answered with a redirect to <location>; checks were not run past the redirect.`
  followed by `<origin> was assessed by this run.` when a completed nuclei action in
  this run was given that scheme and port on the same host, or
  `<origin> is covered only if it is scanned separately.` otherwise. The services httpx
  confirmed and nuclei scanned count. A nuclei action given the bare address does not,
  because nuclei chose the scheme and port itself. A redirect to another host is
  `redirect_target_not_assessed` when that host is out of scope.
- `deadline_reached`: an action was stopped at its deadline and its results are
  missing:
  `<tool> on <target> was stopped at the authorization window end (<time>) after <n>s, before it finished. Its partial output is not used, so what this action would have assessed on <target> was not covered.`
  Rerun what it would have covered in a later window, with margin.
- `default_answer_only`: one entry per run, with each web service that gave only a
  default answer and the signs seen there. Each host name requested on a service is judged
  on its own, so a name that reached a site does not hide one that did not. A name is
  listed when no path was found for it and one of these holds: its root answered 404 or 421 and ffuf completed there; its
  root answered 404 or 421 with the default certificate of Traefik or of the Kubernetes
  ingress controller; its page is the default page of nginx, Apache on Debian or Ubuntu,
  or IIS, and ffuf completed there. A search that stopped at its time limit, failed or did
  not run does not count as completed. The entry reads
  `OP-06D got only a default answer from: <url> (<signs>). OP-06D does not know whether other sites exist there. Sites may be served there under their own host names: ask the client for the host names served at these addresses, add them to the scope, and run again. OP-06D never guesses host names.`
  A service requested by a listed host name reads `<url> when requested as <name>`. The
  bare address is listed only when no name reached a site on that service. When a host
  name was requested on the address, the entry says `host names this run did not request` instead of `their own host names`. In the
  new run, list the names as in [step 3](#3-write-the-engagement-file).
- `default_vhost_not_scanned`: with `name_and_ip: once`, the IP's default
  virtual host was not assessed. There is one entry per IP, naming the tools concerned:
  `<ip>: httpx, ffuf and nuclei scanned <hostnames> on this address, so the default virtual host of <ip> was not assessed by httpx, ffuf and nuclei. Setting intensity.name_and_ip: both in the engagement file covers it.`
- `nuclei_known_false_positive`: nuclei matched a template matcher that OP-06D
  lists as a known false positive, so the match is not in the findings. The
  result is kept in the evidence store, marked as suppressed. The note names
  the template, matcher, target and reason:
  `waf-detect matched apachegeneric on <target> (<matched URL>); not reported as a finding (known false positive: this matcher keys on generic Apache response traits, so it matches plain Apache servers and does not show a WAF).`
  It does not mean a WAF is present or absent: a real WAF matched by another
  `waf-detect` matcher is still reported as a finding.

Any other tool error code (`timeout`, `host_unreachable`, `off_target_activity` and
the rest) means that action's results are missing or were
cut; [nmap-tool.md](nmap-tool.md), [httpx-tool.md](httpx-tool.md),
[ffuf-tool.md](ffuf-tool.md) and [nuclei-tool.md](nuclei-tool.md) explain each.
Also compare the Assessment Activity table with the `plan` line: every action in the
plan should be there, and a refused one says why.

### Raised severities

Findings carry the severity the tool gave them, except where OP-06D's bundled
severity mapping raises a common hardening finding: a server banner that shows
a version, SSH password logins, SHA-1 message authentication over SSH. Such a
finding's Severity line names the tool's rating and why it was raised:

```
- **Severity:** Low (nuclei rated info; raised by OP-06D severity mapping: The SSH server accepts password logins, which exposes it to password guessing; allow key-based logins only.)
```

The summary counts and the Findings grouping use the raised severity. The
mapping only raises, and raises each banner once per host and port in an
action. The rules are in
[nuclei-tool.md](nuclei-tool.md#severity-mapping). Review a raised finding as
you would any other.

An ffuf finding is one web path and its status, titled `Web path <path> (HTTP
<status>)`, Info unless a path rule raises it: a version-control or environment
file (`/.git/...`, `/.env`) answering 200 is High; a metrics endpoint
(`/metrics`, `/actuator/prometheus`) or a backup file (`.bak`, `.old`, `.orig`,
`~`) answering 200 is Medium; API documentation (`api-docs`, `swagger`,
`openapi`) or a file-share directory (`/ftp`, `/backup`, `/uploads`) answering
200 or a redirect is Low. The rules are in
[ffuf-tool.md](ffuf-tool.md#path-rules). A path ffuf and a nuclei template both
report, such as an OpenAPI description, appears once for each tool.

A web service served over HTTP without TLS is rated on its nmap open-port
finding, titled `Served over HTTP without TLS: Open <port>/tcp ...`, in
category misconfiguration. Content over HTTP on port 80 is Low; on any other
port, Medium, and the finding asks you to confirm with the owner whether the
service is in use. A nuclei panel over HTTP is Medium. A port counts when nmap
named the service HTTP or httpx got an HTTP answer there, so a web service on an
unusual port that nmap guessed as something else is rated too, with the line
`HTTP: identified as HTTP by httpx; nmap's service guess differs`. When nmap's
`http-title` did not run, httpx's answer decides; with neither, port 80 is Info
with `Redirect behaviour not checked` and any other port is Medium. A port whose
base URL redirects to HTTPS is not rated. The finding says whether the host also offers HTTPS and
how to fix it; the full rule is in
[nmap-tool.md](nmap-tool.md#output) under "Web services served over HTTP
without TLS". This rating is applied when the run ends, so the stream's
`done` lines show these ports as `info`.

A nuclei finding's links are labelled **Template references**: they come from the
template's author, not from the target. A detection (technology) finding shows none,
and a link that names a CVE the finding does not claim is left out of the report, so a
detection finding does not read as a vulnerability. The evidence store keeps the full
list
([nuclei-tool.md](nuclei-tool.md#references-in-the-report)).

### Merged findings

One product often reaches the tools several times: nmap, nuclei and OpenVAS each
identify the web server or PHP on a port, and OpenVAS reports one version check per
vulnerability fixed in a later release. When the run is closed, OP-06D merges such
findings with its bundled rule file,
[`finding_merge.json`](../src/op06d/finding_merge.json):

- **The same product from several tools** (rule kind `same_product`): findings that
  identify one product on the same host and port become one finding titled, for
  example, `Apache HTTP Server 2.4.25 detected`. The product is keyed on its CPE
  vendor and product (part `a`, else `o`): nmap's confirmed service CPE, the `CPE:`
  line of the OpenVAS detection results the rule names by NVT OID, and the nuclei
  templates and `tech-detect` matches the rule maps to a CPE. OpenVAS banner results
  (`HTTP Server type and version`, `HTTP Server Banner Enumeration`, by OID) join only
  when their banner names the product. The file's product table lists CPE aliases
  (for example nginx under `f5`, `nginx` and `igor_sysoev`) and the product-specific
  matches for tools that give no CPE, such as nuclei `php-detect`; a CPE not in the
  table still merges on its own vendor and product. An OpenVAS Detection
  Consolidation result reported without a port (`general/tcp`) joins the findings
  on the port its detection text names in its one `Location: <port>/<tcp|udp>`
  line, for example `Location: 80/tcp`; the merged finding takes that port, and the
  result itself is still stored without one. A result with no Location, several, or
  one that does not parse, and every other result on `general/tcp`, merges per
  host, never with a port's findings. A result reported on a port keeps its own port.
- **Version checks of one product within one tool** (`version_check`): OpenVAS
  results that compare the same installed version of one product on the same host
  and port become one finding titled, for example, `Outdated Apache HTTP Server
  2.4.25`, with the union of their CVEs. These are matched by name, anchored on the
  product's CPE when the detection text names one.

When the tools report different versions of the product, the title names none and
**Versions reported** shows each tool's version, for example `nmap 7.4p1, openvas
7.9p1; the sources report different versions`; OP-06D does not choose between them.

httpx's per-service finding (`HTTP <status> on <port>`) is never merged: it states
the service's response, not one product. When its technologies name the merged
product, the merged finding cites it under **Also seen by httpx** (the technology
and the httpx finding id), and the httpx finding is still reported on its own.

A merged finding has the highest severity and CVSS of its members, never a new
score. Its **Source tools** line names the tools, **Underlying findings** says how
many tool findings it stands for, and an expandable list (open in the PDF) gives
each one: finding id, tool, severity, host, port, version and title. Its affected asset
names every host name the findings were seen on. The Executive Summary,
its severity counts and the run's summary count a merged finding once; the Executive
Summary says how many findings the tools reported (`Total findings: 26 (from 27 tool
findings)`). Methodology names the rule file, its
version and its SHA-256 under **Duplicate findings**.

A merge never joins findings of two rules, two hosts or two ports, and never a
finding the severity mapping rated, which carries an issue of its own: the
`Served over HTTP without TLS` port finding stays separate even when its nmap
service is the merged web server. ffuf paths, OpenVAS results without a rule (such as
`OS End Of Life Detection` and `Cleartext Transmission of Sensitive Information via
HTTP`) and every other finding are reported as before. A finding that two rules could
take joins neither, so the result does not depend on the order of the rules. The
evidence store keeps every tool finding unchanged; the merge groups
are stored beside them, and the `findings_merged` audit entry records each group's
rule and member finding ids. `op06d report` renders a run with the groups stored when
it was closed; a run closed without them is rendered finding by finding. If the
bundled rule file is missing or does not load, `op06d run` refuses to start.

### Review and keep

The report is a draft until you have reviewed it: confirm or discard each finding,
add what the Limitations mean for this client, and say so if the run was stopped.
OP-06D does not do that judgment for you.

Keep the whole `out` directory, with the engagement file you ran, as the engagement
record: the report, the evidence store, the audit log and the launch records belong
together, and the audit check above needs all of them. Postflight's manifest lists
each file with its SHA-256, and the engagement file's hash: keep it with the copy.
