# Running OP-06D from the container image

The image `ghcr.io/mastodonsec/op06d` holds OP-06D and the toolchain validated
in the isolated lab:

| Component | Version |
|---|---|
| nmap | 7.93 (Debian package `7.93+dfsg1-1`) |
| tini | Debian package `0.19.0-1+b3`, the container's init |
| httpx | v1.13.1, ProjectDiscovery's HTTP(S) prober, at `/usr/local/bin/httpx` (`OP06D_HTTPX`) |
| ffuf | v2.3.0, at `/usr/local/bin/ffuf` (`OP06D_FFUF`); its wordlist is bundled in the OP-06D package ([ffuf-tool.md](ffuf-tool.md#the-wordlist)) |
| nuclei | v3.11.1 |
| nuclei-templates | v10.5.1, at `/opt/nuclei-templates`, read-only |
| Python dependencies | hash-pinned from `uv.lock`, including the hosted LLM provider (`llm-anthropic`), PDF reports (weasyprint) and the GMP client for OpenVAS (python-gvm) |

It is built for `linux/amd64` and `linux/arm64` from the repository
`Dockerfile`; the lab's scanner is the same image plus test tools (see the lab
runbook, [lab/RUNBOOK.md](../lab/RUNBOOK.md)). The httpx, ffuf and nuclei release
archives are checked against the SHA-256 in each release's checksums file during the
build, and the build checks that the httpx binary is ProjectDiscovery's and that ffuf
prints exactly `ffuf version: <pinned version>`, and reads ffuf's bundled wordlist
against its pinned hashes. It fetches nothing at run time: the httpx and nuclei update
checks are off, ffuf has none, and the template set is read-only.

Tags: `<version>` and `<version>-nmap7.93-httpx1.13.1-ffuf2.3.0-nuclei3.11.1-tpl10.5.1`. Pin by digest
(`ghcr.io/mastodonsec/op06d@sha256:...`) and verify the signature first (see
[Verify the image](#verify-the-image)).

## What's in the box

The table above is all you need to install: the image ships the tools and templates at the
versions validated in the lab, and ffuf's wordlist (three SecLists files, pinned by commit
and SHA-256) is part of the OP-06D package.

- **What runs on a client network is what was validated and signed.** No tool, update or
  template is fetched during an engagement, the report states which versions ran, and a
  compromised upstream can't reach a client network through OP-06D.
- **New tools and template updates arrive as new image releases.**
- **The planner chooses among the included tools** and never installs anything. The LLM
  planner is not offered ffuf or OpenVAS, which run only in the fixed plan.
- **OpenVAS is optional and not in the image**: see [OpenVAS (Greenbone)](#openvas-greenbone).

## What the image does for you

- **Entrypoint `op06d`, under tini.** `docker run IMAGE version` prints OP-06D's
  version and the tool pins; `docker run IMAGE plan ...` previews an engagement
  without sending traffic or writing anything; `docker run IMAGE preflight ...` and
  `docker run IMAGE postflight ...` run the checks before and after a run;
  `docker run IMAGE launcher` prints the host launcher, a file that runs both, the run
  and the Docker-side checks from the host ([below](#the-host-launcher))
  ([The launch checks](#the-launch-checks)); `docker run -it IMAGE run ...` shows the
  same preview, asks EXIT / RUN NOW and, on RUN NOW, runs it. The
  entrypoint is `/usr/bin/tini -- op06d`: tini is PID 1, passes SIGINT (Ctrl+C on an
  attached `docker run`) and SIGTERM (`docker stop`) on to op06d, and reaps the tool
  processes. op06d handles both signals the same way: it stops the running nmap,
  httpx, ffuf or nuclei process, closes the run as `interrupted`, writes the partial report and
  exits with 130 (SIGINT) or 143 (SIGTERM), well inside `docker stop`'s default
  10 seconds; `docker stop -t <seconds>` allows longer, for a PDF report. A second
  signal makes it exit at once and leaves the run `running`; `op06d runs --close`
  closes it later. Each tool runs in its own process group, which a stop signals as a
  whole, and dies with SIGKILL if op06d is killed. See
  [Stopping a run](operator-runbook.md#stopping-a-run) and
  [Closing a run left running](operator-runbook.md#closing-a-run-left-running).
- **Baked toolchain.** `op06d run` (and `op06d plan` and `op06d preflight`) uses the image's template
  directory, and `run` records the image's nmap, httpx, ffuf, nuclei and template versions in
  the report, so you pass none of `--template-dir`, `--templates-pin`, `--nmap-version`,
  `--httpx-version`, `--ffuf-version`, `--nuclei-version`. A flag that names something else is refused (the report
  must not claim versions that did not run).
- **Non-root.** The image runs as uid 10001 by default; on Linux run it as your
  own user (`--user`).
- **Output safety.** `--out` must be a writable directory on a mounted volume.
  Otherwise `op06d run` refuses before any action: the audit log written there
  is the liability record, and a `--rm` container must not take it with it.

## Mounts

| Mount | Mode | In the container |
|---|---|---|
| the engagement file | read-only | `/work/engagement.yaml` (pass `--engagement engagement.yaml`) |
| the model profiles file, with `--planner-profile` | read-only | `/work/model-profiles.yaml` (pass `--model-profiles model-profiles.yaml`) |
| the profile's key file, for `key: file:...` | read-only, mode 0600 | the path the profile names |
| one output directory | read-write | `/out` (pass `--out /out`): report, `evidence.db`, `audit/` |
| the control folder, with `--control` | read-write | `/control` (pass `--control /control`); separate from `/out` |
| the folder of engagement files, for `op06d worker` | read-only | `/engagements` (pass `--engagements /engagements`) |

Create the output directory before the run, owned by the user the container
runs as; if Docker creates it, it is owned by root and the run is refused.

Secrets are passed only at run time, never baked into the image: put
`ANTHROPIC_API_KEY=...` in a file readable only by you and add
`--env-file <that file>` for `--planner llm --llm-provider anthropic`. A
[model profile's](llm-planner.md#model-profiles) key is passed the same way, under the
variable its `key: env:NAME` names, or as a mounted file.

`op06d run` prints the run brief (the same preview as `op06d plan`) and asks EXIT /
RUN NOW before its first action, and a `--planner llm` run can also stop for operator
approval. Both prompts need a terminal on both stdin and stdout: add `-it` to
`docker run`. Without it, the run prints the brief and ends with EXIT (status
`exited`, exit status 3), and every action that needs approval is declined without a
prompt. For an unattended run, add `--run-now` to answer RUN NOW in advance. The full
commands are in the [operator runbook](operator-runbook.md#5-run-and-monitor).

### The control folder

`op06d run --control /control` lets another container ask the run to stop
([operator runbook](operator-runbook.md#letting-another-process-stop-the-run---control)).
Create the folder before the run, next to the output directory and never in it, owned by
the user the container runs as and with access for that user only (`chmod 700`). Add
`-it`, which the one-time codes need, and the mount, to the run's `docker run` command:

```
-v "$PWD/control:/control"
```

The other container mounts the same folder read-write and runs as the same user; it needs
no write access to the output directory. The host launcher does not mount a control
folder and refuses `--control`. For runs started in the web UI, see
[Runs from the browser](#runs-from-the-browser).

## The launch checks

`op06d preflight` (before a run) and `op06d postflight` (after it) each run a fixed
sequence of checks and stop at the first one that is not PASS
([operator runbook](operator-runbook.md#the-launch-checks-op06d-preflight)). Both take
the output folder's writer lock and save their events under `/out/launch/`, so both
mount `out` read-write; in the image `/out` must be on a mounted volume, as for `run`.

| Command | Mounts | Network |
|---|---|---|
| `preflight` | the engagement file (read-only), `out` (read-write); with OpenVAS also gvmd's socket volume, the egress sockets' volume and the GMP password file, as for `run` | the run's (`--network host` on Linux), so names resolve as they will for the run |
| `postflight` | the engagement file (read-only), `out` (read-write); with OpenVAS also the egress sockets' volume and the GMP password file | none (`--network none`) |

bash (Linux):

```bash
docker run --rm \
  --network host \
  --user "$(id -u):$(id -g)" \
  -v "$PWD/engagement.yaml:/work/engagement.yaml:ro" \
  -v "$PWD/out:/out" \
  ghcr.io/mastodonsec/op06d@sha256:<digest> \
  preflight --engagement engagement.yaml --out /out
```

bash (Linux):

```bash
docker run --rm \
  --network none \
  --user "$(id -u):$(id -g)" \
  -v "$PWD/engagement.yaml:/work/engagement.yaml:ro" \
  -v "$PWD/out:/out" \
  ghcr.io/mastodonsec/op06d@sha256:<digest> \
  postflight --engagement engagement.yaml --out /out
```

Preflight with OpenVAS, with the run's mounts:

bash (Linux):

```bash
docker run --rm \
  --network host \
  --user "$(id -u):$(id -g)" \
  -v "$PWD/engagement.yaml:/work/engagement.yaml:ro" \
  -v "$PWD/out:/out" \
  -v greenbone-community-edition_gvmd_socket_vol:/run/gvmd:ro \
  -v op06d-egress-socket:/run/op06d-egress:ro \
  -v "$PWD/gmp-password:/run/secrets/gmp-password:ro" \
  ghcr.io/mastodonsec/op06d@sha256:<digest> \
  preflight --engagement engagement.yaml --out /out
```

Postflight of a run with OpenVAS:

bash (Linux):

```bash
docker run --rm \
  --network none \
  --user "$(id -u):$(id -g)" \
  -v "$PWD/engagement.yaml:/work/engagement.yaml:ro" \
  -v "$PWD/out:/out" \
  -v op06d-egress-socket:/run/op06d-egress:ro \
  -v "$PWD/gmp-password:/run/secrets/gmp-password:ro" \
  ghcr.io/mastodonsec/op06d@sha256:<digest> \
  postflight --engagement engagement.yaml --out /out
```

The PowerShell 7 and macOS forms are in the operator runbook:
[preflight](operator-runbook.md#the-launch-checks-op06d-preflight) and
[postflight](operator-runbook.md#the-launch-checks-after-a-run-op06d-postflight).
Exit status: 0 every check PASS, 1 FAIL, 2 INCONCLUSIVE, 3 could not start.

## The host launcher

`op06d launcher` prints one Python file, stamped with the image's version. It runs on the
Docker host with Python 3.9 or later and the standard library only, on Linux, Windows and
macOS. Save it without changing its encoding.

bash / zsh:

```bash
docker run --rm ghcr.io/mastodonsec/op06d@sha256:<digest> launcher > op06d_launcher.py
```

PowerShell (through `cmd`, which writes the bytes as they are; PowerShell's own `>` can
change the encoding and the line ends):

```powershell
cmd /c "docker run --rm ghcr.io/mastodonsec/op06d@sha256:<digest> launcher > op06d_launcher.py"
```

Run it from the directory with `engagement.yaml` and `out`. `check` runs the Docker-side
checks and `op06d preflight`, `run` the run, `postflight` `op06d postflight`, and `all` the
three in order.

bash / zsh:

```bash
python3 op06d_launcher.py all --image ghcr.io/mastodonsec/op06d@sha256:<digest> --engagement engagement.yaml --out out
```

PowerShell 7:

```powershell
python op06d_launcher.py all --image ghcr.io/mastodonsec/op06d@sha256:<digest> --engagement engagement.yaml --out out
```

It gives preflight and the run the mounts, the network and the user shown on this page:
on Linux `--network host`, your uid and gid and, for the run only, `NET_RAW` and
`NET_ADMIN`; on Windows and macOS Docker's default network and no capability. With
OpenVAS it mounts the two socket volumes and the file `--gmp-password` names at the paths
the engagement file gives. With `--planner-profile` it mounts the model profiles file
and, for a key read from a file, the file `--planner-key` names at the path the profile
gives, both read-only. Every container it starts is named by the image's ID, with
`--pull never`: it never pulls an image, and never starts or changes the Greenbone stack.
Its options, checks, records and exit statuses are in the
[operator runbook](operator-runbook.md#the-host-launcher-check).

For the facts it needs, it runs `op06d launch-info --engagement FILE --json` in the image
with no network and only read-only mounts: the engagement's ID, SHA-256 and window, whether it enables openvas,
the socket paths and the credential's source (never the credential), and the literal
addresses in and out of scope. With `--egress-status` it also gives the egress gateway's
status, its packet counters included. With `--model-profiles` and `--planner-profile` it
also gives the profile's provider, whether the engagement allows it, and its key's source
(never the key). The command resolves no name, sends nothing to a target and writes no file.

## Linux (engagements)

Host networking plus two capabilities give nmap raw sockets for SYN scans and
full host discovery, as your own user. Never use `--privileged`. `--network host`
shares the Linux host's network, so if that host is a VM its network adapter mode
matters: see
[If the scanning host is a VM, bridge it](operator-runbook.md#if-the-scanning-host-is-a-vm-bridge-it).

Create `out`:

bash (Linux):

```bash
mkdir -p out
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
  ghcr.io/mastodonsec/op06d@sha256:<digest> \
  run --engagement engagement.yaml --out /out
```

How raw scanning works as a non-root user: the image carries a second copy of
nmap, `/usr/lib/op06d/nmap-raw`, with the file capabilities `cap_net_raw` and
`cap_net_admin`. OP-06D runs it, with `NMAP_PRIVILEGED=1`, only when the
container holds both capabilities (`--cap-add NET_RAW --cap-add NET_ADMIN`)
and `no-new-privileges` is not set; otherwise it runs the plain
`/usr/bin/nmap`. (Starting a binary whose file capabilities exceed the
container's capabilities fails outright, so the capable copy is never started
without them.) Without the capabilities nmap still works, as a TCP connect
scan, and the report's Limitations say so: host discovery then used only TCP
80 and 443, so hosts without either port open may have been reported as down.
Do not add `--security-opt no-new-privileges`: it disables the file
capabilities, and the scan falls back to a connect scan.

Local LLM (Ollama on the same host, `--planner llm --llm-provider local`):
with `--network host` the container shares the host's loopback, so the
default endpoint `http://127.0.0.1:11434` reaches an Ollama bound to
127.0.0.1. See [llm-planner.md](llm-planner.md). A model profile with that
`base_url` reaches it the same way.

## OpenVAS (Greenbone)

OpenVAS is not in the image. It is Greenbone's Community Edition stack, run
beside OP-06D with Greenbone's own compose file (about 9 GB of images, plus the
feed data). The image holds python-gvm, the client that drives gvmd over GMP on
gvmd's Unix socket. An engagement enables OpenVAS with `tool_options.openvas`
([openvas-tool.md](openvas-tool.md#enabling-it)), and the container then needs
three more mounts:

| Mount | Mode | In the container |
|---|---|---|
| gvmd's socket volume (`greenbone-community-edition_gvmd_socket_vol` with Greenbone's compose file) | read-only | `/run/gvmd` (`gmp_socket: /run/gvmd/gvmd.sock`) |
| the egress sockets' volume (`op06d-egress-socket`) | read-only | `/run/op06d-egress` (`egress_gateway_socket: /run/op06d-egress/gateway.sock`, `egress_probe_socket: /run/op06d-egress/probe.sock`) |
| a file holding the GMP password, mode 0600 | read-only | for example `/run/secrets/gmp-password` (`tool_credentials.openvas.source: file:/run/secrets/gmp-password`) |

The user the container runs as must be able to open the socket and read the
password file. Check the socket's owner and mode on the volume; when only its
group may use it, add `--group-add <that group id>` to `docker run`.

bash (Linux):

```bash
docker run --rm -it \
  --network host \
  --cap-add NET_RAW --cap-add NET_ADMIN \
  --user "$(id -u):$(id -g)" \
  -v "$PWD/engagement.yaml:/work/engagement.yaml:ro" \
  -v "$PWD/out:/out" \
  -v greenbone-community-edition_gvmd_socket_vol:/run/gvmd:ro \
  -v op06d-egress-socket:/run/op06d-egress:ro \
  -v "$PWD/gmp-password:/run/secrets/gmp-password:ro" \
  ghcr.io/mastodonsec/op06d@sha256:<digest> \
  run --engagement engagement.yaml --out /out
```

OpenVAS's scanner, ospd-openvas, sends the scan's packets from its own
container, not from OP-06D's, and only through the OP-06D egress gateway
([openvas-tool.md](openvas-tool.md#egress-gateway)). Bring Greenbone up with
the overlay [`docker/openvas-egress.yaml`](../docker/openvas-egress.yaml) on
top of Greenbone's compose file, with `OP06D_IMAGE` set to this image by
digest:

```bash
OP06D_IMAGE=ghcr.io/mastodonsec/op06d@sha256:<digest> docker compose -p greenbone-community-edition -f compose.yaml -f docker/openvas-egress.yaml up -d
```

The overlay puts ospd-openvas on an internal network of its own
(`op06d-egress-inside`), with the egress gateway as that network's only other
member, and gvmd on no network. It adds two containers from this image:

| Container | Command | Capabilities | Networks |
|---|---|---|---|
| `op06d-egress-gateway` | `op06d egress-gateway --socket /run/op06d-egress/gateway.sock --inside 172.31.78.0/24 --stand-ins 172.31.78.128/25` | NET_ADMIN only; `net.ipv4.ip_forward=1`, `net.ipv4.icmp_ratelimit=0`, IPv6 off | `op06d-egress-inside` and `op06d-egress-outside` |
| `op06d-egress-probe` | `op06d egress-probe --socket /run/op06d-egress/probe.sock` | none | ospd-openvas's network namespace |

Both run read-only, with `no-new-privileges`, and keep their sockets on the
`op06d-egress-socket` volume. The image carries nftables (`nft`) for the
gateway. `op06d-egress-outside` is an ordinary bridge
network: the scan's packets leave the gateway there, so put it where the scan
has to start from, or replace it with the network that does. `op06d run`
never starts either container, and the OP-06D container needs no Docker
access and no leg on these networks. The lab replaces the outside leg with
the lab network ([lab/README.md](../lab/README.md#9-optional-openvas-greenbone)).

## Windows and macOS (Docker Desktop)

Docker Desktop runs containers in a VM. Its host networking forwards TCP and
UDP only, so nmap cannot send raw packets to your network: run without the
capabilities and without `--network host`. nmap then does a TCP connect scan,
and the report's Limitations say so (see above). This is supported for the lab
and for connect-scan recon; use Linux for engagements that need SYN scans. Do
not add `--cap-add NET_RAW --cap-add NET_ADMIN` here: raw packets would leave
the VM through Docker Desktop's user-space network stack, and the results
would not be reliable.

Create `out`:

PowerShell 7:

```powershell
New-Item -ItemType Directory -Force out | Out-Null
```

Run the engagement (`-it`, so you can answer EXIT / RUN NOW):

PowerShell 7:

```powershell
docker run --rm -it `
  -v "${PWD}/engagement.yaml:/work/engagement.yaml:ro" `
  -v "${PWD}/out:/out" `
  ghcr.io/mastodonsec/op06d@sha256:<digest> `
  run --engagement engagement.yaml --out /out
```

On macOS, Apple Silicon runs the native arm64 image. Create `out`:

bash / zsh (macOS):

```bash
mkdir -p out
```

Run the engagement (`-it`, so you can answer EXIT / RUN NOW):

bash / zsh (macOS):

```bash
docker run --rm -it \
  -v "$PWD/engagement.yaml:/work/engagement.yaml:ro" \
  -v "$PWD/out:/out" \
  ghcr.io/mastodonsec/op06d@sha256:<digest> \
  run --engagement engagement.yaml --out /out
```

Docker Desktop maps bind-mount ownership to your user, so `--user` is not
needed there. Local LLM: inside a Docker Desktop container the host is
`host.docker.internal` (192.168.65.254 on current versions; check with
`docker run --rm --entrypoint getent IMAGE hosts host.docker.internal`). The
local endpoint must be an IP literal, so pass
`--llm-endpoint http://192.168.65.254:11434 --llm-allow-private 192.168.65.254`,
or set `base_url` and `allow_private` to that address in a model profile. A key
file mounted there is readable by all inside the container and is refused: use
`key: env:NAME`.

## The web UI

`op06d web` shows runs, findings and reports in the browser, read-only without `--control`
([Look at runs in the browser](operator-runbook.md#look-at-runs-in-the-browser)). Mount the
output folder read-only and publish the port on 127.0.0.1 only. Inside the container it
has to listen on `0.0.0.0`, so it prints a warning about that address; `-p 127.0.0.1:...`
is what keeps the page on your machine. Never publish it as `-p 8706:8706`, and do not use
`--network host` with `--host 0.0.0.0`: other machines could then reach it.

bash (Linux):

```bash
docker run --rm \
  --user "$(id -u):$(id -g)" \
  -p 127.0.0.1:8706:8706 \
  -v "$PWD/out:/out:ro" \
  ghcr.io/mastodonsec/op06d@sha256:<digest> \
  web --out /out --host 0.0.0.0
```

PowerShell 7:

```powershell
docker run --rm `
  -p 127.0.0.1:8706:8706 `
  -v "${PWD}/out:/out:ro" `
  ghcr.io/mastodonsec/op06d@sha256:<digest> `
  web --out /out --host 0.0.0.0
```

bash / zsh (macOS):

```bash
docker run --rm \
  -p 127.0.0.1:8706:8706 \
  -v "$PWD/out:/out:ro" \
  ghcr.io/mastodonsec/op06d@sha256:<digest> \
  web --out /out --host 0.0.0.0
```

Open `http://127.0.0.1:8706/` and enter the access code it prints. For more folders, mount
each one and repeat `--out`. To use another port on your machine, change only the first
number: `-p 127.0.0.1:9000:8706`, then open port 9000.

### Runs from the browser

[docker/op06d-web.yaml](../docker/op06d-web.yaml) starts `op06d worker` and `op06d web` from
one image, on a Linux host
([Run from the browser](operator-runbook.md#run-from-the-browser)):

| | `worker` | `web` |
|---|---|---|
| Network | the host's, with `NET_RAW` and `NET_ADMIN`, as [above](#linux-engagements) | its own, published on `127.0.0.1:8706` only |
| `engagements/` | read-only | not mounted |
| `out/` | read-write | read-only |
| `control/` | read-write | read-write |
| Capabilities | those two | none, with `no-new-privileges` |

Both run as `OP06D_USER`, and neither has the Docker socket. Save the file in a directory of
its own. The folders are beside it and must exist, owned by that user:

```bash
mkdir -p engagements out control && chmod 700 control
export OP06D_IMAGE=ghcr.io/mastodonsec/op06d@sha256:<digest> OP06D_USER="$(id -u):$(id -g)"
docker compose -f op06d-web.yaml up -d
```

Read the access code from the log of the web UI. It is new at each start:

```bash
docker compose -f op06d-web.yaml logs web
```

The worker's log, `docker compose -f op06d-web.yaml logs -f worker`, has the lines `op06d run`
prints. `docker compose -f op06d-web.yaml down` stops both, and closes an active run as
interrupted first; it has 60 seconds for that.

For the chat, save [docker/op06d-web-chat.yaml](../docker/op06d-web-chat.yaml) too, put
`model-profiles.yaml` beside it, create `chat-log/`, and name the profile:

```bash
mkdir -p chat-log
export OP06D_CONSOLE_PROFILE=claude ANTHROPIC_API_KEY
docker compose -f op06d-web.yaml -f op06d-web-chat.yaml up -d
```

### The chat in the container

For the [chat about a run](operator-runbook.md#ask-about-a-run), add three things to the
command above:

- **A writable folder for the chat log**, apart from the output folder, which stays
  read-only. On Linux create it first, so that it belongs to your user.
- **The model profiles file**, read-only.
- **The key**, if the profile has one, as an environment variable: `key: env:NAME` in the
  profile and `-e NAME` without a value, so that the key is not in the command. A key file
  mounted from Windows or macOS is refused.

The container also needs a network that reaches the model endpoint. The default bridge
network reaches a cloud provider. `127.0.0.1` in a profile is the container itself: for a
model server on the Docker host, use the host's address in `base_url` and `allow_private`.

```bash
mkdir -p chat-log
docker run --rm \
  --user "$(id -u):$(id -g)" \
  -p 127.0.0.1:8706:8706 \
  -e ANTHROPIC_API_KEY \
  -v "$PWD/out:/out:ro" \
  -v "$PWD/chat-log:/chat-log" \
  -v "$PWD/model-profiles.yaml:/model-profiles.yaml:ro" \
  ghcr.io/mastodonsec/op06d@sha256:<digest> \
  web --out /out --host 0.0.0.0 \
  --model-profiles /model-profiles.yaml --console-profile claude --chat-log /chat-log
```

With a provider other than `local`, as here, every question sends the client's findings to
that provider. The run must allow it: `console.allowed_providers` is fixed when the run
starts.

From inside its container, `op06d web` cannot see whether another container still runs a
scan, so a run recorded as `running` shows as `Running (not confirmed)`. With `--control`, the
run the worker names as active shows as `Running`.

## Antivirus detections

The image contains nuclei templates and nmap NSE scripts with exploit-detection
payloads, so desktop antivirus may flag files when the image's layers are
unpacked or scanned on the host (for example by an image scanner). These are
expected detections of the scan content, not of OP-06D. Verify the image's
signature (see [Verify the image](#verify-the-image)) rather than disabling
antivirus, and if needed exclude only the folder where the scanner unpacks
layers.

## Verify the image

Each release image is signed keyless with cosign by the repository's release
workflow (GitHub OIDC; no signing key exists) and carries an SBOM and build
provenance as attestations. The signature covers the image index, which
references the SBOM and provenance.

PowerShell 7 (install cosign with `winget install --id Sigstore.Cosign --exact`):

```powershell
cosign verify ghcr.io/mastodonsec/op06d@sha256:<digest> `
  --certificate-identity "https://github.com/mastodonsec/OP-06D/.github/workflows/release.yml@refs/tags/v<version>" `
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

bash / zsh:

```bash
cosign verify ghcr.io/mastodonsec/op06d@sha256:<digest> \
  --certificate-identity "https://github.com/mastodonsec/OP-06D/.github/workflows/release.yml@refs/tags/v<version>" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

A valid signature prints the verified claims as JSON and exits 0; anything else
is a failed verification.

Without installing cosign, run it from its own image.

PowerShell 7:

```powershell
docker run --rm ghcr.io/sigstore/cosign/cosign:latest verify ghcr.io/mastodonsec/op06d@sha256:<digest> `
  --certificate-identity "https://github.com/mastodonsec/OP-06D/.github/workflows/release.yml@refs/tags/v<version>" `
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

bash / zsh:

```bash
docker run --rm ghcr.io/sigstore/cosign/cosign:latest verify ghcr.io/mastodonsec/op06d@sha256:<digest> \
  --certificate-identity "https://github.com/mastodonsec/OP-06D/.github/workflows/release.yml@refs/tags/v<version>" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Then read the SBOM (SPDX, per platform):

bash / zsh:

```bash
docker buildx imagetools inspect ghcr.io/mastodonsec/op06d@sha256:<digest> \
  --format '{{ json (index .SBOM "linux/amd64").SPDX }}'
```

and the provenance with `--format '{{ json (index .Provenance "linux/amd64") }}'`.

## Licenses in the image

`/usr/share/doc/op06d/licenses/`: OP-06D (AGPL-3.0-or-later), nmap (the
Debian copyright file, NPSL), httpx, ffuf, nuclei and nuclei-templates (MIT), and
SecLists (MIT, `seclists-LICENSE`), whose files ffuf's wordlist is made of, and htmx
(Zero-Clause BSD, `htmx-LICENSE`), which the web UI uses. The Python
dependencies' licenses are in their `dist-info` directories under `/opt/op06d`,
including python-gvm's (GPL-3.0-or-later).

## Building it yourself

bash / zsh:

```bash
docker buildx build --platform linux/amd64 --load -t op06d:local .
```

bash / zsh:

```bash
docker run --rm op06d:local version
```

bash / zsh:

```bash
python3 scripts/check_image.py op06d:local
```

`scripts/check_image.py` checks that the image runs non-root, prints the baked
pins, holds no secret-like environment variable or key-shaped file content, and
that only the `nmap-raw` copy carries capabilities. Key-shaped content is an
Anthropic API key (`sk-ant-`) or a private key: a `BEGIN ... PRIVATE KEY` line
followed by a line break and base64 key material (at least 40 characters on the
next line, after any `Proc-Type`/`DEK-Info` headers), or a `BEGIN` line whose
matching `END` line closes at least 40 base64 characters. A bare `BEGIN` line,
such as the constant in `cryptography`'s SSH key parser, is not a key. A failure
names the file and the kind of match. The build verifies every
download against a pinned SHA-256 and fails on a mismatch.
