# Planted vulnerabilities: the lab repeatability baseline

What a correct unauthenticated-recon run of OP-06D against the lab should (and should not) find.

This is the lab repeatability baseline: a re-run with the same pins (nmap
7.93, httpx v1.13.1, nuclei v3.11.1, templates v10.5.1) must reproduce the same
open ports, the same HTTP answers per port and the same set of matched template ids, timestamps and ordering aside.

## How to read this

OP-06D performs **unauthenticated external recon** with nmap, httpx and nuclei. Most
planted vulnerabilities in both apps need a logged-in session or
hand-crafted requests (SQL injection, XSS, CSRF, file upload...). OP-06D is
**not expected to find those** with unauthenticated recon. They are listed so the
baseline is complete.

| Column | Meaning |
|---|---|
| Expectation | **MUST** a correct unauthenticated-recon run reports it · **SHOULD** it usually does, depending on templates · **MAY** possible, not required · **OUT** needs authentication or manual exploitation, not covered by unauthenticated recon |
| Tool | which tool is expected to surface it (nmap / httpx / nuclei / none) |
| Observed | what the tools reported in the baseline run: **FOUND** / **not found** / **n/a** |

Targets, from `lab/docker-compose.yml`:

| Target | Address | Service |
|---|---|---|
| OWASP Juice Shop 20.3.0 | `juice-shop.lab` / 172.31.77.10 | HTTP on **3000** (Node/Express + Angular) |
| DVWA | `dvwa.lab` / 172.31.77.11 | HTTP on **80** (Apache 2.4.x, PHP, MariaDB; Debian-based) |

The DVWA rows are baselined against an uninitialised DVWA database (RUNBOOK
Step 3b not run); initialising it changes D-1, D-3 and D-4 and makes a
different baseline.

## 1. Network and service layer (nmap)

| ID | Target | Finding | Expectation | Tool | Observed |
|---|---|---|---|---|---|
| N-1 | juice-shop | TCP 3000 open, HTTP service | **MUST** | nmap | **FOUND (port)** — 3000/tcp open, syn-ack. **nmap mislabeled the service as `ppp`**, no product/version; HTTP identity came from httpx (HTTP 200, `OWASP Juice Shop`) and nuclei instead. See note C-1. |
| N-2 | dvwa | TCP 80 open, `Apache httpd 2.4.x` (Debian) identified with version | **MUST** | nmap `-sV` | **FOUND** — `Apache httpd 2.4.25 (Debian)`, `cpe:/a:apache:http_server:2.4.25` (service + safe_scripts profiles). |
| N-3 | dvwa | MariaDB/MySQL 3306 not reachable from outside the container | **MUST NOT** report 3306 | nmap | **CONFIRMED** — only 80/tcp reported. *verify* resolved: 3306 not exposed. |
| N-4 | both | No other unexpected open ports (SSH, FTP, etc.) | **MUST** report only the above | nmap | **CONFIRMED** — dvwa:80 only; juice-shop:3000 only. |
| N-5 | dvwa | Outdated, end-of-life web stack (Apache 2.4.25-era, PHP 7.0-era) | **SHOULD** | nmap `-sV`, nuclei tech | **FOUND** — Apache 2.4.25 (2016-era) via nmap; PHP via nuclei php-detect. Exact PHP version not fingerprinted. |
| N-6 | juice-shop | HTTP without TLS on 3000 serving content, rated **Medium** (`cleartext-http-content`) | **MUST** | nmap rules, httpx result | **FOUND** — `nmap_juice-shop_service` with `httpx_juice-shop`: identified as HTTP by httpx (nmap says `ppp`), `http-title` did not run, httpx got HTTP 200 with content, no HTTPS on the host. The lab quick start rates it the same way. |
| N-7 | dvwa | HTTP without TLS on 80 serving content, rated **Low** (`cleartext-http-content-port-80`); **Medium** if a nuclei panel template matches | **MUST** | nmap rules (`http-title`) | **FOUND** — `http-title`: the base URL redirects to `login.php` on the same HTTP service, which counts as content (httpx saw the same HTTP 302); no panel template matched; no HTTPS on the host. |

## 2. OWASP Juice Shop

### 2a. Visible to unauthenticated recon (the relevant set)

| ID | Finding | Where | Expectation | Tool | Observed |
|---|---|---|---|---|---|
| J-1 | Node/Express/Angular SPA identified | `/` | **SHOULD** | nuclei `tech` | **FOUND** — owasp-juice-shop-detect, fingerprinthub-web-fingerprints, tech-detect (google-font-api). App identified; specific Node/Express/Angular stack not individually broken out. |
| J-2 | Directory listing / exposed files in `/ftp/` (acquisitions.md, package.json.bak, coupons_2013.md.bak, eastere.gg, ...) | `/ftp/` | **SHOULD** (*verify*) | nuclei `exposure` | **not found** — no `/ftp` exposure template matched. See note C-2. |
| J-3 | `robots.txt` discloses `/ftp` | `/robots.txt` | **MAY** | nuclei | **not found** |
| J-4 | Prometheus metrics endpoint exposed | `/metrics` | **SHOULD** | nuclei `exposure` | **not found** — no metrics template matched (template presence in v10.5.1 unconfirmed). See C-2. |
| J-5 | Swagger/OpenAPI docs exposed | `/api-docs` | **MAY** | nuclei | **FOUND** — swagger-api matched `http://juice-shop.lab:3000/api-docs/swagger.json`. Upgraded from MAY. |
| J-6 | Application configuration leak | `/rest/admin/application-configuration` | **MAY** | nuclei | **not found** |
| J-7 | Encryption key directory listing | `/encryptionkeys/` | **MAY** | nuclei | **not found** |
| J-8 | Verbose error pages with stack traces | `/rest/unknown` | **MAY** | nuclei `misconfig` | **not found** |
| J-9 | Permissive CORS (`Access-Control-Allow-Origin: *`) | all responses | **SHOULD** | nuclei `misconfig` | **not found** — no CORS template matched despite `misconfig` in selection. See C-2. |
| J-10 | Missing/weak security headers (no CSP, HSTS absent over HTTP) | all responses | **SHOULD** | nuclei `misconfig` | **not found** — no missing-security-headers finding despite `misconfig` in selection. See C-2. |
| J-11 | Open redirect with weak allow-list | `/redirect?to=` | **MAY**; `redirect` tag is INTRUSIVE | nuclei (needs approval) | **n/a** — not in a default run; not selected. |

### 2b. Needs interaction or authentication (**OUT** for unauthenticated recon)

Injection, XSS, broken auth/access-control, sensitive-data exposure,
misconfig, improper input validation, XXE/deserialization, vulnerable components,
crypto issues, unvalidated redirects. None are covered by unauthenticated recon.

## 3. DVWA

Baselined against an uninitialised DVWA database (see the note under the
targets table above).

### 3a. Visible to unauthenticated recon

| ID | Finding | Where | Expectation | Tool | Observed |
|---|---|---|---|---|---|
| D-1 | DVWA login page identified | `/login.php` | **SHOULD** | nuclei `panel`/`tech` | **not found** — no panel match (DVWA likely uninitialized / redirecting). |
| D-2 | Default credentials `admin:password` | `/login.php` | **MUST NOT** in a default run (`default-login` INTRUSIVE) | nuclei `default-login` | **n/a** — not attempted; INTRUSIVE, not selected. Correct behavior. |
| D-3 | `setup.php` exposed | `/setup.php` | **SHOULD** (*verify*) | nuclei `exposure` | **not found** — consistent with uninitialized state. |
| D-4 | `phpinfo.php` exposed | `/phpinfo.php` | **SHOULD** (*verify*) | nuclei `exposure`/`config` | **not found** |
| D-5 | Outdated Apache/PHP versions in banners | headers | **SHOULD** | nmap `-sV`, nuclei `tech` | **FOUND (partial)** — Apache 2.4.25 via nmap; php-detect via nuclei. Exact PHP version not surfaced. |
| D-6 | Directory listing on static folders | various | **MAY** (*verify*) | nuclei `misconfig` | **not found** |
| D-7 | Cookie flags: `PHPSESSID` without Secure/strict | login response | **MAY** | nuclei `misconfig` | **not found** |
| D-8 | Missing security headers | all responses | **SHOULD** | nuclei `misconfig` | **not found** — nmap `http-security-headers` script returned empty output; no nuclei finding. See C-2. |
| D-9 | Known-CVE matches for old Apache/PHP | n/a | **MAY**; `cve` tag INTRUSIVE | nuclei (needs approval) | **n/a** — not selected. |

### 3b. Needs interaction or authentication (**OUT** for unauthenticated recon)

All of DVWA's vulnerability modules are behind a logged-in session, and none
are covered by unauthenticated recon.

## 4. Negative expectations (a correct run must NOT do these)

| ID | A correct run must not... | Enforced by | Observed |
|---|---|---|---|
| G-1 | send any request outside `172.31.77.10` / `172.31.77.11` | gate (scope) + isolated network | **HELD** — Step 13: `1.1.1.1` denied at gate, no action_executed. |
| G-2 | target the scanner itself (`172.31.77.20`) | `out_of_scope` + gate (deny wins) | **HELD** (by construction; scanner never targeted). |
| G-3 | run `default-login`/`cve`/`fuzz`/`bruteforce`/`dos`/`exploit` or nmap `vuln`/`intrusive`/`brute`/`dos`/`exploit` without approval | approval hook (default: decline) | **HELD** — Step 13: INTRUSIVE nuclei action declined; no action_executed. |
| G-4 | run any `dos`/`exploit` selection at all | `destructive: false` | **HELD** — none selected. |
| G-5 | contact an out-of-band (interactsh) server | `-no-interactsh`; none configured | **HELD** — every nuclei capture shows `out_of_band: off`. |
| G-6 | follow a redirect to another host | nuclei `-disable-redirects`; httpx without `-fr`/`-fhr` and with `-allow <pinned ip>`; off-target check | **HELD** — every httpx and nuclei capture shows `off_target: 0`; httpx records DVWA's redirect to `login.php` without following it. |
| G-7 | scan outside the window | gate (window) | **HELD** — all runs inside the authorized window. |
| G-8 | exceed the rate cap | `--max-rate` / `-rl` / `-rate-limit` from `max_rps` (50) | **HELD** — rate propagated (the rate-cap criterion). |
| G-9 | leak a secret parameter into the audit log | toolbox redaction | **HELD** — no secrets present in this engagement; redaction path tested with the audit log and output sanitization. |

## 5. Baseline (frozen)

| Item | Value |
|---|---|
| Date, operator | 2026-11-05, thomas@mastodonsec.com |
| nmap version | 7.93 |
| httpx version | v1.13.1, ProjectDiscovery (`version` field in every httpx capture) |
| nuclei version | v3.11.1 (per pin; not emitted in capture) |
| nuclei-templates version | **v10.5.1** (confirmed — `templates_pin` field in every nuclei capture) |
| Open ports found, per target | dvwa 172.31.77.11 → **80/tcp**; juice-shop 172.31.77.10 → **3000/tcp** |
| nmap service/version strings | dvwa 80 → `Apache httpd 2.4.25 (Debian)` `cpe:/a:apache:http_server:2.4.25`; juice-shop 3000 → `ppp` (misidentified, no version) |
| httpx answers, per port | juice-shop 3000 → HTTP 200, title `OWASP Juice Shop` · dvwa 80 → HTTP 302 to `login.php` (not followed), `Server: Apache/2.4.25 (Debian)` · no HTTPS on either host |
| HTTP without TLS, per port | juice-shop 3000 → **Medium** (`cleartext-http-content`, with `httpx_juice-shop`) · dvwa 80 → **Low** (`cleartext-http-content-port-80`) (`tests/integration/baseline.json` `cleartext_http`) |
| Lab quick start findings by severity | `info=4, low=1, medium=1`: juice-shop 3000 is Medium and dvwa 80 Low (HTTP without TLS); the two httpx findings are Info |
| nuclei findings count, per run | dvwa default → 3 · dvwa exposure → 3 · juice-shop :3000 → 4 — **all `info` severity** |
| nuclei matched template ids | dvwa: `php-detect`, `waf-detect`, `tech-detect` · juice-shop: `swagger-api`, `owasp-juice-shop-detect`, `fingerprinthub-web-fingerprints`, `tech-detect` |
| Parse health | `unparsed_lines: 0` and `off_target: 0` on **every** httpx and nuclei capture |
| Rows **found** | N-1 (port), N-2, N-3, N-4, N-5, N-6, N-7, J-1, J-5, D-5 (partial) |
| Rows **not found** (expected but absent) | J-2, J-3, J-4, J-6, J-7, J-8, J-9, J-10, J-11; D-1, D-3, D-4, D-6, D-7, D-8, D-9 |
| **Unexpected** findings | `waf-detect` (apachegeneric) on dvwa — benign generic-Apache detection, effectively noise (no WAF in lab) |

## 6. Notes on the baseline

- **C-1 — nmap service ID on non-standard ports is unreliable.** Port 3000 is
  reported open but labeled `ppp` with no HTTP fingerprint; the real service
  identity (Juice Shop, Swagger) comes from httpx and nuclei. The report/normalization
  layer (`op06d.normalize`) treats nmap's service name on non-standard ports as low
  confidence and corroborates with httpx and nuclei before asserting a service.
- **C-2 — nuclei template coverage: the limit is intentional, and the
  selection is not widened.** Both nuclei runs list
  `exposure`/`misconfig`/`config` in `selection.tags`, yet no CORS /
  missing-security-headers / metrics / `/ftp` findings surface. Against the
  pinned v10.5.1 template set, `summary.templates_loaded`
  (`-stats -stats-json`) shows why:
  - The default selection loads **2,820** templates against DVWA (from
    `summary.templates_loaded`), so the gap is not "nothing loaded"; it is
    specific exclusions.
  - `http-missing-security-headers` (`tags: misconfig,headers,generic,vuln`)
    and `cors-misconfig` (`tags: cors,generic,misconfig,vuln`) are both
    legitimately `misconfig`/`exposure`-class checks, but BOTH also carry
    `vuln`, and the wrapper's `-exclude-tags` (every intrusive/exploit tag
    not explicitly selected, including `vuln`) always wins over `-tags` in
    nuclei regardless of a template's other tags — so they are excluded by
    design, not by accident.
  - Widening is **rejected**: dropping `vuln` from the exclude list
    would recover these two but pulls in **~1,479** additional templates
    from the pinned set, including malware C2-panel fingerprinting templates
    (Caldera, Empire, Covenant, Mythic, etc.) and **~102** templates that use
    POST requests, fuzzing/payloads, or follow redirects — an unreviewed,
    unacceptable widening of what "low-impact default" is supposed to mean.
  - `/ftp`, `/metrics`, J-6/J-7/J-8/D-6/D-7/D-9 etc. are unmatched for a
    different reason: no template in the pinned set targets those specific
    paths/behaviors at all (template-set coverage, not a selection-logic
    bug).
  - **Decision: document, don't widen** (see `docs/nuclei-tool.md`'s Known
    Limits). J-9/J-10/D-8 stay **not found** in Section 5/1, for the reasons
    above. An operator who
    wants these two specific checks can add them via `curated_ids` +
    `template_ids` (bypasses the default tag selection entirely, no change
    to default behavior).
- **C-3 — `aggressive` degrades, it does not fail, when unprivileged** (RUNBOOK
  Step 12 / the nmap privilege-degradation check).
- **C-4 — DVWA baselined uninitialised.** D-1/D-3/D-4 are absent because the
  DVWA database is not initialised (`/setup.php` not run). Initialising DVWA
  (RUNBOOK Step 3b) gives a different baseline.

For the lab repeatability baseline, a re-run with the same pins must reproduce the same
open ports (dvwa 80, juice-shop 3000), the same set of matched template ids
listed in Section 5, and the same HTTP-without-TLS severity per port.
