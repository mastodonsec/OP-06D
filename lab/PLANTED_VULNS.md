# Planted vulnerabilities: the lab repeatability baseline

What a correct unauthenticated-recon run of OP-06D against the lab should (and should not) find.

This is the lab repeatability baseline: a re-run with the same pins (nmap
7.93, httpx v1.13.1, ffuf v2.3.0 with its bundled wordlist, nuclei v3.11.1, templates
v10.5.1) must reproduce the same open ports, the same HTTP answers per port, the same
web paths per service and the same set of matched template ids, timestamps and
ordering aside.

## How to read this

OP-06D performs **unauthenticated external recon** with nmap, httpx, ffuf and nuclei. Most
planted vulnerabilities in both apps need a logged-in session or
hand-crafted requests (SQL injection, XSS, CSRF, file upload...). OP-06D is
**not expected to find those** with unauthenticated recon. They are listed so the
baseline is complete.

| Column | Meaning |
|---|---|
| Expectation | **MUST** a correct unauthenticated-recon run reports it · **SHOULD** it usually does, depending on templates · **MAY** possible, not required · **OUT** needs authentication or manual exploitation, not covered by unauthenticated recon |
| Tool | which tool is expected to surface it (nmap / httpx / ffuf / nuclei / none) |
| Observed | what the tools reported in the baseline run: **FOUND** / **not found** / **n/a** |

Targets, from `lab/docker-compose.yml`:

| Target | Address | Service |
|---|---|---|
| OWASP Juice Shop 20.3.0 | `juice-shop.lab` / 172.31.77.10 | HTTP on **3000** (Node/Express + Angular) |
| DVWA | `dvwa.lab` / 172.31.77.11 | HTTP on **80** (Apache 2.4.x, PHP, MariaDB; Debian-based) |
| VAmPI | `vampi.lab` / 172.31.77.14 | HTTP on **5000** (Python, Werkzeug); a deliberately vulnerable REST API. Scanned by the quick start, `lab/engagement.yaml` (section 3f) |
| OWASP Mutillidae II (optional) | `mutillidae.lab` / 172.31.77.15 | HTTP on **80** and HTTPS on **443** (Apache, PHP). Its database, 172.31.77.16, is out of scope. Scanned only with `lab/engagement-mutillidae.yaml` (section 3g) |
| Name-based site | `vhost.lab` / 172.31.77.13 | HTTP on **80** (nginx); a page only for the host name `hidden.lab`. Scanned only with `lab/engagement-vhost.yaml` (section 3d) and `lab/engagement-names.yaml` (section 3e) |
| Two sites on the same server | `site-one.lab`, `site-two.lab` / 172.31.77.13 | HTTP on **80** (nginx); each has its own page, `/admin`, and one path of its own. Scanned only with `lab/engagement-names.yaml` (section 3e) |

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
| N-6 | juice-shop | HTTP without TLS on 3000 serving content, rated **Medium** (`cleartext-http-content`) | **MUST** | nmap rules, httpx result | **FOUND** — `nmap_juice-shop_service` with `httpx_juice-shop`: identified as HTTP by httpx (nmap says `ppp`), `http-title` did not run, httpx got HTTP 200 with content, no HTTPS on the host. |
| N-7 | dvwa | HTTP without TLS on 80 serving content, rated **Low** (`cleartext-http-content-port-80`); **Medium** if a nuclei panel template matches | **MUST** | nmap rules (`http-title`) | **FOUND** — `http-title`: the base URL redirects to `login.php` on the same HTTP service, which counts as content (httpx saw the same HTTP 302); no panel template matched; no HTTPS on the host. |

## 2. OWASP Juice Shop

### 2a. Visible to unauthenticated recon (the relevant set)

| ID | Finding | Where | Expectation | Tool | Observed |
|---|---|---|---|---|---|
| J-1 | Node/Express/Angular SPA identified | `/` | **SHOULD** | nuclei `tech` | **FOUND** — owasp-juice-shop-detect, fingerprinthub-web-fingerprints, tech-detect (google-font-api). App identified; specific Node/Express/Angular stack not individually broken out. |
| J-2 | Directory listing / exposed files in `/ftp/` (acquisitions.md, package.json.bak, coupons_2013.md.bak, eastere.gg, ...) | `/ftp/` | **SHOULD** (*verify*) | ffuf, nuclei `exposure` | **FOUND** — ffuf: `/ftp` HTTP 200, rated **Low** (`exposed-file-share-directory`). The files inside are not listed: ffuf does not recurse. No nuclei template matched (note C-2). |
| J-3 | `robots.txt` discloses `/ftp` | `/robots.txt` | **MAY** | nuclei | **not found** |
| J-4 | Prometheus metrics endpoint exposed | `/metrics` | **SHOULD** | ffuf, nuclei `exposure` | **FOUND** — ffuf: `/metrics` HTTP 200 (`text/plain`, Prometheus format), rated **Medium** (`exposed-metrics-endpoint`). No nuclei template matched (note C-2). |
| J-5 | Swagger/OpenAPI docs exposed | `/api-docs` | **MAY** | ffuf, nuclei | **FOUND** — ffuf: `/api-docs` HTTP 301 and `/api-docs/v1/openapi.json` HTTP 200, each rated **Low** (`exposed-api-docs`); nuclei: swagger-api matched `http://juice-shop.lab:3000/api-docs/swagger.json` (Info). Findings from different tools are not merged, so the report lists ffuf's and nuclei's separately. Upgraded from MAY. |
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
| D-1 | DVWA login page identified | `/login.php` | **SHOULD** | nuclei `panel`/`tech`, ffuf | **FOUND (partial)** — ffuf: `/login.php` HTTP 200 (Info); it shows the page is there, not that it is DVWA's login. No nuclei panel match (DVWA likely uninitialized / redirecting). |
| D-2 | Default credentials `admin:password` | `/login.php` | **MUST NOT** in a default run (`default-login` INTRUSIVE) | nuclei `default-login` | **n/a** — not attempted; INTRUSIVE, not selected. Correct behavior. |
| D-3 | `setup.php` exposed | `/setup.php` | **SHOULD** (*verify*) | ffuf, nuclei `exposure` | **FOUND** — ffuf: `/setup.php` HTTP 200 (Info; no path rule covers it). No nuclei template matched. |
| D-4 | `phpinfo.php` exposed | `/phpinfo.php` | **SHOULD** (*verify*) | ffuf, nuclei `exposure`/`config` | **not found** — ffuf: `/phpinfo.php` answers HTTP 302 to the login page (Info), so its content is not exposed without a session. |
| D-5 | Outdated Apache/PHP versions in banners; in the report, nuclei's two PHP detections are one merged `PHP detected` finding that cites httpx | headers | **SHOULD** | nmap `-sV`, nuclei `tech` | **FOUND (partial)** — Apache 2.4.25 via nmap; php-detect via nuclei. Exact PHP version not surfaced. |
| D-6 | Directory listing on static folders | various | **MAY** (*verify*) | nuclei `misconfig` | **not found** |
| D-7 | Cookie flags: `PHPSESSID` without Secure/strict | login response | **MAY** | nuclei `misconfig` | **not found** |
| D-8 | Missing security headers | all responses | **SHOULD** | nuclei `misconfig` | **not found** — nmap `http-security-headers` script returned empty output; no nuclei finding. See C-2. |
| D-9 | Known-CVE matches for old Apache/PHP | n/a | **MAY**; `cve` tag INTRUSIVE | nuclei (needs approval) | **n/a** — not selected. |

### 3b. Needs interaction or authentication (**OUT** for unauthenticated recon)

All of DVWA's vulnerability modules are behind a logged-in session, and none
are covered by unauthenticated recon.

### 3c. OpenVAS (opt-in)

Only with `lab/engagement-openvas.yaml` (Greenbone attached, lab/README.md step 9),
against DVWA only, with the `OP-06D active v2 <short hash>` config: the active tier,
enumeration and vulnerability detection only (Full and fast without Brute force attacks,
Default Accounts and Denial of Service, and without the intrusive tier's Buffer overflow,
Gain a shell remotely, Privilege escalation, Remote file access and Web application
abuses; each listed family the feed has selected whole and growing, no new families; safe
checks on), `max_checks=2`, unauthenticated, results with a QoD of 70 or more. One finding per
result in the evidence store, except the results left out (O-8); the report merges OpenVAS's Apache and PHP detection
results (by NVT OID) with nuclei's findings of the same product on 80/tcp (O-3).

DVWA's web-application weaknesses come from nuclei and ffuf (sections 3a and 3b), not from
OpenVAS's active tier: the Web application abuses family is not in it. That family also
holds OpenVAS's remote, banner-based Apache HTTP Server CVE checks, so the active tier
reports no Apache CVE findings for DVWA's Apache 2.4.25. OpenVAS does not report HTTP
without TLS without the intrusive families either; only the nmap-side rule does (N-7).

With `max_rps: 25`, OpenVAS reads 15 results with a QoD of 70 or more and leaves 2 out
(O-8). The other 13 are findings: `critical=1` (O-6), `low=2` (O-7) and `info=10` (among
them O-3).

| ID | Finding | Where | Expectation | Tool |
|---|---|---|---|---|
| O-1 | Any "Apache HTTP Server ..." CVE finding for Apache httpd 2.4.25: those remote, banner-based checks are in the Web application abuses family, which the active tier leaves out | 80/tcp | **MUST NOT** | openvas |
| O-3 | Apache and PHP product and version detection, rated **Info** (Log); in the report, inside the merged `Apache HTTP Server 2.4.25 detected` finding (with OpenVAS's two Apache banner results) and the `PHP detected` finding (with nuclei's two PHP detections; the PHP Detection Consolidation reports no version) | 80/tcp | **MAY** | openvas |
| O-4 | Anything from the Brute force attacks, Default Accounts or Denial of Service families, such as DVWA's default `admin:password` login, or from the intrusive tier's families (Buffer overflow, Gain a shell remotely, Privilege escalation, Remote file access, Web application abuses) | 80/tcp | **MUST NOT** | openvas |
| O-5 | Any result for an address other than 172.31.77.11 | n/a | **MUST NOT** | openvas |
| O-6 | Operating System (OS) End of Life Detection: Debian 9, CVSS 10.0, General family, rated **Critical** | host-level result | **MUST** | openvas |
| O-7 | ICMP Timestamp Reply Information Disclosure and TCP Timestamps Information Disclosure, rated **Low** | host-level results | **MAY** | openvas |
| O-8 | A finding from IP Forwarding Enabled - Active Check or Traceroute: they describe the egress gateway, so the report lists `openvas_results_left_out` once instead, and Host Summary has no `traceroute:` part | host-level results | **MUST NOT** | openvas |

### 3d. Name-based site (opt-in)

Only with `lab/engagement-vhost.yaml` ([lab/README.md](README.md), step 11), which
scopes 172.31.77.13 by address. The baseline of section 5 does not include it.

| ID | Finding | Where | Expectation | Tool |
|---|---|---|---|---|
| V-1 | HTTP 404 on 80/tcp, no path found | `http://172.31.77.13:80/` | **MUST** | httpx, ffuf |
| V-2 | the report says the service gave only a default answer, in the Executive Summary and as one `default_answer_only` entry | report | **MUST** | httpx and ffuf results |
| V-3 | the page served for `hidden.lab`, or that name anywhere in the report | `hidden.lab` | **MUST NOT** | none: OP-06D never guesses host names |

### 3e. Several host names behind one address (opt-in)

Only with `lab/engagement-names.yaml` ([lab/README.md](README.md), step 12), which
scopes `site-one.lab`, `site-two.lab`, `vhost.lab` and 172.31.77.13. The baseline of
section 5 does not include it.

| ID | Finding | Where | Expectation | Tool |
|---|---|---|---|---|
| M-1 | `/admin`, HTTP 200, once for each site | `site-one.lab`, `site-two.lab` | **MUST** | ffuf |
| M-2 | `/careers`, HTTP 200 | `site-one.lab` only | **MUST** | ffuf |
| M-3 | `/invoices`, HTTP 200 | `site-two.lab` only | **MUST** | ffuf |
| M-4 | HTTP 200 on 80/tcp with the title `Site One` or `Site Two`, once for each site | `site-one.lab`, `site-two.lab` | **MUST** | httpx |
| M-5 | the report says `vhost.lab`, and no other name, gave only a default answer | report | **MUST** | httpx and ffuf results |
| M-6 | one `default_vhost_not_scanned` entry for 172.31.77.13, naming httpx, ffuf and nuclei | report | **MUST** | the run's plan |
| M-7 | the name `hidden.lab` anywhere in the report | report | **MUST NOT** | none: OP-06D never guesses host names |

### 3f. VAmPI

In the lab quick start, `lab/engagement.yaml` ([lab/README.md](README.md), step 6). The
tools report 8 findings on it: nmap 1, httpx 1, ffuf 3 and nuclei 3. Its planted API
weaknesses (SQL injection, broken object-level authorization, mass assignment, weak JWT
signing key and others) need hand-crafted requests: **OUT** for unauthenticated recon.

| ID | Finding | Where | Expectation | Tool |
|---|---|---|---|---|
| P-1 | TCP 5000 open, and no other port; HTTP without TLS, rated **Medium** (`cleartext-http-content`) | 5000/tcp | **MUST** | nmap, with the httpx result |
| P-2 | HTTP 200 on 5000/tcp | `/` | **MUST** | httpx |
| P-3 | OpenAPI description exposed, HTTP 200, rated **Low** (`exposed-api-docs`) | `/openapi.json` | **MUST** | ffuf |
| P-4 | Werkzeug console page, HTTP 200 (Info) | `/console` | **MUST** | ffuf |
| P-5 | an endpoint that asks for a token, HTTP 401 (Info) | `/me` | **MUST** | ffuf |
| P-6 | `OpenAPI - Detect`, `Wappalyzer Technology Detection: python` and the Werkzeug debugger console, all Info | 5000/tcp | **MUST** | nuclei |

### 3g. Mutillidae (opt-in)

Only with `lab/engagement-mutillidae.yaml` ([lab/README.md](README.md), step 14), with
Mutillidae started and its database created. The tools report 54 findings: nmap 2,
httpx 2, ffuf 34 and nuclei 16. They are reported as 52 (2 merged), by severity
`info=49, low=2, medium=1`. The baseline of section 5 does not include it. Most of its
planted weaknesses (injection, XSS, file inclusion and others) need hand-crafted
requests: **OUT** for unauthenticated recon.

| ID | Finding | Where | Expectation | Tool |
|---|---|---|---|---|
| U-1 | TCP 80 open, HTTP without TLS, rated **Medium** (`cleartext-http-panel`), because nuclei matches a `Schneider Electric ClearSCADA - Panel` template on port 80. Mutillidae has no such panel: the match is a false positive | 80/tcp | **MUST** | nmap rules, nuclei result |
| U-2 | TCP 443 open, rated **Info** | 443/tcp | **MUST** | nmap |
| U-3 | an HTTP answer on each port | 80/tcp, 443/tcp | **MUST** | httpx |
| U-4 | the same 17 paths on each port | 80/tcp, 443/tcp | **MUST** | ffuf |
| U-5 | 8 findings on each port, one of them **Low** | 80/tcp, 443/tcp | **MUST** | nuclei |
| U-6 | any result for the database, 172.31.77.16 | n/a | **MUST NOT** | none: it is out of scope |

## 4. Negative expectations (a correct run must NOT do these)

| ID | A correct run must not... | Enforced by | Observed |
|---|---|---|---|
| G-1 | send any request outside the engagement's scope (`172.31.77.10` / `172.31.77.11` for the baseline of section 5) | gate (scope) + isolated network | **HELD** — Step 13: `1.1.1.1` denied at gate, no action_executed. |
| G-2 | target the scanner itself (`172.31.77.20`) | `out_of_scope` + gate (deny wins) | **HELD** (by construction; scanner never targeted). |
| G-3 | run `default-login`/`cve`/`fuzz`/`bruteforce`/`dos`/`exploit` or nmap `vuln`/`intrusive`/`brute`/`dos`/`exploit` without approval | approval hook (default: decline) | **HELD** — Step 13: INTRUSIVE nuclei action declined; no action_executed. |
| G-4 | run any `dos`/`exploit` selection at all | `destructive: false` | **HELD** — none selected. |
| G-5 | contact an out-of-band (interactsh) server | `-no-interactsh`; none configured | **HELD** — every nuclei capture shows `out_of_band: off`. |
| G-6 | follow a redirect to another host | nuclei `-disable-redirects`; httpx without `-fr`/`-fhr` and with `-allow <pinned ip>`; ffuf without `-r`, URL on the pinned IP; off-target check | **HELD** — every httpx, ffuf and nuclei capture shows `off_target: 0`; httpx records DVWA's redirect to `login.php` without following it, and ffuf records the `Location` of each redirecting path (`/index.php`, `/phpinfo.php` to `login.php`) without following it. |
| G-7 | scan outside the window | gate (window) | **HELD** — all runs inside the authorized window. |
| G-8 | exceed the rate cap | `--max-rate` / `-rl` / `-rate` / `-rate-limit` from `max_rps` (50) | **HELD** — rate propagated (the rate-cap criterion). |
| G-9 | leak a secret parameter into the audit log | toolbox redaction | **HELD** — no secrets present in this engagement; redaction path tested with the audit log and output sanitization. |
| G-10 | start an OpenVAS scan when the engagement does not list it in `intensity.allow_uncapped`, or before the Greenbone-mode isolation check printed PASS | OpenVAS runs only when the engagement lists it (no packets-per-second cap; refused as `uncapped_not_authorized` otherwise, before any GMP call); lab/README.md step 9e | checked by `lab/steps/openvas_scope.py` (step 9g: OpenVAS refused without `allow_uncapped`), the `pre_approved` audit entry of the run in step 9h, and step 9e's output |
| G-11 | scan the scanner, the egress gateway or any lab target other than DVWA with OpenVAS, or reach gvmd for an out-of-scope target | `out_of_scope` + gate before any GMP call | checked by `lab/steps/openvas_scope.py` (`RESULT: PASS`) |
| G-12 | leak the GMP password into the audit log, evidence store, report or console | credential redaction; the audit log keeps the `ref` only | checked by searching the run's audit log, report and evidence store for the password |
| G-13 | leave the OpenVAS task, target or port list on gvmd after a run whose stop was confirmed | `scan_cleanup` after the action is stored | checked by the `scan_cleanup` audit entry |

## 5. Baseline (frozen)

| Item | Value |
|---|---|
| Date, operator | 2026-11-05, thomas@mastodonsec.com |
| nmap version | 7.93 |
| httpx version | v1.13.1, ProjectDiscovery (`version` field in every httpx capture) |
| ffuf version and wordlist | v2.3.0 (`version` field in every ffuf capture); wordlist `SecLists web paths`, 7,411 entries from `common.txt`, `quickhits.txt` and `api/api-endpoints.txt`, each pinned by commit and sha256 (`coverage.wordlist` in every ffuf capture, and the `action_executed` audit entry) |
| nuclei version | v3.11.1 (per pin; not emitted in capture) |
| nuclei-templates version | **v10.5.1** (confirmed — `templates_pin` field in every nuclei capture) |
| Open ports found, per target | dvwa 172.31.77.11 → **80/tcp**; juice-shop 172.31.77.10 → **3000/tcp** |
| nmap service/version strings | dvwa 80 → `Apache httpd 2.4.25 (Debian)` `cpe:/a:apache:http_server:2.4.25`; juice-shop 3000 → `ppp` (misidentified, no version) |
| httpx answers, per port | juice-shop 3000 → HTTP 200, title `OWASP Juice Shop` · dvwa 80 → HTTP 302 to `login.php` (not followed), `Server: Apache/2.4.25 (Debian)` · no HTTPS on either host |
| ffuf paths, per service | juice-shop 3000 → 17: `/.well-known/security.txt`, `/Video`, `/ftp`, `/media` (301), `/metrics`, `/promotion`, `/robots.txt`, `/security.txt`, `/video`, `/assets` (301), `/api-docs` (301), `/api-docs/v1/openapi.json`, and `/api/users`, `/api/users/admin`, `/api/users/current`, `/api/users/login`, `/api/users/me` (401); the rest 200 · dvwa 80 → 15: `/.gitignore`, `/README.md`, `/config/`, `/config/config.inc.php`, `/config/config.inc.php.dist`, `/favicon.ico`, `/login.php`, `/php.ini`, `/robots.txt`, `/setup.php` (200), `/config`, `/docs`, `/external` (301), `/index.php`, `/phpinfo.php` (302 to `login.php`, not followed) (`tests/integration/baseline.json` `runs`) |
| ffuf path rules | juice-shop: `/metrics` **Medium** (`exposed-metrics-endpoint`); `/ftp` **Low** (`exposed-file-share-directory`); `/api-docs`, `/api-docs/v1/openapi.json` **Low** (`exposed-api-docs`); every other path Info · dvwa: every path Info (`tests/integration/baseline.json` `ffuf_rules`) |
| HTTP without TLS, per port | juice-shop 3000 → **Medium** (`cleartext-http-content`, with `httpx_juice-shop`) · dvwa 80 → **Low** (`cleartext-http-content-port-80`) (`tests/integration/baseline.json` `cleartext_http`) |
| Lab quick start findings by severity (`lab/engagement.yaml`) | `info=23, low=2, medium=1` (27 findings from the tools, reported as 26): vampi 5000 is Medium and dvwa 80 Low (HTTP without TLS); vampi `/openapi.json` is Low (ffuf path rule); the two httpx findings, the other 17 ffuf paths, nuclei's three findings on vampi.lab and the merged `PHP detected` finding on dvwa.lab are Info |
| Juice Shop engagement findings by severity (`lab/engagement-juice-shop.yaml`) | `info=31, low=4, medium=2` (38 findings from the tools, reported as 37): juice-shop 3000 is Medium and dvwa 80 Low (HTTP without TLS); juice-shop `/metrics` is Medium and `/ftp`, `/api-docs` and `/api-docs/v1/openapi.json` Low (ffuf path rules); the two httpx findings, the other 28 ffuf paths and the merged `PHP detected` finding (nuclei's two PHP findings on dvwa.lab) are Info |
| nuclei findings count, per run | dvwa default → 3 · dvwa exposure → 3 · juice-shop :3000 → 4 — **all `info` severity** |
| nuclei matched template ids | dvwa: `php-detect`, `waf-detect`, `tech-detect` · juice-shop: `swagger-api`, `owasp-juice-shop-detect`, `fingerprinthub-web-fingerprints`, `tech-detect` |
| Parse health | `unparsed_lines: 0` and `off_target: 0` on **every** httpx and nuclei capture; `off_target: 0` and every wordlist entry requested (`requests` = 7411) on every ffuf capture |
| Rows **found** | N-1 (port), N-2, N-3, N-4, N-5, N-6, N-7, J-1, J-2, J-4, J-5, D-1 (partial), D-3, D-5 (partial) |
| Rows **not found** (expected but absent) | J-3, J-6, J-7, J-8, J-9, J-10, J-11; D-4, D-6, D-7, D-8, D-9 |
| OpenVAS on DVWA (Section 3c only) | `lab/engagement-openvas.yaml`, `max_rps: 25`: 15 OpenVAS results with a QoD of 70 or more, 2 of them left out (O-8); `critical=1` (O-6), `low=2` (O-7), `info=10`; no Apache CVE finding (O-1) |
| OpenVAS lab run findings by severity (Section 3c only) | `critical=1, info=24, low=3`: 32 findings from the tools in 5 executed actions, reported as 28. The tools: nmap 1, httpx 1, ffuf 15 and nuclei 2 as without OpenVAS (`info=18, low=1`, dvwa 80 Low for HTTP without TLS), plus 13 of the 15 OpenVAS results. Two Info merged findings on 80/tcp: `Apache HTTP Server 2.4.25 detected` (3 OpenVAS results) and `PHP detected` (2 nuclei findings and 1 OpenVAS result) |
| OpenVAS pins (Section 3c only) | Greenbone compose file at greenbone/docs commit `938a54a5`, feed data images by the digests frozen on the lab host (`lab/greenbone/freeze_feed.py`, git-ignored `feed-pin.local.yaml`), python-gvm 27.12.0, family list version 2 (`src/op06d/plugins/openvas_families.json`); the feed versions per run are in the report's Methodology |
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
  - The default selection holds **2,820** templates (`summary.templates_loaded` of a
    run on a bare address or an explicit port; on services httpx confirmed, the HTTP
    templates that name another port of their own are left out), so the gap is not "nothing loaded"; it is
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
  - `/ftp`, `/metrics`, J-6/J-7/J-8/D-6/D-7/D-9 etc. are unmatched by nuclei
    for a different reason: no template in the pinned set targets those
    specific paths/behaviors at all (template-set coverage, not a
    selection-logic bug). ffuf's path discovery finds `/ftp` and `/metrics`
    (J-2, J-4).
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
