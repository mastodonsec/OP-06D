# SPDX-License-Identifier: AGPL-3.0-or-later
"""The ffuf plugin: the wrapper (argv, environment, identity, window, services
from the run), the bundled wordlist, the toolbox's no_http_services refusal,
normalization of real ffuf output, the path severity rules, the fixed plan,
and its absence from the LLM planner's tools."""

from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from op06d.audit import AuditLog, read_log
from op06d.engagement import load_engagement
from op06d.gate import Gate
from op06d.normalize import Provenance, Severity
from op06d.orchestrator import build_system_prompt
from op06d.plugins import ffuf as ffuf_plugin
from op06d.plugins.ffuf import (
    CALIBRATION_REQUESTS,
    MATCH_CODES,
    SERVICES_FROM_RUN,
    WORDLIST_DIR,
    WORDLIST_FILES,
    FfufTool,
    WordlistError,
    coverage_text,
    matching_rule,
    normalize_ffuf,
    parse_ffuf_json,
    progress,
    read_wordlist,
)
from op06d.plugins.ffuf_identity import ffuf_version
from op06d.registry import REGISTRY, build_tools
from op06d.severity_mapping import SeverityMappingError, load_severity_mapping
from op06d.tools import TOOL_ENV_ALLOWLIST, GatedToolbox, Outcome, ProcessResult, Risk, ToolAction, ToolOutput

FIXTURES = Path(__file__).parent / "fixtures"
ROOT = Path(__file__).resolve().parents[1]
IP = "203.0.113.5"
VERSION_OUT = b"ffuf version: 2.3.0\n"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _output(results: list[dict], *, filters: dict | None = None) -> str:
    return json.dumps({
        "commandline": "ffuf ...", "time": "2026-12-13T00:00:00Z", "results": results,
        "config": {"matchers": {"IsCalibrated": True, "Matchers": {"status": {"value": MATCH_CODES}},
                                "Filters": filters or {}, "PerDomainFilters": {}}},
    })


def _result(url: str, fuzz: str, status: int = 200, **kw) -> dict:
    return {"input": {"FFUFHASH": "x", "FUZZ": fuzz}, "position": 1, "status": status,
            "length": kw.get("length", 10), "words": kw.get("words", 2), "lines": kw.get("lines", 1),
            "content-type": kw.get("content_type", "text/html"), "redirectlocation": kw.get("location", ""),
            "scraper": {}, "duration": 1000, "resultfile": "", "url": url, "host": url.split("/")[2]}


class FakeFfuf:
    """Stands in for the ffuf binary: answers -V, and for a scan writes the
    -o file the argv names and prints ffuf's progress line on stderr."""

    def __init__(self, results=None, *, version=VERSION_OUT, rc=0, stderr="", filters=None, total=None):
        self.results = results or {}
        self.version, self.rc, self.stderr, self.filters, self.total = version, rc, stderr, filters, total
        self.calls: list[tuple[list[str], float, dict]] = []
        self.homes: list[dict] = []

    def __call__(self, argv, timeout, *, env):
        self.calls.append((list(argv), timeout, dict(env)))
        if argv[1:] == ["-V"]:
            return ProcessResult(0, self.version, b"")
        config = argv[argv.index("-config") + 1]
        self.homes.append({"config": Path(config).read_text(encoding="utf-8"),
                           "wordlist": Path(argv[argv.index("-w") + 1]).read_text(encoding="utf-8")})
        url = argv[argv.index("-u") + 1]
        base = url[: -len("FUZZ")]
        results = [_result(base + f, f, s) for f, s in self.results.get(base, [])]
        Path(argv[argv.index("-o") + 1]).write_text(_output(results, filters=self.filters), encoding="utf-8")
        total = self.total or len(self.homes[-1]["wordlist"].splitlines())
        line = f":: Progress: [{total}/{total}] :: Job [1/1] :: 50 req/sec :: Duration: [0:02:28] :: Errors: 0 ::"
        return ProcessResult(self.rc, b"", (line + self.stderr).encode())


def _tool(runner, max_rps=50, clock=_now, **kw):
    return FfufTool(max_rps, runner=runner, which=lambda name: "/usr/local/bin/ffuf", clock=clock, **kw)


def _argvs(fake):
    return [argv for argv, _, _ in fake.calls if argv[1:] != ["-V"]]


# --- the bundled wordlist ---------------------------------------------------------------

def test_each_bundled_file_is_the_pinned_seclists_file():
    pins = {f.file: f for f in WORDLIST_FILES}
    assert list(pins) == ["common.txt", "quickhits.txt", "api-endpoints.txt"]
    assert pins["common.txt"].sha256 == "47fb86ca6fb3f97e5491161581900d6d99851fb16764eacddf16aa85617c956a"
    assert pins["common.txt"].commit == "0c618cfc28d1e68811b95c61cc9ab05bc10b0a02"
    assert pins["quickhits.txt"].sha256 == "215bacfe96db21647fd18a762be51047901b16adb86a25d4a82c7c0dcd0c39ed"
    assert pins["quickhits.txt"].commit == "6d14a8226d649081e692f2529b30902d62c9e6a5"
    assert pins["api-endpoints.txt"].sha256 == "7860e451bec345a022018a4f76c820d2e7e130df480e31b80dc35dda06762a46"
    assert pins["api-endpoints.txt"].commit == "df3bd4f7903402e39b368a5c99b0fbba90d471b1"
    for f in WORDLIST_FILES:
        assert hashlib.sha256((WORDLIST_DIR / f.file).read_bytes()).hexdigest() == f.sha256, f.file
    assert sorted(p.name for p in WORDLIST_DIR.iterdir()) == [
        "SecLists-LICENSE", "api-endpoints.txt", "common.txt", "quickhits.txt"]
    assert "MIT License" in (WORDLIST_DIR / "SecLists-LICENSE").read_text(encoding="utf-8")


def test_the_wordlist_files_are_never_converted_on_checkout():
    rules = (ROOT / ".gitattributes").read_text(encoding="utf-8").splitlines()
    assert "src/op06d/plugins/ffuf_wordlists/* -text" in rules


def test_the_list_ffuf_gets_is_the_files_in_order_plain_paths_without_duplicates():
    w = read_wordlist()
    assert len(w.entries) == len(set(w.entries)) == 7411
    assert [(f["file"], f["entries"], f["added"], f["duplicates"], f["left_out"]) for f in w.per_file] == [
        ("common.txt", 4752, 4745, 1, 6), ("quickhits.txt", 2571, 2378, 178, 15),
        ("api-endpoints.txt", 295, 288, 7, 0)]
    assert {"ftp", "metrics", "api-docs", ".git", ".env"} <= set(w.entries)
    assert w.entries[0] == (WORDLIST_DIR / "common.txt").read_text(encoding="utf-8").split("\n")[0]
    for entry in w.entries:
        assert re.fullmatch(r"[A-Za-z0-9._~!$&'()*+,;=:@/-]+", entry), entry
        assert not entry.startswith("/") and ".." not in entry.split("/")
    # query strings, encoded and non-ASCII entries in the files are left out, never sent
    for odd in ("render?url=https://www.google.com", "bitrix/rk.php?goto=http://evil.com", "admin%20/",
                "Program Files"):
        assert odd not in w.entries


def test_a_changed_or_missing_file_is_refused(tmp_path):
    for f in WORDLIST_FILES:
        (tmp_path / f.file).write_bytes((WORDLIST_DIR / f.file).read_bytes())
    (tmp_path / "quickhits.txt").write_bytes((WORDLIST_DIR / "quickhits.txt").read_bytes() + b"extra\n")
    with pytest.raises(WordlistError, match="quickhits.txt has sha256 .* not the pinned"):
        read_wordlist(tmp_path)
    (tmp_path / "quickhits.txt").unlink()
    with pytest.raises(WordlistError, match="cannot be read"):
        read_wordlist(tmp_path)


def test_without_its_wordlist_ffuf_refuses_every_action(monkeypatch):
    def broken():
        raise WordlistError("the bundled wordlist common.txt has sha256 0, not the pinned 47fb")
    monkeypatch.setattr(ffuf_plugin, "bundled_wordlist", broken)
    tool = _tool(FakeFfuf())
    assert tool.refusal_for({}).startswith("wordlist_unavailable: the bundled wordlist common.txt")
    assert tool.run(IP, {}, http_services=[("http", 80)]).status == "wordlist_unavailable"


# --- identity -------------------------------------------------------------------------------

def test_the_identity_rule_is_the_exact_version_line():
    assert ffuf_version("ffuf version: 2.3.0\n") == "2.3.0"
    assert ffuf_version("\nffuf version: 2.3.0\n", "v2.3.0") == "2.3.0"
    assert ffuf_version("ffuf version: 2.3.0\n", "2.2.0") is None
    for other in ("ffuf version: 2.3.0-dev\n", "ffuf version: 2.3.0\nffuf version: 2.3.0\n",
                  "banner\nffuf version: 2.3.0\n", "see https://x.test/ffuf version: 2.3.0", "Fuzz Faster U Fool - v2.3.0",
                  ""):
        assert ffuf_version(other) is None, other


def test_a_binary_that_is_not_a_release_ffuf_is_refused_before_any_request():
    fake = FakeFfuf(version=b"ffuf version: 2.3.0-dev\n")
    out = _tool(fake).run(IP, {}, http_services=[("http", 80)])
    assert out.status == "ffuf_not_identified" and _argvs(fake) == []


# --- argv -----------------------------------------------------------------------------------

def test_the_argv_targets_the_pinned_address_with_get_only_and_the_engagements_rate():
    fake = FakeFfuf()
    out = _tool(fake, max_rps=50).run(IP, {}, http_services=[("http", 3000)])
    assert out.status == "ok"
    [argv] = _argvs(fake)
    flags = {argv[i]: argv[i + 1] for i in range(1, len(argv) - 1) if argv[i].startswith("-")}
    assert flags["-u"] == f"http://{IP}:3000/FUZZ"
    assert flags["-X"] == "GET" and flags["-rate"] == "50" and flags["-t"] == "10"
    assert flags["-mc"] == MATCH_CODES and flags["-of"] == "json" and flags["-timeout"] == "10"
    # a server error is not a discovered path
    assert "500" not in flags["-mc"].split(",")
    assert "-ac" in argv and "-noninteractive" in argv
    assert int(flags["-maxtime"]) > 0
    # no redirects, recursion, extensions, body, extra header or second keyword
    for flag in ("-r", "-recursion", "-recursion-depth", "-e", "-d", "-H", "-x", "-replay-proxy", "-request",
                 "-input-cmd", "-mode", "-b", "-D", "-acc", "-acs", "-od", "-audit-log"):
        assert flag not in argv, flag
    assert " ".join(argv).count("FUZZ") == 1 and argv.count("-w") == 1


def test_threads_are_bounded_like_nucleis_concurrency():
    assert _tool(FakeFfuf(), max_rps=3).concurrency() == 3
    assert _tool(FakeFfuf(), max_rps=500).concurrency() == 10


def test_a_hostname_is_only_the_host_header_and_over_https_the_sni():
    fake = FakeFfuf()
    _tool(fake).run(IP, {}, hostname="app.example.test", http_services=[("https", 443), ("http", 80)])
    http, https = _argvs(fake)  # services in order: http before https
    assert http[http.index("-u") + 1] == f"http://{IP}:80/FUZZ"
    assert http[http.index("-H") + 1] == "Host: app.example.test" and "-sni" not in http
    assert https[https.index("-u") + 1] == f"https://{IP}:443/FUZZ"
    assert https[https.index("-sni") + 1] == "app.example.test"
    assert all("app.example.test" not in argv[argv.index("-u") + 1] for argv in (http, https))


def test_services_are_scanned_one_after_another_from_the_wordlist_file():
    fake = FakeFfuf()
    out = _tool(fake).run(IP, {}, http_services=[("http", 80), ("http", 8080)])
    assert [a[a.index("-u") + 1] for a in _argvs(fake)] == [f"http://{IP}:80/FUZZ", f"http://{IP}:8080/FUZZ"]
    assert fake.homes[0]["wordlist"].splitlines() == list(read_wordlist().entries)
    assert out.findings["summary"]["requests"] == 2 * 7411
    assert [s["planned_requests"] for s in out.findings["coverage"]["services"]] == [7411 + CALIBRATION_REQUESTS] * 2


def test_without_services_from_the_run_ffuf_does_nothing():
    fake = FakeFfuf()
    assert _tool(fake).run(IP, {}).status == "invalid_input"
    assert _tool(fake).run("app.example.test", {}, http_services=[("http", 80)]).status == "invalid_input"
    assert fake.calls == []


# --- environment ----------------------------------------------------------------------------

def test_the_environment_is_explicit_and_ambient_ffufrc_is_ignored(tmp_path, monkeypatch):
    ambient = tmp_path / "operator"
    (ambient / ".config" / "ffuf").mkdir(parents=True)
    (ambient / ".config" / "ffuf" / "ffufrc").write_text('[http]\n    method = "POST"\n', encoding="utf-8")
    (ambient / ".ffufrc").write_text('[http]\n    method = "PUT"\n', encoding="utf-8")
    monkeypatch.setenv("HOME", str(ambient))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(ambient / ".config"))
    monkeypatch.setenv("HTTP_PROXY", "http://planted-proxy.invalid:3128")
    monkeypatch.setenv("OP06D_SECRET_TOKEN", "s3cret")
    fake = FakeFfuf()
    _tool(fake).run(IP, {}, http_services=[("http", 80)])
    for argv, _, env in fake.calls:
        assert set(env) <= set(TOOL_ENV_ALLOWLIST) | {"HOME", "XDG_CONFIG_HOME"}
        assert env["HOME"] != str(ambient) and env["XDG_CONFIG_HOME"] == env["HOME"]
        assert "s3cret" not in json.dumps(env) and "proxy" not in json.dumps(env).lower()
    [argv] = _argvs(fake)
    config = argv[argv.index("-config") + 1]
    assert config == os.path.join(fake.calls[-1][2]["HOME"], "ffuf", "ffufrc")  # where ffuf looks by default
    assert fake.homes[0]["config"] == ""  # empty, written by the wrapper
    assert not os.path.exists(fake.calls[-1][2]["HOME"])  # the per-run home is gone afterwards


# --- the window -----------------------------------------------------------------------------

def test_a_window_too_short_for_the_services_is_refused_up_front():
    tool = _tool(FakeFfuf(), max_rps=50)
    need_one, need_two = tool.estimate_seconds(1), tool.estimate_seconds(2)
    assert need_one == 15 + (-(-(7411 + CALIBRATION_REQUESTS) // 50) + 10)
    assert tool.window_refusal({}, need_one, http_services=[("http", 80)]) is None
    why = tool.window_refusal({}, need_two - 1, http_services=[("http", 80), ("http", 8080)])
    assert why.startswith("window_too_short: ffuf needs about ") and "2 service(s) x 7417" in why
    # at a low rate the same list no longer fits in an hour
    slow = _tool(FakeFfuf(), max_rps=1)
    assert slow.window_refusal({}, 3600, http_services=[("http", 80)]).startswith("window_too_short")


def test_maxtime_and_the_process_timeout_are_capped_at_the_deadline():
    fake = FakeFfuf()
    tool = _tool(fake, max_rps=50)
    deadline = _now() + timedelta(seconds=tool.estimate_seconds(1) + 5)
    tool.run(IP, {}, http_services=[("http", 80)], deadline=deadline)
    [(argv, timeout, _)] = [c for c in fake.calls if c[0][1:] != ["-V"]]
    maxtime = int(argv[argv.index("-maxtime") + 1])
    assert maxtime <= tool.estimate_seconds(1) + 5 - ffuf_plugin.STOP_GRACE_S
    assert timeout == maxtime + ffuf_plugin.STOP_GRACE_S


def test_a_run_stopped_at_maxtime_keeps_its_paths_and_says_what_was_not_tried():
    fake = FakeFfuf({f"http://{IP}:80/": [("admin", 200)]}, total=7411,
                    stderr="[WARN] Maximum running time for entire process reached, exiting.\n")
    out = _tool(fake).run(IP, {}, http_services=[("http", 80)])
    assert out.status == "ok" and out.findings["services"][0]["stopped_at_maxtime"] is True
    findings, issues = normalize_ffuf(out.findings, provenance=Provenance(engagement="e", scanner="ffuf"))
    assert [f.evidence["path"] for f in findings] == ["/admin"]
    [stopped] = [i for i in issues if i.kind == "ffuf_stopped_at_maxtime"]
    assert "paths later in the wordlist were not tried" in stopped.detail
    assert "Stopped at its time limit on" in coverage_text(out.findings["coverage"])


# --- output -----------------------------------------------------------------------------------

def test_a_result_off_the_approved_host_or_port_is_removed_and_flagged():
    class Stray(FakeFfuf):
        def __call__(self, argv, timeout, *, env):
            proc = super().__call__(argv, timeout, env=env)
            if argv[1:] != ["-V"]:
                path = Path(argv[argv.index("-o") + 1])
                path.write_text(_output([_result(f"http://{IP}:80/ok", "ok"),
                                         _result("http://198.51.100.9:80/x", "x")]), encoding="utf-8")
            return proc
    out = _tool(Stray()).run(IP, {}, http_services=[("http", 80)])
    assert out.status == "off_target_activity"
    assert [r["path"] for r in out.findings["services"][0]["results"]] == ["/ok"]
    assert out.findings["off_target_hosts"] == ["http://198.51.100.9:80/x"]


def test_a_failed_ffuf_is_an_error_with_its_own_words():
    fake = FakeFfuf(rc=1, stderr="\n[ERR] Could not connect: no route to host\n")
    out = _tool(fake).run(IP, {}, http_services=[("http", 80)])
    assert out.status == "ffuf_failed" and "Could not connect: no route to host" in out.findings["error"]["message"]


def test_progress_reads_the_last_progress_line():
    stderr = (":: Progress: [1/9] :: Job [1/1] :: 0 req/sec :: Duration: [0:00:00] :: Errors: 0 ::"
              ":: Progress: [9/9] :: Job [1/1] :: 9 req/sec :: Duration: [0:00:01] :: Errors: 2 ::")
    assert progress(stderr) == (9, 9, 2) and progress("") == (None, None, None)


def test_calibration_that_filtered_everything_is_a_limitation():
    fake = FakeFfuf(filters={"size": {"value": "22"}})
    out = _tool(fake).run(IP, {}, http_services=[("http", 80)])
    findings, issues = normalize_ffuf(out.findings, provenance=Provenance(engagement="e", scanner="ffuf"))
    assert findings == []
    [all_filtered] = [i for i in issues if i.kind == "ffuf_calibration_filtered_all"]
    assert f"http://{IP}:80/" in all_filtered.detail and "by size" in all_filtered.detail


# --- normalization of real ffuf output and the path rules ---------------------------------------

MAPPING = load_severity_mapping()


def _real(name: str) -> tuple[list[dict], dict]:
    parsed = parse_ffuf_json((FIXTURES / name).read_text(encoding="utf-8"))
    assert parsed is not None
    return parsed


def _service_from(name: str, ip: str, port: int) -> dict:
    results, calibration = _real(name)
    return {"url": f"http://{ip}:{port}/", "scheme": "http", "port": port, "requests": 7411,
            "planned_requests": 7417, "errors": 0, "maxtime": 330, "stopped_at_maxtime": False,
            "calibration": calibration, "results": results, "results_truncated": False}


def test_real_juice_shop_output_normalizes_with_the_rules():
    findings_obj = {"scanner": "ffuf", "version": "2.3.0", "target": "172.31.77.10",
                    "target_hostname": "juice-shop.lab", "services": [_service_from("ffuf_juice_shop.json",
                                                                                    "172.31.77.10", 3000)]}
    findings, issues = normalize_ffuf(findings_obj, severity_mapping=MAPPING,
                                      provenance=Provenance(engagement="e", scanner="ffuf",
                                                            scanned_ip="172.31.77.10"))
    by_path = {f.evidence["path"]: f for f in findings}
    assert {"/ftp", "/metrics", "/api-docs"} <= set(by_path)
    raised = {p: (f.severity.value, f.evidence["severity_rule"]["id"]) for p, f in by_path.items()
              if f.severity != Severity.INFO}
    assert raised == {"/ftp": ("low", "exposed-file-share-directory"),
                      "/metrics": ("medium", "exposed-metrics-endpoint"),
                      "/api-docs": ("low", "exposed-api-docs"),
                      "/api-docs/v1/openapi.json": ("low", "exposed-api-docs")}
    assert by_path["/ftp"].severity == Severity.LOW
    assert by_path["/ftp"].evidence["severity_rule"]["id"] == "exposed-file-share-directory"
    assert by_path["/metrics"].severity == Severity.MEDIUM
    assert by_path["/metrics"].evidence["severity_rule"]["id"] == "exposed-metrics-endpoint"
    assert by_path["/api-docs"].severity == Severity.LOW
    assert by_path["/api-docs"].evidence["severity_rule"]["id"] == "exposed-api-docs"
    for f in findings:
        assert f.asset.ip == "172.31.77.10" and f.asset.port == 3000 and f.asset.hostname == "juice-shop.lab"
        assert f.evidence["url"].startswith("http://172.31.77.10:3000/")
        assert isinstance(f.evidence["status"], int)
        if "severity_rule" not in f.evidence:
            assert f.severity == Severity.INFO
    assert not [i for i in issues if i.kind.startswith("malformed")]


def test_real_dvwa_output_normalizes_and_records_redirects():
    findings_obj = {"scanner": "ffuf", "version": "2.3.0", "target": "172.31.77.11",
                    "target_hostname": "dvwa.lab", "services": [_service_from("ffuf_dvwa.json", "172.31.77.11", 80)]}
    findings, issues = normalize_ffuf(findings_obj, severity_mapping=MAPPING,
                                      provenance=Provenance(engagement="e", scanner="ffuf",
                                                            scanned_ip="172.31.77.11"))
    assert findings and not [i for i in issues if i.kind.startswith("malformed")]
    redirected = [f for f in findings if f.evidence.get("redirect_location")]
    assert redirected
    for f in redirected:
        assert "the redirect was not followed" in f.description


@pytest.mark.parametrize("path, status, rule, severity", [
    ("/.git", 200, "exposed-vcs-or-env-file", "high"),
    ("/.git/HEAD", 200, "exposed-vcs-or-env-file", "high"),
    ("/.env", 200, "exposed-vcs-or-env-file", "high"),
    ("/metrics", 200, "exposed-metrics-endpoint", "medium"),
    ("/actuator/prometheus", 200, "exposed-metrics-endpoint", "medium"),
    ("/index.php.bak", 200, "exposed-backup-file", "medium"),
    ("/config.old", 200, "exposed-backup-file", "medium"),
    ("/web.config.orig", 200, "exposed-backup-file", "medium"),
    ("/index.php~", 200, "exposed-backup-file", "medium"),
    ("/api-docs", 301, "exposed-api-docs", "low"),
    ("/api/api-docs", 200, "exposed-api-docs", "low"),
    ("/swagger.json", 200, "exposed-api-docs", "low"),
    ("/openapi.json", 200, "exposed-api-docs", "low"),
    ("/FTP/", 301, "exposed-file-share-directory", "low"),
    ("/uploads", 200, "exposed-file-share-directory", "low"),
    ("/backup", 200, "exposed-file-share-directory", "low"),
])
def test_each_path_rule_matches_its_paths(path, status, rule, severity):
    rules = [r for r in MAPPING.rules if r.source_tool == "ffuf"]
    hit = matching_rule(path, status, rules)
    assert hit is not None and hit.id == rule and hit.severity.value == severity


@pytest.mark.parametrize("path, status", [
    ("/.git", 403), ("/.gitignore", 200), ("/metrics", 403), ("/environment", 200), ("/ftp", 403),
    ("/index.html", 200), ("/backups.html", 200),
])
def test_a_path_rule_needs_its_path_and_its_status(path, status):
    rules = [r for r in MAPPING.rules if r.source_tool == "ffuf"]
    assert matching_rule(path, status, rules) is None


def _mapping_with(tmp_path, rule: dict) -> Path:
    data = json.loads((ROOT / "src" / "op06d" / "severity_mapping.json").read_text(encoding="utf-8"))
    data["rules"].append(rule)
    path = tmp_path / "mapping.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


@pytest.mark.parametrize("change, message", [
    ({"condition": "always"}, "expected 'path_matches'"),
    ({"path_patterns": []}, "non-empty path_patterns"),
    ({"path_patterns": ["metrics"]}, "starting with '/' or '\\*'"),
    ({"path_patterns": ["/Metrics"]}, "lower-case glob"),
    ({"statuses": []}, "non-empty statuses"),
    ({"statuses": [999]}, "HTTP statuses"),
    ({"severity": "info"}, "expected one of"),
    ({"template_ids": ["x"]}, "used only in nuclei rules"),
])
def test_a_malformed_path_rule_refuses_the_mapping(tmp_path, change, message):
    rule = {"id": "t", "source_tool": "ffuf", "condition": "path_matches", "path_patterns": ["/x"],
            "statuses": [200], "severity": "low", "reason": "test", **change}
    with pytest.raises(SeverityMappingError, match=message):
        load_severity_mapping(str(_mapping_with(tmp_path, rule)))


def test_coverage_text_names_the_wordlist_its_hashes_the_requests_and_the_rate():
    fake = FakeFfuf()
    out = _tool(fake, max_rps=50).run(IP, {}, http_services=[("http", 3000)])
    text = coverage_text(out.findings["coverage"])
    assert text.startswith(f"GET path discovery on http://{IP}:3000/ with the wordlist SecLists web paths "
                           "(7411 entries")
    for f in WORDLIST_FILES:
        assert f.commit in text and f.sha256 in text and f.source in text
    assert "7411 of up to 7417 requests sent, at most 50 per second." in text
    assert "HTTP redirects are not followed; no recursion and no extensions" in text


# --- the toolbox: services from this run, refused before the gate without them ------------------

def _engagement(tmp_path, max_rps=50, hours=1):
    now = _now()
    data = {"engagement": "ffuf-test", "authorization": {
        "client": "T", "signed_scope_ref": "SOW-1", "authorized_by": "t@example.com",
        "window": [(now - timedelta(minutes=5)).isoformat(), (now + timedelta(hours=hours)).isoformat()]},
        "scope": {"in_scope": ["app.example.test", IP], "out_of_scope": []},
        "intensity": {"max_rps": max_rps, "destructive": False}, "objective": "ffuf test"}
    path = tmp_path / "e.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return load_engagement(path)


class Scan:
    name, description, risk, destructive = "nmap", "fake nmap", Risk.ACTIVE_RECON, False
    allowed_parameters = frozenset({"profile"})

    def __init__(self, ports):
        self.ports = ports

    def run(self, target, parameters, *, hostname=None, deadline=None):
        return ToolOutput({"target": target}, raw="", status="ok")

    def open_tcp_ports(self, findings):
        return {findings["target"]: self.ports}


class Probe:
    name, description, risk, destructive = "httpx", "fake httpx", Risk.ACTIVE_RECON, False
    allowed_parameters = frozenset()
    open_ports_from_run = "probe the open TCP ports nmap found for this address in this run"

    def __init__(self, answers):
        self.answers = answers

    def run(self, target, parameters, *, hostname=None, deadline=None, open_ports=()):
        results = [{"answered": True, "scheme": self.answers[p], "port": p} if p in self.answers
                   else {"answered": False, "port": p} for p in open_ports]
        return ToolOutput({"target": target, "results": results}, raw="", status="ok")

    @staticmethod
    def http_services(findings):
        from op06d.plugins.httpx import HttpxTool
        return HttpxTool.http_services(findings)


class GateSpy(Gate):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.checked: list[str] = []

    def check(self, target, **kw):
        self.checked.append(target)
        return super().check(target, **kw)


def _box(tmp_path, ports, answers, max_rps=50, hours=1):
    eng = _engagement(tmp_path, max_rps, hours)
    log = AuditLog.for_engagement(eng, tmp_path / "audit")
    gate = GateSpy(eng, resolver=lambda h: [IP])
    fake = FakeFfuf({f"http://{IP}:3000/": [("ftp", 200), ("metrics", 200)]})
    box = GatedToolbox(eng, gate, log, [Scan(ports), Probe(answers), _tool(fake, max_rps)])
    return box, gate, log, fake


def _ffuf(box, n=3):
    return box.execute(ToolAction("ffuf", "app.example.test", {}, reason="recon"), iteration=n)


def test_without_an_httpx_run_ffuf_is_refused_before_the_gate(tmp_path):
    box, gate, log, fake = _box(tmp_path, [3000], {3000: "http"})
    result = _ffuf(box, 1)
    assert result.outcome is Outcome.DENIED and not result.executed
    assert result.decision.reason == (f"deny: no_http_services: no HTTP(S) probe of app.example.test ({IP}) completed in this run, "
                                      "so ffuf had no HTTP(S) service to work on there")
    assert gate.checked == [] and fake.calls == []
    # the report lists it under Limitations as ffuf_not_run
    kind, text = REGISTRY.refusal_limitation("ffuf", result.decision.reason)
    assert kind == "ffuf_not_run" and text.startswith("no HTTP(S) probe of")


def test_when_httpx_confirms_nothing_ffuf_is_refused_and_the_preview_says_why(tmp_path):
    box, gate, log, fake = _box(tmp_path, [22], {})
    box.execute(ToolAction("nmap", "app.example.test", {"profile": "service"}), iteration=1)
    box.execute(ToolAction("httpx", "app.example.test", {}), iteration=2)
    preview = box.preview(ToolAction("ffuf", "app.example.test", {}))
    assert preview.inputs.startswith(SERVICES_FROM_RUN) and "7411 entries" in preview.inputs
    result = _ffuf(box)
    assert result.decision.reason == (f"deny: no_http_services: httpx confirmed no HTTP(S) service on app.example.test "
                                      f"({IP}) in this run, so ffuf had nothing to work on there")
    assert gate.checked == ["app.example.test", "app.example.test"] and fake.calls == []
    denied = [e for e in read_log(log.path) if e.tool == "ffuf"]
    assert denied and all("no_http_services" in (e.reason or "") for e in denied)


def test_ffuf_gets_the_services_httpx_confirmed_and_the_audit_records_them_with_the_wordlist(tmp_path):
    box, gate, log, fake = _box(tmp_path, [22, 3000], {3000: "http"})
    box.execute(ToolAction("nmap", "app.example.test", {"profile": "service"}), iteration=1)
    box.execute(ToolAction("httpx", "app.example.test", {}), iteration=2)
    result = _ffuf(box)
    assert result.outcome is Outcome.EXECUTED
    [argv] = _argvs(fake)
    assert argv[argv.index("-u") + 1] == f"http://{IP}:3000/FUZZ"
    assert argv[argv.index("-H") + 1] == "Host: app.example.test"
    [entry] = [e for e in read_log(log.path) if e.event == "action_executed" and e.tool == "ffuf"]
    assert f"scanned_ip={IP} http_services=http://{IP}:3000 " in entry.reason
    assert "wordlist_entries=7411 wordlist_files=common.txt@SecLists:0c618cfc28d1e68811b95c61cc9ab05bc10b0a02:" \
           "sha256=47fb86ca6fb3f97e5491161581900d6d99851fb16764eacddf16aa85617c956a:entries=4752," in entry.reason
    for f in WORDLIST_FILES:
        assert f"{f.file}@SecLists:{f.commit}:sha256={f.sha256}" in entry.reason


def test_too_little_time_for_the_services_is_refused_before_the_gate(tmp_path):
    # at 50 per second one service fits in 250s (174s) but two do not (333s)
    box, gate, log, fake = _box(tmp_path, [80, 3000], {80: "http", 3000: "http"}, hours=250 / 3600)
    box.execute(ToolAction("nmap", "app.example.test", {"profile": "service"}), iteration=1)
    box.execute(ToolAction("httpx", "app.example.test", {}), iteration=2)
    result = _ffuf(box)
    assert result.decision.reason.startswith("deny: window_too_short: ffuf needs about ")
    assert "2 service(s)" in result.decision.reason and fake.calls == []


# --- the fixed plan, and the LLM planner -------------------------------------------------------

def test_the_plan_step_sits_after_httpx_and_before_nuclei():
    names = [p.name for p in REGISTRY]
    assert names.index("httpx") < names.index("ffuf") < names.index("nuclei")
    [step] = REGISTRY.get("ffuf").plan_steps
    assert step.reason == "recon: discover GET paths on the HTTP(S) services httpx confirmed for this target " \
                          "in this run"
    assert step.parameters == {} and step.range_reason is None


def test_ffuf_is_fixed_plan_only_and_never_reaches_the_llm_planner(tmp_path):
    eng = _engagement(tmp_path)
    assert REGISTRY.get("ffuf").fixed_plan_only
    assert "ffuf" in [t.name for t in build_tools(eng)]
    llm_tools = build_tools(eng, planner="llm")
    assert "ffuf" not in [t.name for t in llm_tools] and "httpx" in [t.name for t in llm_tools]
    box = GatedToolbox(eng, Gate(eng, resolver=lambda h: [IP]), AuditLog.for_engagement(eng, tmp_path / "a"),
                       llm_tools)
    assert "ffuf" not in [d["name"] for d in box.describe()]
    prompt = build_system_prompt(eng, box.describe(), 5).replace(eng.objective, "").replace(eng.engagement, "")
    assert "ffuf" not in prompt
    # an action the model makes up for it is refused as an unknown tool
    refused = box.execute(ToolAction("ffuf", IP, {}), iteration=1)
    assert refused.outcome is Outcome.DENIED and refused.decision.reason == "deny: unknown tool"
    with pytest.raises(ValueError):
        build_tools(eng, planner="other")
