# SPDX-License-Identifier: AGPL-3.0-or-later
"""op06d web: what the pages show, who may see them, and that browsing
changes nothing in an output folder."""

from __future__ import annotations

import asyncio
import hashlib
import html
import http.client
import json
import os
import re
import signal
import socket
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("jinja2")

from op06d import evidence_read, reader, writer_lock  # noqa: E402
from op06d.cli import build_parser, main  # noqa: E402
from op06d.engagement import load_engagement  # noqa: E402
from op06d.evidence import EvidenceStore  # noqa: E402
from op06d.normalize import Category  # noqa: E402
from op06d.orchestrator import Termination  # noqa: E402
from op06d.tools import Outcome, Risk  # noqa: E402
from op06d.web import app as web  # noqa: E402
from op06d.web import help as help_texts  # noqa: E402
from op06d.web import server  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
ENG = load_engagement(ROOT / "examples" / "engagement.yaml")
CODE = "the-access-code"
EVIL = "<script>alert(1)</script>"


# --- a browser, without a network ------------------------------------------------------------

class Answer:
    def __init__(self, status: int, headers: list[tuple[bytes, bytes]], body: bytes) -> None:
        self.status, self.body = status, body
        self.headers = {k.decode().lower(): v.decode() for k, v in headers}
        self.text = body.decode("utf-8", "replace")


class Browser:
    """Sends requests straight to the ASGI app and keeps its cookie."""

    def __init__(self, *outs: Path, host: str = "127.0.0.1") -> None:
        self.app = web.create_app(outs, access_code=CODE, host=host)
        self.cookie: str | None = None

    def send(self, method: str, url: str, body: bytes = b"", *, host: str | None = "127.0.0.1:8706",
             headers: dict[str, str] | None = None) -> Answer:
        parts = urlsplit(url)
        sent = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
        sent += [(b"host", host.encode())] if host is not None else []
        sent += [(b"cookie", self.cookie.encode())] if self.cookie else []
        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method,
                 "scheme": "http", "path": parts.path, "raw_path": parts.path.encode(), "root_path": "",
                 "query_string": parts.query.encode(), "headers": sent, "client": ("127.0.0.1", 5), "server": None}
        messages: list[dict] = []

        async def receive() -> dict:
            return {"type": "http.request", "body": body, "more_body": False}

        async def keep(message: dict) -> None:
            messages.append(message)

        asyncio.run(self.app(scope, receive, keep))
        start = messages[0]
        return Answer(start["status"], start["headers"], b"".join(m.get("body", b"") for m in messages[1:]))

    def get(self, url: str, **kw) -> Answer:
        return self.send("GET", url, **kw)

    def login(self, code: str = CODE, **kw) -> Answer:
        answer = self.send("POST", "/login", f"code={code}".encode(), **kw)
        if "set-cookie" in answer.headers:
            self.cookie = answer.headers["set-cookie"].split(";")[0]
        return answer


def logged_in(*outs: Path, **kw) -> Browser:
    browser = Browser(*outs, **kw)
    assert browser.login().status == 303
    return browser


# --- fixture stores --------------------------------------------------------------------------

def add_finding(store: EvidenceStore, run_id: str, n: int, title: str, severity: str, *, evidence=None,
                references=(), category: str = "exposure", description: str = "What it is.") -> None:
    """One action and its finding, written as a run stores them."""
    with store._write() as conn:
        action = f"{run_id}-{n}"
        conn.execute(
            "INSERT INTO actions (action_id, run_id, iteration, tool, target, parameters_redacted_json, gate_stage, "
            "gate_allowed, gate_reason, risk, outcome, resolved_ips_json, executed, observed_at, status) "
            "VALUES (?,?,?,'nuclei','192.0.2.10','{}','allow',1,'in scope and in the window','active_recon',"
            "'executed','[]',1,'2026-12-01T10:00:00+00:00','ok')", (action, run_id, n))
        conn.execute(
            "INSERT INTO findings (run_id, action_id, finding_id, source_tool, category, title, severity, hostname, "
            "ip, port, protocol, description, evidence_json, references_json, cve_json, tags_json) "
            "VALUES (?,?,?,'nuclei',?,?,?,'app.example.com','192.0.2.10',443,'tcp',?,?,?,'[]','[]')",
            (run_id, action, f"f-{n}", category, title, severity, description, json.dumps(evidence or {"matched": "yes"}),
             json.dumps(list(references))))


def make_store(out: Path) -> EvidenceStore:
    out.mkdir(parents=True, exist_ok=True)
    return EvidenceStore(out / "evidence.db")


def start(store: EvidenceStore) -> str:
    return store.start_run(ENG, audit_log_path="audit.jsonl", tool_versions={})


def finished(out: Path) -> str:
    store = make_store(out)
    run_id = start(store)
    add_finding(store, run_id, 1, "Low thing", "low", category="service")
    add_finding(store, run_id, 2, "Critical thing", "critical", category="vulnerability",
                evidence={"matched": "at /admin"}, references=["https://example.com/advisory"])
    add_finding(store, run_id, 3, "Info thing", "info", category="open_port")
    store.record_planner(run_id, {"planner": "llm", "provider": "local", "model": "m-1",
                                  "termination": "objective_met"})
    store.finish_run(run_id, status="completed")
    return run_id


def contents(folder: Path) -> dict[str, tuple[int, str]]:
    return {str(p.relative_to(folder)): (p.stat().st_mtime_ns, hashlib.sha256(p.read_bytes()).hexdigest())
            for p in sorted(folder.rglob("*")) if p.is_file()}


# --- what the pages show ---------------------------------------------------------------------

def without_help(page: str) -> str:
    """The page without its "?" buttons and their texts."""
    return re.sub(r'<span class="help">.*?</button><span class="help-text".*?</span></span>(?!\s*<span class="help-value")',
                  "", page, flags=re.S)


def count(page: str, label: str) -> str:
    page = without_help(page)
    return re.search(rf'count-label">{label}</div>\s*<div class="count-value">(\d+)<', page)[1]


def test_the_runs_page_counts_and_lists_every_run_and_shows_a_folder_it_cannot_read(tmp_path):
    run_id = finished(tmp_path / "a")
    finished(tmp_path / "b")
    (tmp_path / "bad").mkdir()
    (tmp_path / "bad" / "evidence.db").write_bytes(b"not a database" * 100)
    page = logged_in(tmp_path / "a", tmp_path / "bad", tmp_path / "b", tmp_path / "missing").get("/")
    assert page.status == 200
    assert (count(page.text, "Runs"), count(page.text, "Active"), count(page.text, "Critical")) == ("2", "0", "2")
    assert f'href="/runs/0/{run_id}"' in page.text and 'href="/runs/2/' in page.text
    for text in (ENG.engagement, "Completed", "llm", "m-1", "critical 1", "low 1"):
        assert text in without_help(page.text)
    assert page.text.count("could not be read") == 2


def tile(page: str, label: str) -> str:
    page = without_help(page)
    return re.search(rf'<div class="card count ([^"]*)">\s*<div class="count-label">{label}</div>', page)[1]


def test_a_tile_has_its_severity_class_and_a_zero_count_the_muted_one(tmp_path):
    run_id = finished(tmp_path / "out")
    browser = logged_in(tmp_path / "out")
    runs, run = browser.get("/").text, browser.get(f"/runs/0/{run_id}").text
    for page in (runs, run):
        assert [tile(page, name) for name in ("Critical", "High", "Medium", "Low", "Info")] == \
            ["sev-line-critical", "muted", "muted", "sev-line-low", "sev-line-info"]
    assert (tile(runs, "Runs"), tile(runs, "Active"), tile(run, "Findings")) == ("", "muted", "")


def test_the_run_page_lists_findings_most_severe_first_and_filters(tmp_path):
    run_id = finished(tmp_path / "out")
    browser = logged_in(tmp_path / "out")
    page = without_help(browser.get(f"/runs/0/{run_id}").text)
    assert page.index("Critical thing") < page.index("Low thing") < page.index("Info thing")
    for text in ("Completed", "local", "m-1", "objective_met", "app.example.com:443/tcp", "nuclei", "What it is.",
                 "at /admin", "vulnerability", "open port"):
        assert text in page
    assert '<a href="https://example.com/advisory" target="_blank" rel="noopener noreferrer"' in page
    low = browser.get(f"/runs/0/{run_id}?severity=low").text
    assert "Low thing" in low and "Critical thing" not in low
    assert "Critical thing" in browser.get(f"/runs/0/{run_id}?severity=nonsense").text


def test_the_actions_tab_shows_the_gate_decision_and_the_outcome(tmp_path):
    run_id = finished(tmp_path / "out")
    page = without_help(logged_in(tmp_path / "out").get(f"/runs/0/{run_id}/actions").text)
    for text in ("Allowed", "in scope and in the window", "executed", "192.0.2.10", "active recon"):
        assert text in page


def test_the_report_is_the_existing_one_in_its_own_sandbox(tmp_path):
    from op06d.run_report import report_files
    run_id = finished(tmp_path / "out")
    answer = logged_in(tmp_path / "out").get(f"/runs/0/{run_id}/report")
    assert answer.status == 200 and answer.body == report_files(tmp_path / "out", run_id)[0].content
    policy = answer.headers["content-security-policy"]
    assert policy.startswith("sandbox;") and "style-src 'unsafe-inline'" in policy
    assert "allow-" not in policy and "script-src" not in policy and "default-src 'none'" in policy


def test_what_does_not_exist_is_not_found(tmp_path):
    run_id = finished(tmp_path / "out")
    browser = logged_in(tmp_path / "out")
    for url in ("/nothing", "/runs/0/no-such-run", f"/runs/1/{run_id}", f"/runs/-1/{run_id}", f"/runs/x/{run_id}",
                "/runs/0/no-such-run/report", "/docs", "/openapi.json", "/static/app.py", "/static/../app.py"):
        assert browser.get(url).status == 404, url


def test_the_output_folder_is_shown_under_the_engagement(tmp_path):
    finished(tmp_path / "only")
    assert f'<div class="muted small wrap">{tmp_path / "only"}</div>' in logged_in(tmp_path / "only").get("/").text


# --- the help texts --------------------------------------------------------------------------

def helps(page: str) -> dict[str, str]:
    """The "?" buttons of a page: label -> its text as the browser shows it. Each is checked to be linked to its text."""
    found = {}
    for controls, described, label, tip, body in re.findall(
            r'<button type="button" class="help-button" popovertarget="([^"]+)" aria-describedby="([^"]+)" '
            r'aria-label="Help: ([^"]+)"><span aria-hidden="true">\?</span></button>'
            r'<span class="help-text" id="([^"]+)" role="tooltip" popover>(.*?)</span></span>', page, flags=re.S):
        assert controls == described == tip and page.count(f'id="{tip}"') == 1
        found[html.unescape(label)] = html.unescape(re.sub(r"<[^>]+>", "", body))
    assert len(found) == page.count('class="help-button"')
    return found


def test_every_help_key_used_exists_and_every_key_is_used():
    source = "".join(t.read_text(encoding="utf-8") for t in (web.HERE / "templates").iterdir())
    used = {k for k in re.findall(r'"([a-z_]+\.[a-z_]+)"', source) if not k.endswith(".html")}
    groups = set(re.findall(r'help_key\("(\w+)"', source)) | set(re.findall(r'ui\.help\("[^"]+", "[^"]+", "(\w+)"', source))
    of_groups = {k for k in help_texts.TEXTS if k.split(".")[0] in groups}
    assert groups == {"status", "termination", "type", "risk", "outcome"}
    assert used | of_groups | {help_texts.UNKNOWN} == set(help_texts.TEXTS)
    for words in help_texts.TEXTS.values():
        assert words not in source and words.endswith(".") and len(words) < 260
    with pytest.raises(KeyError):
        help_texts.text("runs.nothing")


def test_every_value_the_code_can_store_has_a_text():
    statuses = {v for k, v in vars(evidence_read).items() if k.startswith("STATUS_")}
    for group, known in {
        "status": statuses | {reader.NOT_ACTIVE, reader.UNCONFIRMED}, "termination": {t.value for t in Termination} | {"none", "operator_stop"},  # operator_stop: in old stores only
        "type": {c.value for c in Category}, "risk": {r.name.lower() for r in Risk}, "outcome": {o.value for o in Outcome},
    }.items():
        assert {value for value, _ in help_texts.values(group)} == known, group
    assert help_texts.key("risk", "INTRUSIVE") == "risk.intrusive"
    for value in ("new_thing", "", "x.y"):
        assert help_texts.key("type", value) == help_texts.UNKNOWN


def test_the_pages_explain_their_fields(tmp_path):
    run_id = finished(tmp_path / "out")
    browser = logged_in(tmp_path / "out")
    runs, run, actions = (helps(browser.get(url).text) for url in ("/", f"/runs/0/{run_id}", f"/runs/0/{run_id}/actions"))
    assert set(runs) == {"Active", "Engagement", "Status", "Planner", "Findings"}
    facts = {"Status", "Planner", "Provider", "Model", "Planner ended", "Findings", "Actions run"}
    assert set(run) == facts | {"Severity", "Type", "Tool"}
    assert set(actions) == facts | {"Step", "Risk", "Gate decision", "Outcome"}
    # A run's page explains the value it shows; a column header explains each value.
    assert run["Status"] == help_texts.TEXTS["status.completed"]
    assert run["Planner ended"] == help_texts.TEXTS["termination.objective_met"]
    for label in ("Running", "Running (not confirmed)", "Not active, needs closing", "Completed", "Targets degraded"):
        assert f" {label}: " in runs["Status"]
    assert " open port: " in run["Type"] and " ACTIVE RECON: " in actions["Risk"]
    assert "Any other value" not in runs["Status"] + run["Type"] + actions["Risk"] + actions["Outcome"]


@pytest.mark.parametrize("state, key", [("held", "running"), ("free", "not_active"), ("unknown", "unconfirmed")])
def test_a_run_that_is_not_closed_explains_the_status_shown(tmp_path, monkeypatch, state, key):
    run_id = start(make_store(tmp_path / "out"))
    monkeypatch.setattr(writer_lock, "probe", lambda out: writer_lock.LockState(
        state, {"command": "op06d run", "run_id": run_id}))
    page = logged_in(tmp_path / "out").get(f"/runs/0/{run_id}").text
    assert helps(page)["Status"] == help_texts.TEXTS[f"status.{key}"]
    assert ("op06d runs --db" in without_help(page)) is (key == "not_active")  # the notice stays on the page


def test_an_unknown_value_gets_the_generic_text(tmp_path):
    store = make_store(tmp_path / "out")
    run_id = start(store)
    add_finding(store, run_id, 1, "Odd", "low", category="new_kind")
    store.record_planner(run_id, {"planner": "llm", "termination": EVIL})
    store.finish_run(run_id, status="paused")
    with store._write() as conn:
        conn.execute("UPDATE actions SET risk='NEW_RISK', outcome='new_outcome'")
    browser = logged_in(tmp_path / "out")
    unknown = help_texts.TEXTS[help_texts.UNKNOWN]
    runs, run, actions = (helps(browser.get(url).text) for url in ("/", f"/runs/0/{run_id}", f"/runs/0/{run_id}/actions"))
    assert run["Status"] == run["Planner ended"] == unknown
    for words in (runs["Status"], run["Type"], actions["Risk"], actions["Outcome"]):
        assert words.endswith(f"Any other value: {unknown}")


def test_the_help_texts_are_escaped(tmp_path, monkeypatch):
    run_id = finished(tmp_path / "out")
    for key in help_texts.TEXTS:
        monkeypatch.setitem(help_texts.TEXTS, key, EVIL)
    browser = logged_in(tmp_path / "out")
    for url in ("/", f"/runs/0/{run_id}", f"/runs/0/{run_id}/actions"):
        page = browser.get(url).text
        assert "&lt;script&gt;alert(1)" in page and "<script>alert" not in page


def test_the_runbook_explains_the_statuses_in_the_same_words():
    runbook = (ROOT / "docs" / "operator-runbook.md").read_text(encoding="utf-8")
    for value, words in help_texts.values("status"):
        assert f"| {web.help_label(value, 'status')} | {words} |" in runbook


# --- who may see them ------------------------------------------------------------------------

def test_nothing_is_shown_without_the_code(tmp_path):
    run_id = finished(tmp_path / "out")
    browser = Browser(tmp_path / "out")
    for url in ("/", f"/runs/0/{run_id}", f"/runs/0/{run_id}/actions", f"/runs/0/{run_id}/report", "/nothing"):
        answer = browser.get(url)
        assert (answer.status, answer.headers["location"], answer.body) == (303, "/login", b"")
    htmx = browser.get("/", headers={"HX-Request": "true"})
    assert (htmx.status, htmx.headers["hx-redirect"], htmx.body) == (401, "/login", b"")
    browser.cookie = f"{web.COOKIE}={CODE}"  # the code is not the cookie
    assert browser.get("/").status == 303
    browser.cookie = None
    for wrong in ("", "wrong", CODE + "x", "%ff%fe", "x" * 5000):
        answer = browser.login(wrong)
        assert answer.status == 403 and "set-cookie" not in answer.headers
    assert browser.get("/login").status == 200
    assert all(browser.get(f"/static/{name}").status == 200 for name in web.STATIC)


def test_the_cookie_is_closed_to_scripts_and_other_sites_and_new_at_every_start(tmp_path):
    browser = Browser(tmp_path)
    cookie = browser.login().headers["set-cookie"]
    assert "HttpOnly" in cookie and "samesite=strict" in cookie.lower() and CODE not in cookie
    assert browser.get("/").status == 200
    other = Browser(tmp_path)
    other.cookie = browser.cookie
    assert other.get("/").status == 303


def test_a_login_from_another_site_is_refused(tmp_path):
    browser = Browser(tmp_path)
    for origin in ("http://evil.example", "null", "http://127.0.0.1:9999"):
        assert browser.login(headers={"Origin": origin}).status == 403
    assert browser.login(headers={"Origin": "http://127.0.0.1:8706"}).status == 303


@pytest.mark.parametrize("host", ["evil.example", "evil.example:8706", "127.0.0.1.evil.example", "192.0.2.1:8706", "",
                                  "127.0.0.1:8706@evil.example", None])
def test_an_unknown_host_is_refused_everywhere(tmp_path, host):
    browser = logged_in(tmp_path)
    for url in ("/", "/login", "/static/style.css"):
        assert browser.get(url, host=host).status == 421
    assert browser.login(host=host).status == 421


def test_the_hosts_that_are_known(tmp_path):
    browser = logged_in(tmp_path, host="192.0.2.1")
    for host in ("127.0.0.1:8706", "localhost:8706", "LOCALHOST", "[::1]:8706", "192.0.2.1:8706"):
        assert browser.get("/", host=host).status == 200, host
    assert logged_in(tmp_path, host="0.0.0.0").get("/", host="0.0.0.0:8706").status == 421


def test_there_is_no_write_route(tmp_path):
    run_id = finished(tmp_path / "out")
    browser = logged_in(tmp_path / "out")
    routes = {(m, r.path) for r in browser.app.routes for m in r.methods}
    assert {r for r in routes if r[0] not in ("GET", "HEAD")} == {("POST", "/login")}
    for method in ("POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
        for url in ("/", f"/runs/0/{run_id}", f"/runs/0/{run_id}/report", "/static/app.js"):
            assert browser.send(method, url).status == 405, (method, url)


# --- what a run stored is untrusted ----------------------------------------------------------

def test_script_from_a_run_is_escaped_and_a_bad_link_is_text(tmp_path):
    store = make_store(tmp_path / "out")
    run_id = start(store)
    bad = ["javascript:alert(1)", "data:text/html,x", "//evil.example/x", "https://", 'https://a.example/"onclick="x']
    add_finding(store, run_id, 1, f"T{EVIL}", "high", evidence={f"k{EVIL}": f"v{EVIL}", "n": {"in": EVIL}},
                references=bad, category=f"c{EVIL}", description=f"d{EVIL}")
    store.record_planner(run_id, {"planner": "llm", "provider": EVIL, "model": EVIL})
    browser = logged_in(tmp_path / "out")
    for url in ("/", f"/runs/0/{run_id}", f"/runs/0/{run_id}/actions"):
        text = browser.get(url).text
        assert "<script>" not in text and "&lt;script&gt;alert(1)" in text, url
    page = browser.get(f"/runs/0/{run_id}").text
    links = re.findall(r'href="([^"]*)"', page)
    assert not [link for link in links if link.startswith(("javascript:", "data:", "//")) or link == "https://"]
    assert "javascript:alert(1)" in page and 'onclick="x' not in page
    assert "<script>alert" not in browser.get(f"/runs/0/{run_id}/report").text


def test_every_answer_has_the_strict_policy_and_no_page_has_inline_code(tmp_path):
    run_id = finished(tmp_path / "out")
    browser = logged_in(tmp_path / "out")
    for url in ("/", "/login", f"/runs/0/{run_id}", f"/runs/0/{run_id}/actions", "/nothing", "/static/app.js"):
        answer = browser.get(url)
        assert answer.headers["content-security-policy"] == web.PAGE_CSP and "unsafe" not in web.PAGE_CSP
        assert answer.headers["x-content-type-options"] == "nosniff"
        if "html" in answer.headers["content-type"]:
            assert not re.search(r"<script(?![^>]*\ssrc=\"/static/)|<style|\sstyle=|\son[a-z]+=|https?://(?!example)",
                                 answer.text), url
    for template in (web.HERE / "templates").iterdir():
        text = template.read_text(encoding="utf-8")
        assert "|safe" not in text.replace(" ", "") and "autoescape" not in text.split("#}", 1)[-1], template.name


def test_the_vendored_htmx_is_the_published_file_with_its_licence():
    data = (web.HERE / "static" / web.HTMX).read_bytes()
    assert hashlib.sha256(data).hexdigest() == web.HTMX_SHA256
    assert "Zero-Clause BSD" in (web.HERE / "static" / "htmx-LICENSE").read_text(encoding="utf-8")


# --- running or not --------------------------------------------------------------------------

HOLDER = """
import sys
sys.path.insert(0, sys.argv[1])
from op06d.writer_lock import acquire
lock = acquire(sys.argv[2], command="op06d run", run_id=sys.argv[3] or None)
print("held", flush=True)
sys.stdin.read()
"""


def hold(out: Path, run_id: str) -> subprocess.Popen:
    proc = subprocess.Popen([sys.executable, "-c", HOLDER, str(ROOT / "src"), str(out), run_id],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    assert proc.stdout.readline().strip() == "held"
    return proc


def can_tell(out: Path) -> bool:
    """Whether a free lock can be told from here: not in a container or on a shared file system."""
    if sys.platform == "win32":
        return True
    return sys.platform == "linux" and writer_lock.probe(out).state != writer_lock.UNKNOWN


def test_a_held_lock_is_running_and_a_killed_run_needs_closing(tmp_path):
    out = tmp_path / "out"
    run_id = start(make_store(out))
    browser = logged_in(out)
    proc = hold(out, run_id)
    try:
        if sys.platform in ("win32", "linux"):
            assert writer_lock.probe(out).state == writer_lock.HELD
            page = browser.get("/").text
            assert '</span>Running</span>' in page and count(page, "Active") == "1"
    finally:
        proc.kill()  # as a killed run: no release, no released_at
        proc.communicate()
    state = writer_lock.probe(out).state
    assert state == (writer_lock.FREE if can_tell(out) else writer_lock.UNKNOWN)
    for url in ("/", f"/runs/0/{run_id}"):
        page = without_help(browser.get(url).text)
        assert ("Not active, needs closing" if can_tell(out) else "Running (not confirmed)") in page


@pytest.mark.parametrize("state, holder, label, active", [
    ("held", {"command": "op06d run", "run_id": "THIS"}, "Running", "1"),
    ("held", {"command": "op06d run", "run_id": "another"}, "Not active, needs closing", "0"),
    ("held", {"command": "op06d audit recover"}, "Not active, needs closing", "0"),
    ("held", {"command": "op06d run"}, "Running (not confirmed)", "0"),
    ("held", {"command": "op06d run", "run_id": "THIS", "released_at": "x"}, "Running (not confirmed)", "0"),
    ("held", None, "Running (not confirmed)", "0"),
    ("free", None, "Not active, needs closing", "0"),
    ("unknown", {"command": "op06d run", "run_id": "THIS"}, "Running (not confirmed)", "0"),
])
def test_the_three_states(tmp_path, monkeypatch, state, holder, label, active):
    run_id = start(make_store(tmp_path / "out"))
    if holder and holder.get("run_id") == "THIS":
        holder = {**holder, "run_id": run_id}
    monkeypatch.setattr(writer_lock, "probe", lambda out: writer_lock.LockState(state, holder))
    browser = logged_in(tmp_path / "out")
    page = browser.get("/").text
    assert f'aria-hidden="true"></span>{label}</span>' in page and count(page, "Active") == active
    assert tile(page, "Active") == ("live" if active == "1" else "muted")
    assert f'aria-hidden="true"></span>{label}</span>' in browser.get(f"/runs/0/{run_id}").text


def test_a_run_that_ends_while_the_page_is_read_is_not_called_dead(tmp_path, monkeypatch):
    store = make_store(tmp_path / "out")
    run_id = start(store)

    def ends_now(out):
        store.finish_run(run_id, status="completed")
        return writer_lock.LockState("free")
    monkeypatch.setattr(writer_lock, "probe", ends_now)
    assert reader.get_run(tmp_path / "out", run_id, check_active=True).summary.status == "completed"


def test_the_check_never_takes_the_lock(tmp_path, monkeypatch):
    with writer_lock.acquire(tmp_path, command="op06d run"):
        pass
    before = contents(tmp_path)

    def refuse(*a):
        raise AssertionError("the check took the lock")
    if sys.platform == "win32":
        import msvcrt
        monkeypatch.setattr(msvcrt, "locking", refuse)
    else:
        import fcntl
        monkeypatch.setattr(fcntl, "flock", refuse)
        monkeypatch.setattr(fcntl, "lockf", refuse)
    writer_lock.probe(tmp_path)
    assert contents(tmp_path) == before
    assert not list((tmp_path / "none").glob("*")) and writer_lock.probe(tmp_path / "none").state == "unknown"


@pytest.mark.skipif(sys.platform != "win32", reason="the Windows check")
def test_a_free_lock_last_taken_on_another_machine_is_not_confirmed(tmp_path, monkeypatch):
    with writer_lock.acquire(tmp_path, command="op06d run"):
        pass
    assert writer_lock.probe(tmp_path).state == "free"
    monkeypatch.setattr(writer_lock, "host_name", lambda: "somewhere-else")
    assert writer_lock.probe(tmp_path).state == "unknown"


def test_the_linux_check_reads_proc_locks(tmp_path, monkeypatch):
    lock = tmp_path / "op06d.lock"
    lock.write_text("{}")
    inode = lock.stat().st_ino
    proc = tmp_path / "proc"
    (proc / "self" / "fdinfo").mkdir(parents=True)
    monkeypatch.setattr(writer_lock, "_mount_of", lambda fd, proc: ("8:17", "ext4"))
    namespace = [writer_lock._FIRST_PID_NAMESPACE]
    monkeypatch.setattr(os, "readlink", lambda path: namespace[0])
    held = f"1: FLOCK  ADVISORY  WRITE 365 08:11:{inode} 0 EOF\n"
    for text, expected in ((held, "held"), (held.replace("08:11", "08:12"), "free"), ("", "free"),
                           (held.replace("FLOCK ", "POSIX "), "free")):
        (proc / "locks").write_text(text)
        assert writer_lock._probe_linux(lock, proc) == expected
    namespace[0] = "pid:[4026532389]"  # a container: locks of other containers are not listed
    assert writer_lock._probe_linux(lock, proc) == "unknown"
    (proc / "locks").write_text(held)
    assert writer_lock._probe_linux(lock, proc) == "held"


def test_browsing_leaves_the_output_folder_as_it_was(tmp_path):
    out = tmp_path / "out"
    run_id = finished(out)
    start(make_store(out))
    before = contents(out)
    browser = logged_in(out)
    for url in ("/", f"/runs/0/{run_id}", f"/runs/0/{run_id}?severity=low", f"/runs/0/{run_id}/actions",
                f"/runs/0/{run_id}/report"):
        assert browser.get(url).status == 200
    assert contents(out) == before


# --- the command -----------------------------------------------------------------------------

def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def started(out: Path, port: int, host: str = "127.0.0.1") -> tuple[subprocess.Popen, list[str]]:
    """op06d web in a process of its own, and the lines it printed. It listens once it has printed them."""
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "PYTHONUNBUFFERED": "1"}
    proc = subprocess.Popen([sys.executable, "-m", "op06d.entry", "web", "--out", str(out), "--port", str(port),
                             "--host", host], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    lines = [proc.stdout.readline().rstrip("\n") for _ in range(3)]
    if not lines[0]:
        pytest.fail(proc.communicate()[1])
    return proc, lines


def log_in(address: str, port: int, code: str) -> http.client.HTTPResponse:
    conn = http.client.HTTPConnection(address, port, timeout=20)
    conn.request("POST", "/login", f"code={code}", headers={"Connection": "close"})
    answer = conn.getresponse()
    answer.read()
    return answer


def ipv6_loopback() -> bool:
    try:
        with socket.socket(socket.AF_INET6) as s:
            s.bind(("::1", 0))
        return True
    except OSError:
        return False


@pytest.mark.parametrize("host, shown, addresses", [
    ("127.0.0.1", "127.0.0.1", ["127.0.0.1"]), ("localhost", "localhost", ["127.0.0.1"]), ("::1", "[::1]", ["::1"]),
])
def test_the_command_serves_and_prints_a_new_code(tmp_path, host, shown, addresses):
    if host == "::1" and not ipv6_loopback():
        pytest.skip("no IPv6 loopback")
    port = free_port()
    proc, lines = started(tmp_path, port, host)
    try:
        code = lines[1].removeprefix("access code: ")
        assert lines[0] == f"op06d web: http://{shown}:{port}/" and len(code) >= 32
        assert lines[2] == ("Read-only. The code is for this start only. Ctrl+C stops the server; to copy the code in "
                            "a Linux terminal, use Ctrl+Shift+C.")
        for address in addresses:  # no retry: the port listens before the address is printed
            answer = log_in(address, port, code)
            assert answer.status == 303 and answer.getheader("server") is None
    finally:
        proc.kill()
        _, err = proc.communicate()
    assert err == ""


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost"])
def test_a_port_in_use_is_one_line_and_no_code(tmp_path, capsys, host):
    port = free_port()
    proc, _ = started(tmp_path, port)
    try:
        assert main(["web", "--out", str(tmp_path), "--port", str(port), "--host", host]) == 2
        got = capsys.readouterr()
        assert got.out == "" and got.err == (f"error: port {port} on {host} is already in use: stop the other op06d "
                                             "web, or choose another port with --port\n")
        if sys.platform == "win32":  # nor can a program that asks to share the port
            with socket.socket() as s, pytest.raises(OSError):
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind(("127.0.0.1", port))
        assert proc.poll() is None
    finally:
        proc.kill()
        proc.communicate()


@pytest.mark.parametrize("failure, reason", [
    (socket.gaierror(-2, "Name or service not known"), "Name or service not known"),
    (PermissionError(13, "Permission denied"), "Permission denied"),
    (UnicodeError("label empty\nor too long"), "label empty or too long"),
])
def test_an_address_that_cannot_be_used_is_one_line(monkeypatch, capsys, failure, reason):
    def fail(*a, **kw):
        raise failure
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    assert main(["web", "--out", "x", "--host", "bad.example"]) == 2
    got = capsys.readouterr()
    assert got.out == "" and got.err == f"error: cannot listen on bad.example port 8706: {reason}\n"


def test_an_address_of_another_machine_is_one_line_without_the_warning(capsys):
    assert main(["web", "--out", "x", "--host", "192.0.2.1", "--port", str(free_port())]) == 2
    got = capsys.readouterr()
    assert got.out == "" and got.err.startswith("error: cannot listen on 192.0.2.1 port ")
    assert got.err.count("\n") == 1


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX: Ctrl+C to one process, and ports in TIME_WAIT")
def test_a_restart_right_after_ctrl_c_works(tmp_path):
    port = free_port()
    for _ in range(2):
        proc, lines = started(tmp_path, port)
        try:
            # The server closes this connection first, so the port is left in TIME_WAIT.
            assert log_in("127.0.0.1", port, lines[1].removeprefix("access code: ")).status == 303
            proc.send_signal(signal.SIGINT)
            _, err = proc.communicate(timeout=20)
            assert (proc.returncode, err) == (0, "")
        finally:
            proc.kill()


def test_another_address_prints_a_warning(monkeypatch, capsys):
    import uvicorn
    ran = []
    monkeypatch.setattr(uvicorn.Server, "run", lambda self, sockets: ran.append(
        (self.config.proxy_headers, [s.getsockname()[1] for s in sockets], [s.close() for s in sockets])))
    bind, port = socket.socket.bind, free_port()
    # Never really listen on every address from a test.
    monkeypatch.setattr(socket.socket, "bind", lambda s, a: bind(s, ("127.0.0.1", a[1]) if a[0] == "0.0.0.0" else a))
    codes = set()
    for host, warned in (("127.0.0.1", False), ("localhost", False), ("0.0.0.0", True)):
        assert main(["web", "--out", "x", "--host", host, "--port", str(port)]) == 0
        got = capsys.readouterr()
        assert ("not a loopback address" in got.err) is warned, host
        proxy_headers, ports, _ = ran.pop()
        assert proxy_headers is False and set(ports) == {port}
        codes.add(re.search(r"access code: (\S+)", got.out)[1])
    assert len(codes) == 3 and server.is_loopback("127.0.0.2") and server.is_loopback("::1")
    assert server.warning("192.0.2.1") and build_parser().parse_args(["web", "--out", "x"]).port == 8706


def test_without_the_extra_the_command_says_what_to_install(monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "op06d.web.server", None)
    assert main(["web", "--out", "x"]) == 2
    assert "op06d[web]" in capsys.readouterr().err
