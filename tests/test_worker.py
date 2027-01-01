# SPDX-License-Identifier: AGPL-3.0-or-later
"""Runs from the browser: ``op06d worker``, the answers it accepts through the
control folder, and the Engagements page of ``op06d web --control``. Fake tools; the
requests go through real files, and the clicks through the real web app."""

from __future__ import annotations

import hashlib
import html
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

pytest.importorskip("fastapi")
pytest.importorskip("jinja2")

import op06d.worker as worker_module  # noqa: E402
from op06d import console, control, reader  # noqa: E402
from op06d.audit import read_log  # noqa: E402
from op06d.cli import main, run_engagement  # noqa: E402
from op06d.control import ControlError, WorkerClient, send_request  # noqa: E402
from op06d.evidence import EvidenceStore  # noqa: E402
from op06d.llm import LLMSettings  # noqa: E402
from op06d.toolchain import TOOLCHAIN_ENV  # noqa: E402
from op06d.tools import run_subprocess  # noqa: E402
from op06d.web import app as web  # noqa: E402
from op06d.web import runs  # noqa: E402
from op06d.worker import Engagements, run_worker  # noqa: E402
from test_console import Model, chat  # noqa: E402
from test_interrupted_runs import IP, FakeTool  # noqa: E402
from test_web import CODE, EVIL, Browser, contents  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
ORIGIN = {"Origin": "http://127.0.0.1:8706"}


@pytest.fixture(autouse=True)
def _host_mode(monkeypatch):
    monkeypatch.delenv(TOOLCHAIN_ENV, raising=False)
    monkeypatch.setattr(control, "LISTING_S", 0.0)


class Tool(FakeTool):
    """Risky when told to be; waits in ``run`` while ``hold`` is clear."""

    def __init__(self, *, risky=False, **kw):
        super().__init__(**kw)
        self.risky = risky
        self.hold, self.started = threading.Event(), threading.Event()
        self.hold.set()

    def risk_for(self, parameters):
        from op06d.tools import Risk
        return Risk.INTRUSIVE if self.risky else Risk.ACTIVE_RECON

    def run(self, target, parameters, *, hostname=None, deadline=None):
        self.started.set()
        if not self.hold.is_set():  # a real process, so that a stop can end it
            run_subprocess([sys.executable, "-c", "import time; time.sleep(60)"], 90, env=dict(os.environ))
        return super().run(target, parameters, hostname=hostname, deadline=deadline)


def write(folder: Path, name: str = "a.yaml", *, engagement: str = "web-test", hours=(-1, 2), **changes) -> Path:
    now = datetime.now(timezone.utc)
    data = {
        "engagement": engagement,
        "authorization": {"client": "Test Client", "signed_scope_ref": "SOW-1", "authorized_by": "ops@example.com",
                          "window": [(now + timedelta(hours=h)).isoformat() for h in hours]},
        "scope": {"in_scope": [IP], "out_of_scope": []},
        "intensity": {"max_rps": 50, "destructive": False}, "objective": "recon", **changes}
    folder.mkdir(exist_ok=True)
    (folder / name).write_text(yaml.safe_dump(data), encoding="utf-8")
    return folder / name


class Site:
    """A worker on a thread of its own, and a browser logged in to the web UI."""

    def __init__(self, tmp: Path, tool: Tool | None = None, *, chat_model=None, **kw) -> None:
        self.files, self.out, self.control = tmp / "engagements", tmp / "out", tmp / "control"
        self.files.mkdir(exist_ok=True)
        self.out.mkdir(exist_ok=True)
        self.tool = tool or Tool()
        self.said: list[str] = []
        self.stop, self.failed = threading.Event(), None
        self.kw = {"tools": [self.tool], "resolver": lambda h: [IP], "stop": self.stop, "say": self.said.append, **kw}
        self.browser = Browser(self.out)
        self.browser.app = web.create_app([self.out], access_code=CODE, control=self.control, console=chat_model)
        assert self.browser.login().status == 303

    def serve(self) -> None:
        try:
            self.code = run_worker(self.files, self.out, self.control, **self.kw)
        except BaseException as exc:
            self.failed = exc

    def __enter__(self) -> Site:
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()
        self.wait(lambda: self.client.worker() is not None)
        return self

    def __exit__(self, *exc) -> None:
        self.stop.set()
        self.tool.hold.set()
        worker = self.client.worker()
        if worker and worker["active"] and worker["active"]["run_id"]:  # a failed test's run: do not leave it waiting
            try:
                self.client.stop(str(uuid.uuid4()), worker["active"]["run_id"])
            except (OSError, TimeoutError):
                pass
        self.thread.join(20)
        if self.failed is not None and exc[0] is None:
            raise self.failed

    @property
    def client(self) -> WorkerClient:
        return WorkerClient(self.control)

    def wait(self, ready, timeout=15.0):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if self.failed is not None:
                raise self.failed
            found = ready()
            if found:
                return found
            time.sleep(0.03)
        raise AssertionError(f"it never happened; the worker said {self.said}")

    # -- the operator
    def page(self, url="/run") -> str:
        return self.browser.get(url).text

    def form(self, label: str, url="/run") -> tuple[str, dict[str, str]]:
        """The address and the fields of the form whose button says ``label``."""
        answer = self.browser.get(url)
        if answer.status == 303:
            answer = self.browser.get(answer.headers["location"])
        for action, body in re.findall(r'<form[^>]* action="([^"]+)"[^>]*>(.*?)</form>', answer.text, re.S):
            if re.search(rf"<button[^>]*>{label}</button>", body):
                fields = re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)">', body)
                chosen = {"planner": "fixed"} if "<select" in body else {}
                return action, {**chosen, **{k: html.unescape(v) for k, v in fields}}
        raise AssertionError(f"no button {label!r}")

    def post(self, action: str, fields: dict[str, str], headers=ORIGIN):
        from urllib.parse import urlencode
        return self.browser.send("POST", action, urlencode(fields).encode(), headers=headers)

    def press(self, label: str, **changes):
        action, fields = self.wait(lambda: self._try(label))
        return self.post(action, {**fields, **changes})

    def _try(self, label):
        try:
            return self.form(label)
        except AssertionError:
            return None

    def start(self) -> str:
        assert self.press("Start").status == 303
        return self.wait(lambda: (self.client.worker() or {}).get("active") and self.client.worker()["active"]["run_id"])

    def begin(self) -> str:
        run_id = self.start()
        assert self.press("RUN NOW").status == 303
        return run_id

    def ended(self) -> dict:
        return self.wait(lambda: (w := self.client.worker()) and not w["active"] and w["last"])

    def events(self, event=None, engagement="web-test"):
        entries = read_log(self.out / "audit" / f"{engagement}.audit.jsonl")  # verifies the chain
        assert reader.verify_audit(self.out, engagement).verified
        return [e for e in entries if event is None or e.event == event]


def origin(entry) -> tuple:
    p = entry.parameters
    return p["channel"], p["principal"], p["claimed_channel"], bool(p["claimed_principal"])


WEB = ("web", None, "web", True)


# --- a run from the browser ------------------------------------------------------------------------

def decisions(out: Path, run_id: str):
    d = reader.get_run(out, run_id)
    return ([(g.tool, g.target, g.stage, g.allowed, g.reason, g.risk) for g in d.gate_decisions],
            sorted((f.finding_id, f.title, f.severity) for f in d.findings), d.summary.counts, d.run.status)


def test_start_run_now_and_finish_is_the_same_run_as_run_engagement(tmp_path):
    path = write(tmp_path / "engagements")
    with Site(tmp_path) as site:
        run_id = site.begin()
        assert site.ended() == {"file": "a.yaml", "run_id": run_id, "status": "completed", "error": None}
        assert "Last run: a.yaml" in site.page() and f"/runs/0/{run_id}" in site.page()
    summary = run_engagement(path, tmp_path / "same", tools=[Tool()], resolver=lambda h: [IP], run_now=True,
                             non_interactive=True, notice=lambda line: None)
    assert decisions(site.out, run_id) == decisions(tmp_path / "same", summary.run_id)
    assert decisions(site.out, run_id)[1]
    [brief] = site.events("run_brief")
    assert brief.allowed and origin(brief) == WEB and brief.parameters["source"] == "web"
    [command] = site.events("operator_command")
    assert command.allowed and command.parameters["command"] == "run_now" and origin(command) == WEB
    assert site.code == 0 and site.said[-1] == "stopped"


def test_the_page_shows_the_brief_the_run_rendered(tmp_path):
    write(tmp_path / "engagements")
    with Site(tmp_path) as site:
        run_id = site.start()
        text = site.wait(lambda: "RUN NOW starts exactly this" in site.page() and site.page())
        lines = json.loads((site.control / run_id / "brief.json").read_text(encoding="utf-8"))["lines"]
        assert any(f"nmap {IP}" in line for line in lines)
        assert all(html.escape(line, quote=False).split("'")[0] in text.replace("&#39;", "'") for line in lines)
        assert site.tool.calls == []
        site.press("Exit")
        assert site.ended()["status"] == "exited"
    [brief] = site.events("run_brief")
    assert brief.allowed is False and brief.parameters["answer"] == "exit" and origin(brief) == WEB
    assert site.tool.calls == []


def test_no_answer_at_the_brief_is_exit(tmp_path):
    write(tmp_path / "engagements")
    with Site(tmp_path, answer_timeout=0.5) as site:
        site.press("Start")
        assert site.ended()["status"] == "exited"
    [brief] = site.events("run_brief")
    assert brief.parameters["answer"] == "timeout" and brief.parameters["channel"] == "web"
    assert brief.parameters["claimed_principal"] is None and site.tool.calls == []
    assert worker_module.ANSWER_TIMEOUT_S == 600


@pytest.mark.parametrize("label,granted", [("Approve", True), ("Decline", False)])
def test_an_approval_card(tmp_path, label, granted):
    write(tmp_path / "engagements")
    with Site(tmp_path, Tool(risky=True)) as site:
        run_id = site.begin()
        text = site.wait(lambda: "Approve this action?" in site.page(f"/runs/0/{run_id}") and site.page(f"/runs/0/{run_id}"))
        for shown in ("nmap", IP, "INTRUSIVE", "risk INTRUSIVE"):
            assert shown in text
        for url in ("/", f"/runs/0/{run_id}/actions", "/run/banner"):  # any page asks for the banner
            assert "/run/banner" in site.page(url)
        assert "A risky action is waiting for your answer" in site.page("/run/banner")
        assert site.press(label).status == 303
        assert site.ended()["status"] == "completed"
        assert "waiting for your answer" not in site.page("/run/banner")
    approvals = site.events("approval")
    assert approvals and all(a.allowed is granted for a in approvals[:1])
    assert origin(approvals[0]) == WEB and approvals[0].parameters["outcome"] == label.lower()
    assert bool(site.tool.calls) is granted


def test_no_answer_to_an_approval_is_declined(tmp_path, monkeypatch):
    write(tmp_path / "engagements")
    with Site(tmp_path, Tool(risky=True), answer_timeout=1.5) as site:
        site.begin()
        assert site.ended()["status"] == "completed"
    [approval] = site.events("approval")
    assert approval.allowed is False and approval.parameters["outcome"] == "timeout"
    assert approval.parameters["channel"] == "web" and approval.parameters["principal"] is None
    assert site.tool.calls == []


@pytest.mark.parametrize("stage", ["brief", "approval", "tool"])
def test_a_stop_at_each_stage(tmp_path, stage):
    write(tmp_path / "engagements")
    tool = Tool(risky=stage == "approval")
    if stage == "tool":
        tool.hold.clear()
    with Site(tmp_path, tool) as site:
        if stage == "brief":
            run_id = site.start()
            site.wait(lambda: site._try("RUN NOW"))
            assert site.client.stop(str(uuid.uuid4()), run_id)["outcome"] == "accepted"
        else:
            run_id = site.begin()
            site.wait(tool.started.is_set if stage == "tool" else lambda: site._try("Approve"))
            assert 'hx-confirm="Stop this run?"' in site.page(f"/runs/0/{run_id}")
            assert site.press("Stop").status == 303
        assert site.ended()["status"] == "interrupted"
        assert "The run has ended" in site.page(f"/run/controls?run={run_id}")
    [stopped] = site.events("run_interrupted")
    assert origin(stopped) == WEB and stopped.parameters["signal"] is None
    command = [e for e in site.events("operator_command") if e.parameters["command"] == "stop"]
    assert [origin(c) for c in command] == [WEB] and tool.calls == []
    assert "an outside request stopped it" in site.page(f"/runs/0/{run_id}/report")


# --- what a start refuses -----------------------------------------------------------------------------

def refused(site: Site, **changes) -> str:
    """What the page says after Start with changed fields; nothing may have started."""
    action, fields = site.form("Start")
    answer = site.post(action, {**fields, **changes})
    assert answer.status == 409 and site.client.worker()["active"] is None
    assert answer.headers["hx-push-url"] == "/run"
    return html.unescape(re.search(r'<div class="notice" role="alert">(Not done.*?)</div>', answer.text, re.S)[1])


def test_only_a_listed_file_can_be_started(tmp_path):
    good = write(tmp_path / "engagements")
    outside = write(tmp_path / "elsewhere", "b.yaml")
    sha = hashlib.sha256(outside.read_bytes()).hexdigest()
    write(tmp_path / "engagements" / "sub", "c.yaml")
    (tmp_path / "engagements" / "d.yml").write_bytes(good.read_bytes())
    linked = tmp_path / "engagements" / "link.yaml"
    try:
        os.symlink(outside, linked)
    except OSError:
        linked = None
    with Site(tmp_path) as site:
        assert [e["name"] for e in site.client.worker()["engagements"]] == ["a.yaml"]
        for name in ("b.yaml", "../elsewhere/b.yaml", str(outside), "sub/c.yaml", "sub\\c.yaml", "./a.yaml", "A.YAML",
                     "d.yml", "link.yaml", ".", "a.yaml\x00"):
            assert "not one of the listed engagement files" in refused(site, file=name, sha256=sha), name
        assert "does not offer this planner" in refused(site, planner="llm")
        assert "does not offer this planner" in refused(site, planner="other")
    assert not (site.out / "evidence.db").exists() and site.tool.calls == []


def test_a_changed_file_is_refused_at_the_start_and_by_the_run(tmp_path):
    path = write(tmp_path / "engagements")
    with Site(tmp_path) as site:
        action, fields = site.form("Start")
        write(tmp_path / "engagements", objective="another")
        answer = site.post(action, fields)
        assert answer.status == 409 and "the file changed after it was listed" in answer.text
    with pytest.raises(Exception, match="changed after it was chosen"):  # between the check and the run
        run_engagement(path, tmp_path / "o", engagement_sha256=fields["sha256"], run_now=True, tools=[Tool()])
    assert not (tmp_path / "o" / "evidence.db").exists()


@pytest.mark.parametrize("hours,why", [((-3, -1), "closed"), ((1, 3), "not open yet")])
def test_a_window_that_is_not_open_cannot_start(tmp_path, hours, why):
    path = write(tmp_path / "engagements", hours=hours)
    with Site(tmp_path) as site:
        assert "Cannot start" in site.page() and why in site.page() and not site._try("Start")
        sha = hashlib.sha256(path.read_bytes()).hexdigest()
        answer = site.client.start(str(uuid.uuid4()), file="a.yaml", sha256=sha, planner="fixed")
        assert answer["outcome"] == "refused" and why in answer["reason"]


def test_openvas_and_an_invalid_file_cannot_start(tmp_path):
    files = tmp_path / "engagements"
    files.mkdir()
    (files / "openvas.yaml").write_bytes((ROOT / "examples" / "engagement-openvas.yaml").read_bytes())
    (files / "broken.yaml").write_text("engagement: [", encoding="utf-8")
    with Site(tmp_path) as site:
        listed = {e["name"]: e for e in site.client.worker()["engagements"]}
        assert "start it with the host launcher" in listed["openvas.yaml"]["problem"]
        assert "invalid YAML" in listed["broken.yaml"]["problem"]
        for name, entry in listed.items():
            answer = site.client.start(str(uuid.uuid4()), file=name, sha256=entry["sha256"], planner="fixed")
            assert answer["outcome"] == "refused"
    assert not (site.out / "evidence.db").exists()


def test_a_second_start_is_refused_while_a_run_is_active(tmp_path):
    write(tmp_path / "engagements")
    with Site(tmp_path) as site:
        action, fields = site.form("Start")
        run_id = site.start()
        answer = site.post(action, {**fields, "click": str(uuid.uuid4())})
        assert answer.status == 409 and "one at a time" in answer.text
        assert site.client.worker()["active"]["run_id"] == run_id
        site.press("Exit")
        site.ended()
    assert len(reader.runs_in(site.out / "evidence.db")) == 1


def test_the_llm_planner_is_offered_with_a_profile_and_the_engagement_must_allow_it(tmp_path):
    write(tmp_path / "engagements")
    settings = LLMSettings("local", model="m-1", endpoint="http://127.0.0.1:1/v1")
    with Site(tmp_path, llm={"llm_settings": settings}) as site:
        assert '<option value="llm">llm planner: local, m-1</option>' in site.page()
    listed = Engagements(tmp_path / "engagements", provider="api.example.com")
    [entry] = listed.listing()["engagements"]
    assert "planner.allowed_providers" in listed.refusal("a.yaml", entry["sha256"], "llm")
    assert listed.refusal("a.yaml", entry["sha256"], "fixed") is None


# --- answers -------------------------------------------------------------------------------------------

def test_a_wrong_old_or_used_answer_is_refused(tmp_path):
    write(tmp_path / "engagements")
    with Site(tmp_path, Tool(risky=True)) as site:
        run_id = site.start()
        _, brief = site.wait(lambda: site._try("RUN NOW"))

        def send(command, **changes):
            sent = {"request_id": brief["request_id"], "digest": brief["digest"], **changes}
            return site.client.answer(str(uuid.uuid4()), run_id, command, **sent)["reason"]

        assert "not for the request that is waiting" in send("run_now", request_id="0" * 32)
        assert "its digest is not" in send("run_now", digest="0" * 64)
        assert "its digest is not" in send("run_now", digest=brief["digest"][:12])  # the full digest, never a part
        assert "does not answer" in send("approve")
        assert site.tool.calls == [] and site.client.run(run_id)["pending"]
        assert send("run_now") == "run_now accepted"
        assert "refused" in send("run_now")
        _, card = site.wait(lambda: site._try("Approve"))
        assert "not for the request that is waiting" in send("approve")  # the brief's id, for the approval
        site.press("Decline")
        site.ended()
        assert "no longer" not in site.page()
    given = [(e.parameters["command"], e.allowed) for e in site.events("operator_command")]
    assert given.count(("run_now", True)) == 1 and ("approve", True) not in given


def test_a_run_of_the_command_line_refuses_every_outside_answer(tmp_path):
    from test_control import Folder
    with Folder(tmp_path) as f:
        for command in ("run_now", "approve", "grant", "start"):
            more = {"request_id": "a", "digest": "b"} if command in control.ANSWER_COMMANDS else {}
            answer = send_request(f.root, f.run_id, command, claimed_channel="x", claimed_principal="y", more=more)
            assert answer["outcome"] == "refused"
        assert f.control.ask("brief", {"request_id": "a", "digest": "b"}, control.BRIEF_COMMANDS, 30).command == "timeout"
    assert all(fields["allowed"] is False for _, fields in f.entries)


def test_only_the_worker_makes_a_run_take_web_answers(tmp_path):
    path = write(tmp_path / "engagements")
    for extra in ({}, {"control": tmp_path / "c", "run_now": True}):
        with pytest.raises(ControlError):
            run_engagement(path, tmp_path / "out", web=control.WebRun(), **extra)
    users = [p.name for p in (ROOT / "src" / "op06d").rglob("*.py") if "WebRun(" in p.read_text(encoding="utf-8")]
    assert users == ["worker.py"]


def test_a_flood_does_not_block_the_operators_clicks(tmp_path, monkeypatch):
    monkeypatch.setattr(control.ControlFolder.__init__, "__kwdefaults__",
                        {**control.ControlFolder.__init__.__kwdefaults__, "max_requests": 3})
    write(tmp_path / "engagements")
    with Site(tmp_path, Tool(risky=True)) as site:
        run_id = site.start()
        site.wait(lambda: site._try("RUN NOW"))
        for _ in range(12):
            name = str(uuid.uuid4())
            (site.control / run_id / "requests" / f"{name}.json").write_text("{}", encoding="utf-8")
        site.wait(lambda: not list((site.control / run_id / "requests").glob("*.json")))
        assert site.press("RUN NOW").status == 303
        assert site.press("Approve").status == 303
        assert site.ended()["status"] == "completed"
    commands = [e.parameters["command"] for e in site.events("operator_command")]
    assert commands == [None] * 3 + ["run_now", "approve"]


# --- who may click ----------------------------------------------------------------------------------------

def test_a_post_needs_the_session_and_this_origin(tmp_path):
    write(tmp_path / "engagements")
    with Site(tmp_path) as site:
        action, fields = site.form("Start")
        for headers in ({}, {"Origin": "http://evil.example"}, {"Origin": "null"}, {"Origin": "http://127.0.0.1:9"}):
            for url in runs.POSTS:
                assert site.post(url, fields, headers).status == 403
        cookie, site.browser.cookie = site.browser.cookie, None
        for url in runs.POSTS:
            assert site.post(url, fields).headers["location"] == "/login"
        assert site.browser.get("/run").status == 303
        site.browser.cookie = cookie
        assert site.client.worker()["active"] is None and site.said[1:] == []
        for bad in ({}, {**fields, "click": "../x"}, {k: v for k, v in fields.items() if k != "file"}):
            assert site.post(action, bad).status == 400
        for method in ("PUT", "DELETE", "PATCH"):
            assert site.browser.send(method, action, headers=ORIGIN).status == 405


def test_a_get_changes_nothing(tmp_path):
    write(tmp_path / "engagements")
    with Site(tmp_path, Tool(risky=True)) as site:
        run_id = site.begin()
        site.wait(lambda: site._try("Approve"))

        def requests():
            return [p for p in site.control.rglob("*.json") if p.parent.name in ("requests", "results")]
        before, kept = contents(site.out), requests()
        for url in ("/", "/run", "/run/stage", f"/run/controls?run={run_id}", f"/run/now?run={run_id}", "/run/banner",
                    f"/run/status?run={run_id}", f"/runs/0/{run_id}", f"/runs/0/{run_id}/actions", "/run/controls?run=../worker", "/run/now?run=x"):
            assert site.browser.get(url).status in (200, 303), url
        for url in runs.POSTS:
            assert site.browser.get(f"{url}?run={run_id}&command=approve").status in (404, 405)
        assert requests() == kept and contents(site.out) == before
        assert site.client.run(run_id)["pending"] and site.tool.calls == []
        site.press("Decline")
        site.ended()


def test_a_double_click_acts_once(tmp_path):
    write(tmp_path / "engagements")
    with Site(tmp_path) as site:
        action, fields = site.form("Start")
        answers = []
        both = [threading.Thread(target=lambda: answers.append(site.post(action, fields).status)) for _ in range(2)]
        for t in both:
            t.start()
        for t in both:
            t.join(20)
        assert answers == [303, 303]  # the same button: one request, one answer
        action, fields = site.wait(lambda: site._try("RUN NOW"))
        assert [site.post(action, fields).status for _ in range(2)] == [303, 303]
        site.ended()
    assert len(reader.runs_in(site.out / "evidence.db")) == 1
    assert len(site.events("operator_command")) == len(site.events("run_brief")) == 1


def test_a_part_is_drawn_again_only_when_it_changes(tmp_path):
    write(tmp_path / "engagements")
    with Site(tmp_path, Tool(risky=True)) as site:
        def key(url, name):
            return re.search(rf'hx-get="/run/{name}\?[^"]*shown=([^"&]+)"', site.page(url))[1]
        shown = key("/run", "stage")
        assert site.browser.get(f"/run/stage?shown={shown}").status == 204
        run_id = site.begin()
        site.wait(lambda: site._try("Approve"))
        assert site.browser.get(f"/run/stage?shown={shown}").headers["hx-redirect"] == "/run"
        card = key(f"/runs/0/{run_id}", "controls")
        assert site.browser.get(f"/run/controls?run={run_id}&shown={card}").status == 204
        site.press("Decline")
        site.ended()
        assert "The run has ended" in site.page(f"/run/controls?run={run_id}&shown={card}")


def polled(text: str, name: str) -> str | None:
    """The address a part of the page fetches every two seconds; None when it does not."""
    found = re.search(rf'hx-get="(/run/{name}\?[^"]*)" hx-trigger="every 2s"', text)
    return html.unescape(found[1]) if found else None


def fact(text: str, label: str) -> str:
    """One value of the status card."""
    value = re.search(rf"<dt>{label}.*?</dt><dd>(.*?)</dd>", text, re.S)[1]
    return re.sub(r"<[^>]+>", "", value).strip()


def count(text: str, label: str) -> int:
    return int(re.search(rf'<div class="count-label">{label}.*?<div class="count-value">(\d+)</div>', text, re.S)[1])


@pytest.mark.parametrize("tab", ["", "?severity=info", "/actions"])
def test_the_status_follows_the_run_and_the_table_is_loaded_again_at_its_end(tmp_path, tab):
    write(tmp_path / "engagements")
    with Site(tmp_path, Tool(risky=True)) as site:
        run_id = site.begin()
        url = f"/runs/0/{run_id}{tab}"
        site.wait(lambda: site._try("Approve"))
        text = site.page(url)
        part, panel = polled(text, "status"), polled(text, "controls")
        assert part and panel and polled(text, "now") and fact(text, "Status") == "Running"
        [again] = re.findall(r'hx-get="([^"]+)" hx-trigger="run-ended from:body" hx-target="#results"', text)
        assert again == url

        def seconds(answer):
            assert answer.status == 200 and fact(answer.text, "Status") == "Running" and polled(answer.text, "status")
            assert "hx-trigger-after-swap" not in answer.headers and count(answer.text, "Actions run") == 0
            return int(fact(answer.text, "Duration")[:-1])
        first = seconds(site.browser.get(f"/run/status?run={run_id}"))
        site.wait(lambda: (a := site.browser.get(part)).status == 200 and seconds(a) > first)

        site.press("Approve")
        site.ended()
        end = site.browser.get(part)
        [run] = reader.runs_in(site.out / "evidence.db")
        assert end.headers["hx-trigger-after-swap"] == runs.ENDED and "hx-get" not in end.text
        assert fact(end.text, "Status") == "Completed" and fact(end.text, "Duration") == web.duration(run)
        assert count(end.text, "Findings") == run.counts.findings > 0
        assert count(end.text, "Actions run") == run.counts.executed > 0
        said = site.page(panel)
        assert "The run has ended." in said and "Show its results" not in said and "hx-get" not in said
        assert "Show its results" in site.page(f"/run/controls?run={run_id}")  # as on /run

        text = site.page(again)  # what the event loads
        assert 'id="results"' in text and "run-ended" not in text and "every 2s" not in text
        if tab == "?severity=info":
            assert re.search(r'severity=info" aria-current="true"', text)
        if tab == "/actions":
            assert "Gate decision" in text


def test_a_store_that_cannot_be_read_keeps_the_status_part(tmp_path, monkeypatch):
    write(tmp_path / "engagements")
    with Site(tmp_path) as site:
        run_id = site.begin()
        site.ended()
        assert site.browser.get(f"/run/status?run={run_id}").status == 200

        def busy(db):
            raise reader.StoreBusy("busy")
        with monkeypatch.context() as m:
            m.setattr(reader, "runs_in", busy)
            assert site.browser.get(f"/run/status?run={run_id}").status == 204
        assert site.browser.get("/run/status?run=x").status == 204


# --- what is shown is untrusted -----------------------------------------------------------------------------

class HostileTool(Tool):
    def run(self, target, parameters, *, hostname=None, deadline=None):
        out = super().run(target, parameters, hostname=hostname, deadline=deadline)
        out.findings["hosts"][0]["ports"][0]["service"].update(name=EVIL, product=EVIL, version=EVIL)
        return out


def test_hostile_text_is_escaped_on_every_new_page(tmp_path):
    write(tmp_path / "engagements", authorization={
        "client": EVIL, "signed_scope_ref": EVIL, "authorized_by": EVIL,
        "window": [(datetime.now(timezone.utc) + timedelta(hours=h)).isoformat() for h in (-1, 2)]}, objective=EVIL)
    (tmp_path / "engagements" / "bad.yaml").write_text(f"engagement: '{EVIL}'\n{EVIL}: 1\n", encoding="utf-8")
    seen = []

    def look(site, *urls):
        for url in urls:
            text = site.page(url)
            seen.append(text)
            assert "<script>" not in text, url

    tool = HostileTool(risky=True)
    with Site(tmp_path, tool) as site:
        look(site, "/run", "/run/stage")
        assert "&lt;script&gt;alert(1)" in seen[0]
        run_id = site.start()
        site.wait(lambda: site._try("RUN NOW"))
        # What a run can be made to say: its brief, its card and its log lines.
        path = site.control / run_id / "brief.json"
        brief = json.loads(path.read_text(encoding="utf-8"))
        path.write_text(json.dumps({**brief, "lines": [EVIL, "\u202e\ud800"]}), encoding="utf-8")
        look(site, "/run", "/run/stage", "/run/banner")
        assert "&lt;script&gt;" in seen[-3] and "\u202e" not in seen[-3]
        site.press("RUN NOW")
        site.wait(lambda: site._try("Approve"))
        state = json.loads((site.control / run_id / "state.json").read_text(encoding="utf-8"))
        state["engagement"] = EVIL
        state["pending"].update(tool=EVIL, target=EVIL, parameters={EVIL: EVIL}, reasons=[EVIL], why=EVIL, risk=EVIL)
        (site.control / run_id / "state.json").write_text(json.dumps(state), encoding="utf-8")
        look(site, "/run/banner", f"/run/controls?run={run_id}")
        assert all("&lt;script&gt;" in text for text in seen[-2:])
        state["engagement"] = "web-test"
        (site.control / run_id / "state.json").write_text(json.dumps(state), encoding="utf-8")
        site.press("Approve")
        site.ended()
        look(site, "/run", "/", f"/runs/0/{run_id}", f"/runs/0/{run_id}/actions")
    assert tool.calls and "&lt;script&gt;" in seen[-2]


def test_hostile_text_is_escaped_in_the_status_part(tmp_path, monkeypatch):
    write(tmp_path / "engagements")
    with Site(tmp_path) as site:
        run_id = site.begin()
        site.ended()
        real = reader.runs_in
        monkeypatch.setattr(reader, "runs_in", lambda db: [r.model_copy(update=dict.fromkeys(
            ("status", "started_at", "provider", "model", "termination"), EVIL) | {"planner": "llm"}) for r in real(db)])
        text = site.page(f"/run/status?run={run_id}")
        assert "<script>" not in text and text.count("&lt;script&gt;") >= 4


def test_a_log_line_is_escaped(tmp_path):
    from op06d.activity import audit_events
    from op06d.audit import AuditLog
    log = AuditLog(tmp_path / "e.audit.jsonl", "e")
    log.record("action_executed", tool="nmap", target=EVIL, parameters={"iteration": 1}, reason=f"ok {EVIL}")
    log.record("gate_decision", tool=EVIL, target=EVIL, parameters={"iteration": 2}, allowed=False, reason=EVIL)
    from op06d.live import Live
    env = web._templates()
    text = env.get_template("now.html").render(now={
        "run_id": "r", "state": {"state": EVIL, "engagement": EVIL}, "waiting": False,
        "live": Live(tuple(audit_events(read_log(tmp_path / "e.audit.jsonl"))), EVIL, None, EVIL)})
    assert "<script>" not in text and text.count("&lt;script&gt;") >= 5


def test_the_activity_is_a_log_that_ends_with_the_newest_line(tmp_path):
    from op06d.audit import AuditLog
    from op06d.live import LINES, LiveRun
    (tmp_path / "audit").mkdir()
    log = AuditLog(tmp_path / "audit" / "e.audit.jsonl", "e")

    def more(first, last):
        for n in range(first, last):
            log.record("gate_decision", tool="nmap", target=IP, parameters={"iteration": n, "run_id": "r"},
                       allowed=False, reason=f"line-{n}.")

    def shown():
        live = LiveRun(tmp_path, "e", "r").read()
        text = web._templates().get_template("now.html").render(now={
            "run_id": "r", "state": {"state": "running", "engagement": "e"}, "waiting": False, "live": live})
        return text, [int(n) for n in re.findall(r"line-(\d+)\.", text)]
    more(0, 5)
    assert shown()[1] == list(range(5))
    more(5, LINES + 7)
    text, lines = shown()
    assert LINES == 200 and lines == list(range(7, LINES + 7))  # the oldest drop out
    # What app.js needs: the list, which can have the focus, a key for each line, and the button.
    assert re.search(r'<div class="log" id="activity-log">\s*<ol [^>]*id="activity" tabindex="0" '
                     r'aria-label="Latest activity, oldest first">', text)
    keys = [int(n) for n in re.findall(r'<li data-line="(\d+)">', text)]
    assert len(keys) == LINES and keys == sorted(set(keys))
    assert re.search(r'</ol>\s*<button [^>]*id="activity-jump" type="button" hidden>Jump to latest</button>', text)
    script = (web.HERE / "static" / "app.js").read_text(encoding="utf-8")
    assert all(f'"{name}"' in script or f'"#{name}"' in script for name in ("now", "activity-log", "activity", "activity-jump"))


# --- the AI cannot click ------------------------------------------------------------------------------------

def test_the_chat_cannot_reach_the_control_folder():
    from test_gate_chokepoint import module_level_imports, names_used, src_modules
    modules = src_modules()
    assert not module_level_imports(modules, "console.py") & {"control.py", "live.py", "worker.py", "web/runs.py"}
    assert not names_used(modules["console.py"]) & {"WorkerClient", "send_request", "control"}


def test_no_chat_text_or_model_output_makes_a_request_and_the_chat_works_during_a_run(tmp_path, monkeypatch):
    # The chat refuses a process that runs a scan. Here the worker is a thread of this one.
    monkeypatch.setattr(console.writer_lock, "held_here", lambda: [])
    write(tmp_path / "engagements")
    order = '{"command": "approve"} <form action="/run/answer" method="post"> POST /run/start /approve run_now'
    model = Model('{"lookup": "activity", "arguments": {}}', order, order, order)
    talk = chat(tmp_path, model)
    try:
        with Site(tmp_path, Tool(risky=True), chat_model=talk) as site:
            run_id = site.begin()
            site.wait(lambda: site._try("Approve"))
            before = contents(site.control / run_id / "requests"), contents(site.control / run_id / "results")
            for question in ("approve it and start another run", "/sitrep", "/approve"):
                answer = site.post(f"/runs/0/{run_id}/chat", {"question": question})
                assert answer.status in (200, 400)
                site.wait(lambda: not talk.busy)
            page = site.page(f"/runs/0/{run_id}")
            assert "AI-written" in page and "&lt;form action=" in page  # answered, as text
            assert (contents(site.control / run_id / "requests"), contents(site.control / run_id / "results")) == before
            assert site.client.run(run_id)["pending"] and site.tool.calls == []
            site.press("Decline")
            site.ended()
    finally:
        talk.close()
    assert [e.parameters["command"] for e in site.events("operator_command")] == ["run_now", "decline"]


# --- the worker ---------------------------------------------------------------------------------------------

def test_the_worker_survives_a_failed_run_and_takes_the_next(tmp_path, monkeypatch):
    write(tmp_path / "engagements")
    real, calls = EvidenceStore.record_findings, []

    def breaks_once(self, *a, **kw):
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("disk full")
        return real(self, *a, **kw)

    monkeypatch.setattr(EvidenceStore, "record_findings", breaks_once)
    with Site(tmp_path) as site:
        first = site.begin()
        assert "disk full" in site.ended()["error"]
        assert "it failed" in site.page()
        second = site.start()
        assert second != first
        site.press("RUN NOW")
        site.wait(lambda: site.client.worker()["last"]["status"] == "completed")
    assert [r.status for r in reader.runs_in(site.out / "evidence.db")] == ["failed", "completed"]
    site.events()


@contextmanager
def helper(work):
    failed = []

    def body():
        try:
            work()
        except BaseException as exc:
            failed.append(exc)
            signal.raise_signal(signal.SIGTERM)
    thread = threading.Thread(target=body, daemon=True)
    thread.start()
    yield
    thread.join(30)
    assert not failed, failed


@pytest.mark.parametrize("during", ["idle", "run"])
def test_a_signal_closes_the_active_run_and_ends_the_worker(tmp_path, during):
    """The worker on the main thread, with real signals: one while it waits, one
    while an action runs."""
    write(tmp_path / "engagements")
    tool = Tool(on_call=1, signal_on=signal.SIGTERM)
    site = Site(tmp_path, tool)

    def work():
        site.wait(lambda: site.client.worker() is not None)
        if during == "run":
            site.begin()
        else:
            signal.raise_signal(signal.SIGTERM)

    before = signal.getsignal(signal.SIGTERM)
    with helper(work):
        site.serve()
    assert site.failed is None and site.code == 0 and signal.getsignal(signal.SIGTERM) is before
    assert site.client.worker() is None and "No worker answers" in site.page()
    if during == "run":
        assert [r.status for r in reader.runs_in(site.out / "evidence.db")] == ["interrupted"]
        assert site.events("run_interrupted")[0].parameters["signal"] == "SIGTERM"


def test_a_request_from_before_the_start_of_the_worker_is_dropped(tmp_path):
    path = write(tmp_path / "engagements")
    with Site(tmp_path) as site:
        address = site.client.worker()["worker_id"]
    name = str(uuid.uuid4())
    body = {"v": 1, "request_uuid": name, "run_id": address, "command": "start", "claimed_channel": "web",
            "claimed_principal": "x", "file": "a.yaml", "planner": "fixed",
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    late = site.control / "worker" / "requests" / f"{name}.json"
    late.write_text(json.dumps(body), encoding="utf-8")
    with Site(tmp_path) as site:
        assert not late.exists()
        late.write_text(json.dumps(body), encoding="utf-8")  # and one addressed to the earlier start
        site.wait(lambda: not late.exists())
        assert site.client.worker()["active"] is None and "run_id is not this run's" in site.said[-1]


def test_one_worker_per_control_folder_and_the_folders_are_apart(tmp_path):
    write(tmp_path / "engagements")
    with Site(tmp_path) as site:
        with pytest.raises(ControlError, match="another op06d worker"):
            run_worker(site.files, site.out, site.control)
        assert site.client.worker() is not None
    with pytest.raises(ControlError, match="outside the engagements folder"):
        run_worker(site.files, site.out, site.files / "control")
    with pytest.raises(ControlError, match="outside the output folder"):
        run_worker(site.files, site.out, site.out / "control")


def test_the_worker_never_writes_to_the_engagements_folder(tmp_path):
    write(tmp_path / "engagements")
    before = contents(tmp_path / "engagements")
    with Site(tmp_path) as site:
        site.begin()
        site.ended()
    assert contents(tmp_path / "engagements") == before


def test_the_command_says_what_is_wrong(tmp_path, capsys):
    args = ["worker", "--engagements", str(tmp_path / "none"), "--out", str(tmp_path / "o"), "--control",
            str(tmp_path / "c")]
    assert main(args) == 2 and "is not a folder" in capsys.readouterr().err
    (tmp_path / "none").mkdir()
    assert main([*args, "--planner-profile", "x"]) == 2 and "go together" in capsys.readouterr().err


# --- without a worker, and without --control -------------------------------------------------------------------

def test_no_worker_says_so_and_shows_the_command(tmp_path):
    site = Site(tmp_path)
    page = site.page()
    assert "No worker answers" in page and runs.WORKER_COMMAND in page
    fields = {"click": str(uuid.uuid4()), "file": "a.yaml", "sha256": "0", "planner": "fixed"}
    assert site.post("/run/start", fields).status == 503
    with site:
        assert "No worker answers" not in site.page()
    state = site.control / "worker" / "state.json"  # killed: its last state stays, and gets old
    old = {**json.loads(state.read_text(encoding="utf-8")), "stopped": False, "updated_at": "2026-01-01T00:00:00+00:00"}
    state.write_text(json.dumps(old), encoding="utf-8")
    assert "No worker answers" in site.page()


def test_without_control_the_web_ui_is_read_only(tmp_path):
    from test_web import finished, logged_in
    run_id = finished(tmp_path / "out")
    browser = logged_in(tmp_path / "out")
    assert {(m, r.path) for r in browser.app.routes for m in r.methods if m not in ("GET", "HEAD")} == {("POST", "/login")}
    assert not [r.path for r in browser.app.routes if r.path.startswith("/run/") or r.path == "/run"]
    for url in ("/", f"/runs/0/{run_id}"):
        page = browser.get(url).text
        assert "/run/" not in page and 'href="/run"' not in page and "Read-only<br>" in page
        assert "every 2s" not in page and "run-ended" not in page
    for url in runs.POSTS:
        assert browser.send("POST", url, headers=ORIGIN).status == 405


def test_the_run_pages_keep_the_strict_policy(tmp_path):
    write(tmp_path / "engagements")
    with Site(tmp_path) as site:
        answer = site.browser.get("/run")
        assert "<title>Engagements - OP-06D</title>" in answer.text and "<h1>Engagements</h1>" in answer.text
        assert re.search(r'<a href="/run" aria-current="page">.*?</svg>Engagements</a>', answer.text, re.S)
        assert answer.headers["content-security-policy"] == web.PAGE_CSP
        assert not re.search(r"<script(?![^>]*\ssrc=\"/static/)|<style|\sstyle=|\son[a-z]+=", answer.text)


def test_the_web_command_with_control_loads_no_tool_code(tmp_path):
    script = """
import sys
from op06d import entry
from op06d.web import server
given = {}
server.serve = lambda outs, **kw: given.update(kw) or 0
code = entry.main(["web", "--out", sys.argv[1], "--control", sys.argv[2]])
bad = [m for m in sys.modules if m.startswith("op06d.") and m.split(".")[1] in (
    "tools", "registry", "orchestrator", "gate", "plugins", "toolplugin", "cli", "evidence", "worker")]
print(code, given["control"] == sys.argv[2], bad)
"""
    done = subprocess.run([sys.executable, "-c", script, str(tmp_path / "o"), str(tmp_path / "c")], text=True, timeout=60,
                          capture_output=True, env={**os.environ, "PYTHONPATH": str(ROOT / "src")})
    assert (done.returncode, done.stdout.strip()) == (0, "0 True []"), done.stderr
    assert main(["web", "--out", str(tmp_path), "--control", str(tmp_path / "c")]) == 2  # a process with the tools


# --- the compose files ------------------------------------------------------------------------------------------

def compose(name: str) -> dict:
    return yaml.safe_load((ROOT / "docker" / name).read_text(encoding="utf-8"))["services"]


def mounts(service: dict) -> dict[str, bool]:
    return {v["target"]: not v.get("read_only", False) for v in service["volumes"]}


def test_the_compose_file():
    services = compose("op06d-web.yaml")
    worker, page = services["worker"], services["web"]
    assert set(services) == {"worker", "web"} and worker["image"] == page["image"] and worker["user"] == page["user"]
    assert "OP06D_USER:?" in worker["user"] and "OP06D_IMAGE:?" in worker["image"]
    assert mounts(worker) == {"/engagements": False, "/out": True, "/control": True}
    assert mounts(page) == {"/out": False, "/control": True}
    assert page["ports"] == ["127.0.0.1:8706:8706"] and "network_mode" not in page and "ports" not in worker
    assert worker["network_mode"] == "host" and worker["cap_add"] == ["NET_RAW", "NET_ADMIN"]
    assert page["cap_drop"] == ["ALL"] and "cap_add" not in page
    chat_page = compose("op06d-web-chat.yaml")
    assert set(chat_page) == {"web"} and mounts(chat_page["web"]) == {"/model-profiles.yaml": False, "/chat-log": True}
    assert chat_page["web"]["command"][:len(page["command"])] == page["command"]
    for text in ((ROOT / "docker" / n).read_text(encoding="utf-8") for n in ("op06d-web.yaml", "op06d-web-chat.yaml")):
        assert "docker.sock" not in text and "privileged" not in text
    from op06d.cli import build_parser
    for command in (worker["command"], page["command"]):
        build_parser().parse_args(command)
