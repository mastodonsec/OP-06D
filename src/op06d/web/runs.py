# OP-06D — AI-driven security validation
# Copyright (c) 2026 Thomas Pavan / Mastodon Security
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The Engagements page: start, answer, follow and stop a run of ``op06d worker``.

There only with ``op06d web --control``. This process starts nothing itself: each
button leaves one request in the control folder (``op06d.control.WorkerClient``),
and the worker or its run decides. Every button is a POST (``POSTS``) that
``Guard`` lets through only with the session and this server's own Origin; a GET
only reads. Each button carries a uuid of its own, so a double click is one request.

The parts of a page that change are fetched again every two seconds. A part with a
button in it is replaced only when what it asks changes (its ``shown`` key). The
status part says once that the run has ended (``ENDED``), and the page then loads its
table again.
"""

from __future__ import annotations

import hashlib
import json
import threading
import uuid
from collections import deque
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Sequence
from urllib.parse import quote

from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from op06d import reader
from op06d.control import (
    ACCEPTED, ANSWER_COMMANDS, STATE_BRIEF, STATE_CLOSED, STATE_STOPPING, STATE_WAITING, WorkerClient,
)
from op06d.live import Live, LiveRun

START, ANSWER, STOP = "/run/start", "/run/answer", "/run/stop"
POSTS = frozenset({START, ANSWER, STOP})
FORM_BYTES = 8 * 1024
WORKER_COMMAND = "op06d worker --engagements engagements --out out --control control"
ENDED = "run-ended"  # the browser event that loads the results again
_KEPT = 64  # answered requests and followed runs remembered

# What the page shows of the worker and its run.
NO_WORKER, IDLE, WAIT, BRIEF, ACTIVE = "no_worker", "idle", "wait", "brief", "active"


@dataclass(frozen=True)
class Look:
    """The worker and its active run at one moment."""
    phase: str
    worker: dict[str, Any] | None = None
    run_id: str | None = None
    state: dict[str, Any] | None = None
    brief: dict[str, Any] | None = None

    @property
    def pending(self) -> dict[str, Any] | None:
        return self.state["pending"] if self.state is not None else None

    @property
    def asks(self) -> bool:
        return self.pending is not None


def known_active(run: reader.RunSummary, active: str | None) -> reader.RunSummary:
    """The run as the worker knows it: in a container the lock alone cannot tell."""
    return run.model_copy(update={"active": reader.ACTIVE}) if run.active and run.run_id == active else run


class RunPages:
    def __init__(self, client: WorkerClient, folders: Sequence[str], page: Callable[..., HTMLResponse],
                 form: Callable[[Request, int], Awaitable[dict[str, list[str]] | None]],
                 duration: Callable[[reader.RunSummary], str]) -> None:
        self._client, self._folders, self._page, self._form = client, folders, page, form
        self._duration = duration
        self._lock = threading.Lock()
        self._answered: deque[str] = deque(maxlen=_KEPT)  # the request ids this server had accepted
        self._numbers: dict[str, int] = {}
        self._following: dict[str, LiveRun] = {}

    # -- what is going on ------------------------------------------------------------
    def look(self) -> Look:
        worker = self._client.worker()
        if worker is None:
            return Look(NO_WORKER)
        active = worker["active"]
        if active is None:
            return Look(IDLE, worker)
        run_id = active["run_id"]
        state = self._client.run(run_id) if run_id is not None else None
        if state is None:
            return Look(WAIT, worker, run_id)
        if state["pending"] is not None and state["pending"]["request_id"] in self._answered:
            state = {**state, "pending": None}  # the run has the answer, and is about to say so
        if state["state"] != STATE_BRIEF:
            return Look(ACTIVE, worker, run_id, state)
        brief = self._client.brief(run_id) if state["pending"] is not None else None
        if brief is None or (brief["request_id"], brief["digest"]) != (
                state["pending"]["request_id"], state["pending"]["digest"]):
            return Look(WAIT, worker, run_id, {**state, "pending": None})
        return Look(BRIEF, worker, run_id, state, brief)

    def active_run(self) -> str | None:
        """The run the worker says it is running."""
        worker = self._client.worker()
        return worker["active"]["run_id"] if worker is not None and worker["active"] is not None else None

    def _number(self, run_id: str) -> int | None:
        """Which output folder holds the run."""
        if run_id not in self._numbers:
            for number, out in enumerate(self._folders):
                try:
                    if any(r.run_id == run_id for r in reader.runs_in(reader.store_path(out))):
                        self._numbers[run_id] = number
                        break
                except reader.ReadError:
                    continue
        return self._numbers.get(run_id)

    def url(self, run_id: str | None) -> str | None:
        """The run's own page; None when no --out folder holds it."""
        number = self._number(run_id) if run_id else None
        return f"/runs/{number}/{quote(run_id, safe='')}" if number is not None and run_id else None

    def _live(self, run_id: str, engagement: str) -> Live | None:
        number = self._number(run_id)
        if number is None:
            return None
        with self._lock:
            if run_id not in self._following:
                while len(self._following) >= _KEPT:
                    del self._following[next(iter(self._following))]
                self._following[run_id] = LiveRun(self._folders[number], engagement, run_id)
            following = self._following[run_id]
        return following.read()

    # -- the parts of a page -----------------------------------------------------------
    @staticmethod
    def _click() -> str:
        return str(uuid.uuid4())

    def stage(self, look: Look) -> dict[str, Any]:
        """What stage.html needs, and the key that says when it must be drawn again."""
        worker = look.worker or {}
        if look.phase == IDLE:
            drawn: Any = [worker["worker_id"], worker["engagements"], worker["omitted"], worker["last"], worker["llm"]]
        else:
            drawn = [look.run_id, look.pending["request_id"] if look.pending else None]
        key = hashlib.sha256(json.dumps([look.phase, drawn], sort_keys=True).encode()).hexdigest()[:24]
        last = worker.get("last")
        return {"look": look, "worker": worker, "key": key, "click": self._click, "command": WORKER_COMMAND,
                "last": last, "last_url": self.url(last["run_id"]) if last else None, "own": self.url(look.run_id)}

    def controls(self, run_id: str, look: Look | None = None, below: bool = False) -> dict[str, Any]:
        """What controls.html needs: the card of an awaited approval, and Stop.
        ``below``: the run's results are on the same page."""
        look = look or self.look()
        mine = look if look.run_id == run_id and look.state is not None else None
        if look.phase == NO_WORKER:
            phase = NO_WORKER
        elif look.run_id != run_id or (mine and mine.state and mine.state["state"] == STATE_CLOSED):
            phase = "ended"
        else:
            phase = mine.state["state"] if mine and mine.state else WAIT
        pending = mine.pending if mine and phase == STATE_WAITING else None
        return {"phase": phase, "run_id": run_id, "pending": pending, "click": self._click, "own": self.url(run_id),
                "below": below,
                "key": f"{phase}-{pending['request_id'] if pending else ''}".replace(" ", "-"),
                "stopping": phase == STATE_STOPPING}

    def now(self, run_id: str, look: Look | None = None) -> dict[str, Any]:
        """What now.html needs: the state, the action, the counts and the activity."""
        look = look or self.look()
        ours = look.run_id == run_id and look.state is not None
        state = look.state if ours else None
        live = self._live(run_id, state["engagement"]) if state is not None else None
        return {"run_id": run_id, "state": state, "live": live, "waiting": look.asks if ours else False}

    def status_key(self, run: reader.RunSummary) -> str:
        """Says when the status part must be drawn again."""
        return hashlib.sha256(f"{run.model_dump_json()} {self._duration(run)}".encode()).hexdigest()[:24]

    def status(self, run_id: str) -> tuple[reader.RunSummary, bool] | None:
        """The run for status.html, and whether it has ended; None when it cannot be read now."""
        look = self.look()  # before the store: a run that has ended here is closed there
        number = self._number(run_id)
        if number is None:
            return None
        found = reader.list_runs([self._folders[number]], check_active=True).runs
        run = next((r for r in found if r.run_id == run_id), None)
        if run is None:
            return None
        return known_active(run, look.run_id), self.controls(run_id, look)["phase"] == "ended"

    def panel(self, run_id: str, below: bool = False) -> dict[str, Any] | None:
        """The live panel of a run's own page; None unless the worker is running it."""
        look = self.look()
        if look.run_id != run_id or look.state is None:
            return None
        return {"controls": self.controls(run_id, look, below), "now": self.now(run_id, look)}

    def run_page(self, notice: str = "", status: int = 200) -> Response:
        look = self.look()
        own = self.url(look.run_id) if look.phase == ACTIVE else None
        if own is not None and not notice:
            return RedirectResponse(own, 303)
        panel = self.panel(look.run_id) if look.phase == ACTIVE and look.run_id else None
        answer = self._page("run_start.html", status, stage=self.stage(look), live=panel, notice=notice)
        if notice:
            answer.headers["HX-Push-Url"] = "/run"  # not the address of the button
        return answer

    # -- a click -------------------------------------------------------------------------
    async def act(self, request: Request, send: Callable[[dict[str, str]], dict[str, Any]]) -> Response:
        """Send one button's request and show what came of it."""
        form = await self._form(request, FORM_BYTES)
        values = {name: found[0] for name, found in (form or {}).items() if len(found) == 1}

        def work() -> Response:
            try:
                answer = send(values)
            except (KeyError, ValueError):
                return self.run_page("This button cannot be used: load the page again.", 400)
            except TimeoutError:
                return self.run_page("The worker did not answer, so the click was withdrawn. Look at the state "
                                     "below before you try again.", 503)
            except OSError as exc:
                return self.run_page(f"The control folder cannot be used ({exc.strerror or type(exc).__name__}): "
                                     "nothing was sent.", 503)
            if answer.get("outcome") != ACCEPTED:
                return self.run_page(f"Not done: {answer.get('reason')}.", 409)
            if values.get("request_id"):
                self._answered.append(values["request_id"])
            return RedirectResponse("/run", 303)

        return await run_in_threadpool(work)

    def start(self, v: dict[str, str]) -> dict[str, Any]:
        return self._client.start(v["click"], file=v["file"], sha256=v["sha256"], planner=v["planner"])

    def answer(self, v: dict[str, str]) -> dict[str, Any]:
        if v["command"] not in ANSWER_COMMANDS:
            raise ValueError("not an answer")
        return self._client.answer(v["click"], v["run"], v["command"], request_id=v["request_id"], digest=v["digest"])

    def stop(self, v: dict[str, str]) -> dict[str, Any]:
        return self._client.stop(v["click"], v["run"])


def add_run_pages(app: FastAPI, pages: RunPages, page: Callable[..., HTMLResponse]) -> None:
    same = Response(status_code=204)

    @app.get("/run")
    def run_page() -> Response:
        return pages.run_page()

    @app.get("/run/stage")
    def stage(shown: str = "") -> Response:
        look = pages.look()
        if look.phase == ACTIVE:
            return Response(status_code=200, headers={"HX-Redirect": "/run"})
        found = pages.stage(look)
        return same if found["key"] == shown else page("stage.html", stage=found)

    @app.get("/run/controls")
    def controls(run: str, shown: str = "", below: bool = False) -> Response:
        found = pages.controls(run, below=below)
        return same if found["key"] == shown else page("controls.html", controls=found)

    @app.get("/run/now")
    def now(run: str) -> Response:
        return page("now.html", now=pages.now(run))

    @app.get("/run/status")
    def status(run: str, shown: str = "") -> Response:
        found = pages.status(run)
        if found is None:
            return same  # the part stays, and asks again
        summary, ended = found
        key = "" if ended else pages.status_key(summary)
        if key and key == shown:
            return same
        answer = page("status.html", run=summary, status_key=key)
        if ended:
            answer.headers["HX-Trigger-After-Swap"] = ENDED  # not before: a swap may be put off
        return answer

    @app.get("/run/banner")
    def banner() -> Response:
        return page("banner.html", look=pages.look())

    @app.post(START)
    async def start(request: Request) -> Response:
        return await pages.act(request, pages.start)

    @app.post(ANSWER)
    async def answer(request: Request) -> Response:
        return await pages.act(request, pages.answer)

    @app.post(STOP)
    async def stop(request: Request) -> Response:
        return await pages.act(request, pages.stop)
