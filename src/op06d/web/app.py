# SPDX-License-Identifier: AGPL-3.0-or-later
"""The pages of the web UI, and who may see them.

* Everything needs the session cookie, which the browser gets for the access
  code; only the login page and the static files do not.
* Every request must name this server in its Host header (DNS rebinding), and
  the only requests that are not a GET are the login, a chat question and, with a
  control folder, the buttons of the Run page (``op06d.web.runs``). All but the
  login need the session and this server's own Origin.
* What a run stored is untrusted text: the templates escape all of it, and a
  strict Content-Security-Policy allows no inline script or style. The report
  is served in a sandbox of its own.
* The chat (``op06d.console``) is there only when the server was started with
  it. A model's text is shown as plain text, never as markup.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence
from urllib.parse import parse_qs, quote, urlsplit

from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from jinja2 import Environment, FileSystemLoader, StrictUndefined

from op06d import __version__, console as chat, reader, report_process
from op06d.control import WorkerClient
from op06d.web import help as help_texts
from op06d.web import runs as run_pages

HERE = Path(__file__).resolve().parent
COOKIE = "op06d_web"
LOGIN_BYTES = 1024  # the longest login form read
CHAT_BYTES = 16 * 1024  # the longest chat form read: every character of a question may take 12 bytes
CHAT_PATH = re.compile(r"/runs/[0-9]+/[^/]+/chat")

# htmx 2.0.11, unmodified (dist/htmx.min.js of the htmx.org npm package), Zero-Clause BSD: static/htmx-LICENSE.
HTMX = "htmx-2.0.11.min.js"
HTMX_SHA256 = "d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717"

# The static files served, each with its type; nothing else in the folder is.
STATIC = {"style.css": "text/css; charset=utf-8", "app.js": "text/javascript; charset=utf-8",
          HTMX: "text/javascript; charset=utf-8", "htmx-LICENSE": "text/plain; charset=utf-8",
          "emblem.png": "image/png"}

PAGE_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
            "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
# The report is one file with its styles inline, and it needs nothing else.
REPORT_CSP = ("sandbox; default-src 'none'; style-src 'unsafe-inline'; form-action 'none'; base-uri 'none'; "
              "frame-ancestors 'none'")
HEADERS = {
    "Content-Security-Policy": PAGE_CSP,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",  # no-referrer would send the login's Origin as "null"
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}

SEVERITIES = ("critical", "high", "medium", "low", "info")
TYPES = ("open_port", "service", "technology", "exposure", "misconfiguration", "vulnerability", "script_output")
ACTIVE_LABELS = {reader.ACTIVE: "Running", reader.NOT_ACTIVE: "Not active, needs closing",
                 reader.UNCONFIRMED: "Running (not confirmed)"}


# --- values for the templates -----------------------------------------------------------

def _time(text: str | None) -> datetime | None:
    try:
        value = datetime.fromisoformat(text or "")
    except ValueError:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def when(text: str | None) -> str:
    value = _time(text)
    return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if value else (text or "-")


def duration(run: reader.RunSummary) -> str:
    """From start to end; up to now for a run that is known to be running."""
    start = _time(run.started_at)
    end = _time(run.ended_at) or (datetime.now(timezone.utc) if run.active == reader.ACTIVE else None)
    if start is None or end is None:
        return "-"
    seconds = max(0, int((end - start).total_seconds()))
    hours, minutes = seconds // 3600, seconds % 3600 // 60
    if hours:
        return f"{hours}h {minutes:02d}m"
    return f"{minutes}m {seconds % 60:02d}s" if minutes else f"{seconds}s"


def status_label(run: reader.RunSummary) -> str:
    return ACTIVE_LABELS.get(run.active or "", run.status.replace("_", " ").capitalize())


def status_key(run: reader.RunSummary) -> str:
    """The status as ``help`` names it: what ``status_label`` says in words."""
    return {None: run.status, reader.ACTIVE: "running"}.get(run.active, run.active)


def help_label(value: str | None, group: str) -> str:
    """A value of a ``help`` group as the pages write it."""
    if value is None:
        return "Any other value"
    if group == "status":
        labels = {**ACTIVE_LABELS, "running": ACTIVE_LABELS[reader.ACTIVE]}
        return labels.get(value, value.replace("_", " ").capitalize())
    return (value.upper() if group == "risk" else value).replace("_", " ")


def status_tone(run: reader.RunSummary) -> str:
    """The colour class of a status; the label always says the same in words."""
    if run.active is not None:
        return {reader.ACTIVE: "live", reader.NOT_ACTIVE: "bad"}.get(run.active, "warn")
    if run.status == "completed":
        return "good"
    return "bad" if run.status in ("failed", "crashed") else "warn"


def severity_of(value: str) -> str:
    return value if value in SEVERITIES else "info"


def type_of(category: str) -> str:
    return category if category in TYPES else "other"


def target(finding: Any) -> str:
    host = finding.hostname or finding.ip or "-"
    if finding.port is None:
        return host
    host = f"[{host}]" if ":" in host else host
    return f"{host}:{finding.port}" + (f"/{finding.protocol}" if finding.protocol else "")


def is_web_link(text: str) -> bool:
    """Whether a reference may be a link: http(s) with a host, nothing else."""
    try:
        parts = urlsplit(text)
        return parts.scheme in ("http", "https") and bool(parts.hostname) and not re.search(r"[\s\x00-\x1f]", text)
    except ValueError:
        return False


def pretty(value: Any) -> str:
    return value if isinstance(value, str) else json.dumps(value, indent=2, ensure_ascii=False, default=str)


def _templates() -> Environment:
    env = Environment(loader=FileSystemLoader(HERE / "templates"), autoescape=True, undefined=StrictUndefined,
                      trim_blocks=True, lstrip_blocks=True)
    env.filters.update(when=when, duration=duration, status_label=status_label, status_tone=status_tone,
                       severity=severity_of, type=type_of, target=target, web_link=is_web_link, pretty=pretty, visible=chat.visible,
                       status_key=status_key, help_label=help_label)
    env.globals.update(help_text=help_texts.text, help_key=help_texts.key, help_values=help_texts.values,
                       version=__version__, severities=SEVERITIES, htmx=HTMX)
    return env


# --- who may ask -------------------------------------------------------------------------

def allowed_hosts(host: str) -> frozenset[str]:
    """The names a request may use for this server: the loopback ones, and
    ``--host`` when it is one address."""
    names = {"127.0.0.1", "localhost", "::1"}
    try:
        address = ipaddress.ip_address(host)
        if not address.is_unspecified:
            names.add(str(address))
    except ValueError:
        names.add(host.lower())
    return frozenset(names)


def host_of(header: str) -> str | None:
    """The name in a Host header, without the port; None when it is not one."""
    match = re.fullmatch(r"(?:\[([0-9A-Fa-f:.]+)\]|([A-Za-z0-9._-]+))(?::[0-9]{1,5})?", header)
    return (match[1] or match[2]).lower() if match else None


def from_here(request: Request) -> bool:
    """Whether the request has an Origin, and it is this server's own page."""
    origins = request.headers.getlist("origin")
    parts = urlsplit(origins[0]) if len(origins) == 1 else None
    return parts is not None and parts.scheme in ("http", "https") and parts.netloc == request.headers["host"]


class Guard:
    """In front of every route: the Host check, the methods, the session, and
    the security headers on every answer."""

    def __init__(self, app: Any, *, hosts: frozenset[str], session: str, chat: bool = False,
                 posts: frozenset[str] = frozenset()) -> None:
        self.app, self.hosts, self.session, self.chat, self.posts = app, hosts, session, chat, posts

    def _refusal(self, request: Request) -> Response | None:
        named = request.headers.getlist("host")
        if len(named) != 1 or host_of(named[0]) not in self.hosts:
            return Response("Unknown host.\n", 421, media_type="text/plain")
        path, login = request.url.path, request.url.path == "/login"
        question = self.chat and request.method == "POST" and CHAT_PATH.fullmatch(path) is not None
        button = request.method == "POST" and path in self.posts
        if request.method != "GET" and not (login and request.method == "POST") and not question and not button:
            return Response("Read-only.\n", 405, {"Allow": "GET"}, media_type="text/plain")
        if login or path.startswith("/static/"):
            return None
        if hmac.compare_digest(request.cookies.get(COOKIE, "").encode(), self.session.encode()):
            if question and not from_here(request):
                return Response("The question came from another site.\n", 403, media_type="text/plain")
            if button and not from_here(request):
                return Response("The click came from another site.\n", 403, media_type="text/plain")
            return None
        if request.headers.get("hx-request"):  # htmx follows a redirect inside the page: send the page itself
            return Response(status_code=401, headers={"HX-Redirect": "/login"})
        return RedirectResponse("/login", 303)

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            return

        async def send_with_headers(message: dict) -> None:
            if message["type"] == "http.response.start":
                have = {name.lower() for name, _ in message["headers"]}
                message = {**message, "headers": [*message["headers"], *(
                    (k.lower().encode(), v.encode()) for k, v in HEADERS.items() if k.lower().encode() not in have)]}
            await send(message)

        answer = self._refusal(Request(scope)) or self.app
        await answer(scope, receive, send_with_headers)


async def _form(request: Request, limit: int = LOGIN_BYTES) -> dict[str, list[str]] | None:
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > limit:
            return None
    try:
        return parse_qs(body.decode("ascii"))
    except ValueError:
        return None


# --- the pages ---------------------------------------------------------------------------

def _severity_total(runs: Iterable[reader.RunSummary]) -> dict[str, int]:
    total = dict.fromkeys(SEVERITIES, 0)
    for run in runs:
        for name, count in run.findings_by_severity.items():
            total[severity_of(name)] += count
    return total


def _add_chat(app: FastAPI, console: chat.Console, *, session: str, folder: Callable[[int], str],
              page: Callable[..., HTMLResponse], panel: Callable[..., dict[str, Any] | None],
              refuses: Callable[[reader.RunDetail], bool]) -> None:
    """The chat's routes: a question, and what has come of it so far."""

    def whole_panel(number: int, run_id: str, status: int = 200, notice: str = "", draft: str = "") -> Response:
        try:
            refused = refuses(reader.get_run(folder(number), run_id))
        except reader.ReadError:
            refused = False  # not known: the panel then warns that a question may be sent
        return page("chat.html", status, chat=panel(number, run_id, notice, draft, refused))

    @app.post("/runs/{number}/{run_id}/chat")
    async def ask(request: Request, number: int, run_id: str) -> Response:
        form = await _form(request, CHAT_BYTES)
        if form is None:
            return await run_in_threadpool(whole_panel, number, run_id, 413, "The question is too long.")
        text = (form.get("command") or form.get("question") or [""])[0]
        try:
            await run_in_threadpool(console.ask, session, folder(number), run_id, text)
        except chat.ConsoleError as exc:
            status = 409 if isinstance(exc, chat.Busy) else 400
            return await run_in_threadpool(whole_panel, number, run_id, status, str(exc), text)
        return await run_in_threadpool(whole_panel, number, run_id)

    def turn_page(name: str, number: int, run_id: str, turn: int) -> Response:
        found = console.turn(session, folder(number), run_id, turn)
        if found is None:
            return HTMLResponse('<p class="hint">This question is not kept.</p>', 404)
        return page(name, chat=panel(number, run_id), turn=found)

    @app.get("/runs/{number}/{run_id}/chat/{turn}")
    def whole_turn(number: int, run_id: str, turn: int) -> Response:
        return turn_page("turn.html", number, run_id, turn)

    @app.get("/runs/{number}/{run_id}/chat/{turn}/answer")
    def answer_only(number: int, run_id: str, turn: int) -> Response:
        return turn_page("answer.html", number, run_id, turn)


def create_app(out_dirs: Sequence[str | Path], *, access_code: str, host: str = "127.0.0.1",
               console: chat.Console | None = None, control: str | Path | None = None) -> FastAPI:
    """The web UI over ``out_dirs``. ``host`` is the address it is served on;
    ``console`` adds the chat to a run's page, and ``control``, the control folder of
    ``op06d worker``, the Run page. Without it the pages only read."""
    folders = list(dict.fromkeys(str(out) for out in out_dirs))
    env = _templates()
    env.globals["can_run"] = control is not None
    session = secrets.token_urlsafe(32)
    static = {name: (HERE / "static" / name).read_bytes() for name in STATIC}
    if hashlib.sha256(static[HTMX]).hexdigest() != HTMX_SHA256:
        raise RuntimeError(f"{HTMX} is not the published file (its sha256 differs)")
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    def page(name: str, status: int = 200, **values: Any) -> HTMLResponse:
        return HTMLResponse(env.get_template(name).render(**values), status)

    def failed(status: int, title: str, message: str) -> HTMLResponse:
        return page("error.html", status, title=title, message=message)

    def folder(number: int) -> str:
        if not 0 <= number < len(folders):
            raise reader.NotFound("no such output folder")
        return folders[number]

    running = run_pages.RunPages(WorkerClient(control), folders, page, _form) if control is not None else None

    def known_active(run: reader.RunSummary, active: str | None) -> reader.RunSummary:
        """The run as the worker knows it: in a container the lock alone cannot tell."""
        return run.model_copy(update={"active": reader.ACTIVE}) if run.active and run.run_id == active else run

    def run_values(number: int, run_id: str) -> tuple[reader.RunDetail, dict[str, Any] | None]:
        """A run, and its live panel while the worker is running it."""
        detail = reader.get_run(folder(number), run_id, check_active=True)
        live = running.panel(run_id) if running is not None else None
        if live is not None:
            detail = detail.model_copy(update={"summary": known_active(detail.summary, run_id)})
        return detail, live

    def panel(number: int, run_id: str, notice: str = "", draft: str = "",
              refused: bool = False) -> dict[str, Any] | None:
        """What the chat's templates need; None without a chat."""
        if console is None:
            return None
        return {"base": f"/runs/{number}/{quote(run_id, safe='')}/chat", "identity": console.identity,
                "turns": console.turns(session, folder(number), run_id)[::-1], "notice": notice, "draft": draft,
                "refused": refused, "max_chars": chat.MAX_QUESTION_CHARS}

    def refuses(detail: reader.RunDetail) -> bool:
        """Whether the run's record keeps its data from the chat's provider."""
        return (console is not None
                and chat.policy_refusal(console.identity.provider, detail.console_providers) is not None)

    @app.exception_handler(reader.NotFound)
    def _not_found(request: Request, exc: reader.NotFound) -> Response:
        return failed(404, "Not found", str(exc))

    @app.exception_handler(reader.ReadError)
    def _cannot_read(request: Request, exc: reader.ReadError) -> Response:
        busy = isinstance(exc, reader.StoreBusy)
        return failed(503 if busy else 500, "Busy" if busy else "Cannot be read", str(exc))

    @app.exception_handler(404)
    def _no_page(request: Request, exc: Exception) -> Response:
        return failed(404, "Not found", "There is no such page.")

    @app.exception_handler(RequestValidationError)
    def _bad_path(request: Request, exc: Exception) -> Response:
        return failed(404, "Not found", "There is no such page.")

    @app.get("/static/{name}")
    def static_file(name: str) -> Response:
        if name not in static:
            return Response("Not found.\n", 404, media_type="text/plain")
        return Response(static[name], headers={"Content-Type": STATIC[name], "Cache-Control": "no-cache"})

    @app.get("/login")
    def login_page() -> Response:
        return page("login.html", wrong=False)

    @app.post("/login")
    async def login(request: Request) -> Response:
        origin = request.headers.get("origin")
        if origin is not None and urlsplit(origin).netloc != request.headers["host"]:
            return Response("The login came from another site.\n", 403, media_type="text/plain")
        form = await _form(request)
        given = (form or {}).get("code", [""])[0].strip()
        if not hmac.compare_digest(given.encode(), access_code.encode()):
            return page("login.html", 403, wrong=True)
        answer = RedirectResponse("/", 303)
        answer.set_cookie(COOKIE, session, httponly=True, samesite="strict", path="/")
        return answer

    @app.get("/")
    def runs_page() -> Response:
        found = reader.list_runs(folders, check_active=True)
        numbers = {out: n for n, out in enumerate(folders)}
        active = running.active_run() if running is not None else None
        runs = sorted((known_active(r, active) for r in found.runs), key=lambda r: r.started_at, reverse=True)
        return page("runs.html", runs=runs, errors=found.errors, numbers=numbers, folders=folders,
                    active=sum(r.active == reader.ACTIVE for r in runs),
                    unconfirmed=sum(r.active == reader.UNCONFIRMED for r in runs), totals=_severity_total(runs))

    @app.get("/runs/{number}/{run_id}")
    def findings_page(number: int, run_id: str, severity: str = "") -> Response:
        detail, live = run_values(number, run_id)
        findings = [f for f in detail.findings if f.finding_id not in detail.degraded_findings]
        chosen = severity if severity in SEVERITIES else ""
        shown = sorted((f for f in findings if not chosen or severity_of(f.severity) == chosen),
                       key=lambda f: (SEVERITIES.index(severity_of(f.severity)), f.title, target(f)))
        return page("findings.html", number=number, detail=detail, run=detail.summary, tab="findings",
                    findings=shown, chosen=chosen, totals=_severity_total([detail.summary]),
                    left_out=len(detail.findings) - len(findings), live=live,
                    chat=panel(number, run_id, refused=refuses(detail)))

    @app.get("/runs/{number}/{run_id}/actions")
    def actions_page(number: int, run_id: str) -> Response:
        detail, live = run_values(number, run_id)
        decisions = {d.action_id: d for d in detail.gate_decisions}
        return page("actions.html", number=number, detail=detail, run=detail.summary, tab="actions",
                    actions=[(a, decisions[a.action_id]) for a in detail.actions],
                    totals=_severity_total([detail.summary]), live=live,
                    chat=panel(number, run_id, refused=refuses(detail)))

    @app.get("/runs/{number}/{run_id}/report")
    def report(number: int, run_id: str) -> Response:
        content = report_process.report_html(folder(number), run_id)
        return Response(content, headers={"Content-Type": report_process.MEDIA_TYPE,
                                          "Content-Security-Policy": REPORT_CSP})

    if console is not None:
        _add_chat(app, console, session=session, folder=folder, page=page, panel=panel, refuses=refuses)

    if running is not None:
        run_pages.add_run_pages(app, running, page)

    app.add_middleware(Guard, hosts=allowed_hosts(host), session=session, chat=console is not None,
                       posts=run_pages.POSTS if running is not None else frozenset())
    return app
