# SPDX-License-Identifier: AGPL-3.0-or-later
"""Runs the web UI on one address until Ctrl+C. The only module that serves
HTTP; it opens no connection to anything (the chat's model is called by
``op06d.llm``)."""

from __future__ import annotations

import errno
import ipaddress
import secrets
import sys
from pathlib import Path
from typing import Sequence

from op06d.console import Console
from op06d.web.app import create_app


def _address(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def is_loopback(host: str) -> bool:
    address = _address(host)
    return host == "localhost" if address is None else address.is_loopback


def startup_lines(host: str, port: int, code: str, *, can_run: bool = False) -> list[str]:
    """What the terminal shows. The URL is the one to open on this machine."""
    address = _address(host)
    shown = "127.0.0.1" if address is not None and address.is_unspecified else host
    return [f"op06d web: http://{f'[{shown}]' if ':' in shown else shown}:{port}/",
            f"access code: {code}",
            ("Anyone with the code can start, approve and stop runs." if can_run else "Read-only.") +
            " The code is for this start only. Ctrl+C stops the server; to copy the code in a Linux "
            "terminal, use Ctrl+Shift+C."]


def warning(host: str) -> str | None:
    if is_loopback(host):
        return None
    return (f"warning: --host {host} is not a loopback address: other machines may reach this page, and it is "
            "plain HTTP, so the access code and the findings can be read on the way. In a container, publish the "
            "port on 127.0.0.1 only.")


def chat_line(console: Console) -> str:
    to = console.identity
    return f"chat: {to.model} at {to.endpoint} (provider {to.provider})"


def chat_warning(console: Console) -> str | None:
    if console.identity.local:
        return None
    return (f"warning: the chat's model is not local: each question sends findings and other records of the client's "
            f"systems to {console.identity.provider}")


def bind_error(host: str, port: int, exc: Exception) -> str:
    if isinstance(exc, OSError) and exc.errno == errno.EADDRINUSE:
        return (f"error: port {port} on {host} is already in use: stop the other op06d web, or choose another port "
                "with --port")
    reason = " ".join(str(getattr(exc, "strerror", None) or exc).split())
    return f"error: cannot listen on {host} port {port}: {reason}"


def serve(out_dirs: Sequence[str | Path], *, host: str, port: int, console: Console | None = None,
          control: str | Path | None = None) -> int:
    """Serve until Ctrl+C. The sockets listen before anything is printed, and
    uvicorn gets those same sockets. Exit code 2 when the address cannot be used."""
    import socket

    import uvicorn

    code = secrets.token_urlsafe(24)
    app = create_app(out_dirs, access_code=code, host=host, console=console, control=control)
    sockets: list[socket.socket] = []
    missing: OSError | None = None
    try:
        # localhost is an IPv4 and an IPv6 address: listen on every one this machine has.
        for family, kind, proto, _, address in dict.fromkeys(
                socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, flags=socket.AI_PASSIVE)):
            try:
                sock = socket.socket(family, kind, proto)
            except OSError as exc:  # no IPv6 on this machine
                missing = exc
                continue
            sockets.append(sock)
            if sys.platform == "win32":  # SO_REUSEADDR would let a second server share the port here
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            else:  # a restart need not wait for the last start's connections to time out
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            try:
                sock.bind(address)
            except OSError as exc:
                if exc.errno != errno.EADDRNOTAVAIL:
                    raise
                missing = exc
                sockets.remove(sock)
                sock.close()
                continue
            sock.listen(128)  # on Linux only a listening socket keeps a second server off the port
        if not sockets:
            raise missing or OSError("the name has no address")
    except (OSError, UnicodeError) as exc:  # UnicodeError: --host is no possible name
        for sock in sockets:
            sock.close()
        print(bind_error(host, port, exc), file=sys.stderr, flush=True)
        return 2
    for said in (warning(host), chat_warning(console) if console else None):
        if said:
            print(said, file=sys.stderr, flush=True)
    for line in [*startup_lines(host, port, code, can_run=control is not None),
                 *([chat_line(console)] if console else [])]:
        print(line, flush=True)
    # No access log: it would name every run looked at. No proxy headers: nothing in front is trusted.
    running = uvicorn.Server(uvicorn.Config(app, log_level="warning", access_log=False, proxy_headers=False,
                                            server_header=False, ws="none", lifespan="off"))
    try:
        running.run(sockets=sockets)
    except KeyboardInterrupt:
        pass  # Ctrl+C, after uvicorn's own shutdown
    return 0
