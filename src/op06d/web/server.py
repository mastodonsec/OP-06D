# SPDX-License-Identifier: AGPL-3.0-or-later
"""Runs the web UI on one address until Ctrl+C. The only module that serves
HTTP; it opens no connection to anything."""

from __future__ import annotations

import ipaddress
import secrets
import sys
from pathlib import Path
from typing import Sequence

from op06d.web.app import create_app


def _address(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def is_loopback(host: str) -> bool:
    address = _address(host)
    return host == "localhost" if address is None else address.is_loopback


def startup_lines(host: str, port: int, code: str) -> list[str]:
    """What the terminal shows. The URL is the one to open on this machine."""
    address = _address(host)
    shown = "127.0.0.1" if address is not None and address.is_unspecified else host
    return [f"op06d web: http://{f'[{shown}]' if ':' in shown else shown}:{port}/",
            f"access code: {code}",
            "Read-only. The code is for this start only; press Ctrl+C to stop."]


def warning(host: str) -> str | None:
    if is_loopback(host):
        return None
    return (f"warning: --host {host} is not a loopback address: other machines may reach this page, and it is "
            "plain HTTP, so the access code and the findings can be read on the way. In a container, publish the "
            "port on 127.0.0.1 only.")


def serve(out_dirs: Sequence[str | Path], *, host: str, port: int) -> int:
    import uvicorn

    code = secrets.token_urlsafe(24)
    app = create_app(out_dirs, access_code=code, host=host)
    said = warning(host)
    if said:
        print(said, file=sys.stderr, flush=True)
    for line in startup_lines(host, port, code):
        print(line, flush=True)
    # No access log: it would name every run looked at. No proxy headers: nothing in front is trusted.
    uvicorn.run(app, host=host, port=port, log_level="warning", access_log=False, proxy_headers=False,
                server_header=False, ws="none", lifespan="off")
    return 0
