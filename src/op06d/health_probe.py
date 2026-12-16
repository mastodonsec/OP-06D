# SPDX-License-Identifier: AGPL-3.0-or-later
"""The target-health confirmation probe: one TCP connect.

``GatedToolbox`` calls ``tcp_connect`` only after ``Gate.check`` allowed the
probe (scope, window, rate cap, audit), with the address the gate pinned and a
port this run already saw open there. It never resolves a name: the address
must be an IP literal, or the probe is not sent. One try, no retry, nothing
sent after the connection is made.
"""

from __future__ import annotations

import errno
import ipaddress
import socket

ANSWERED = "answered"
REFUSED = "refused"
RESET = "reset"
SILENT = "silent"  # no answer within the timeout
UNREACHABLE = "unreachable"
NOT_SENT = "not sent"

_UNREACHABLE = {errno.EHOSTUNREACH, errno.ENETUNREACH, getattr(errno, "EHOSTDOWN", errno.EHOSTUNREACH)}


def tcp_connect(address: str, port: int, timeout: float) -> str:
    """Connect once to ``address``:``port`` within ``timeout`` seconds, then
    close. Returns ``answered`` (the connection was made), ``refused``,
    ``reset``, ``silent`` (no answer in time), ``unreachable``, or
    ``not sent: ...`` / ``error: ...``."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return f"{NOT_SENT}: {address!r} is not an IP address"
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        return f"{NOT_SENT}: port {port!r} is not a TCP port"
    if not timeout > 0:
        return f"{NOT_SENT}: no time left"
    family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
    try:
        sock = socket.socket(family, socket.SOCK_STREAM)
    except OSError as exc:
        return f"error: {exc.strerror or type(exc).__name__}"
    try:
        sock.settimeout(timeout)
        sock.connect((str(ip), port))
        return ANSWERED
    except socket.timeout:
        return SILENT
    except ConnectionRefusedError:
        return REFUSED
    except ConnectionResetError:
        return RESET
    except OSError as exc:
        if exc.errno in _UNREACHABLE:
            return UNREACHABLE
        if exc.errno == errno.ETIMEDOUT:
            return SILENT
        return f"error: {exc.strerror or type(exc).__name__}"
    finally:
        sock.close()
