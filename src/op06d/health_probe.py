# SPDX-License-Identifier: AGPL-3.0-or-later
"""The target-health probes: one TCP connect, and one HTTP HEAD.

``GatedToolbox`` calls them only after ``Gate.check`` allowed the probe
(scope, window, rate cap, audit), with the address the gate pinned and a port
this run already saw open there. They never resolve a name: the address must
be an IP literal, or the probe is not sent. One try, no retry.
``tcp_connect`` sends nothing after the connection is made; ``http_head``
(the watchdog's, ``op06d.watchdog``) sends one ``HEAD /`` with the action's
Host name and TLS SNI, reads the status line and closes: redirects are never
followed.
"""

from __future__ import annotations

import errno
import ipaddress
import socket
import ssl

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


NO_ANSWER = "no answer"  # http_head: connected, and nothing came back in time


def http_head(address: str, port: int, scheme: str, host: str | None, timeout: float) -> str:
    """One ``HEAD /`` to ``scheme://address:port/`` within ``timeout`` seconds
    in all: ``Host: host`` (else the address; with ``:port`` unless it is
    the scheme's default) and, over HTTPS, SNI ``host``
    (certificates are not checked: only whether it answers). Returns
    ``answered`` (an HTTP status line came back), ``refused``, ``reset``,
    ``silent`` (no connection in time), ``unreachable``, ``no answer``
    (connected, nothing back in time), or ``not sent: ...`` / ``error: ...``."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return f"{NOT_SENT}: {address!r} is not an IP address"
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        return f"{NOT_SENT}: port {port!r} is not a TCP port"
    if scheme not in ("http", "https"):
        return f"{NOT_SENT}: scheme {scheme!r} is not http or https"
    if not timeout > 0:
        return f"{NOT_SENT}: no time left"
    name = host if isinstance(host, str) and host and all(c.isalnum() or c in ".-:[]" for c in host) else None
    family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
    try:
        sock = socket.socket(family, socket.SOCK_STREAM)
    except OSError as exc:
        return f"error: {exc.strerror or type(exc).__name__}"
    conn: socket.socket = sock
    try:
        sock.settimeout(timeout)
        try:
            sock.connect((str(ip), port))
        except socket.timeout:
            return SILENT
        try:
            if scheme == "https":
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                # TLS 1.2 or later; an older-only server fails the handshake, which still answers.
                context.minimum_version = ssl.TLSVersion.TLSv1_2
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                # SNI only for a name: never for an IP literal (RFC 6066).
                conn = context.wrap_socket(sock, server_hostname=name if name and not _is_ip(name) else None)
            shown = name or (f"[{ip}]" if ip.version == 6 else str(ip))
            if port != {"http": 80, "https": 443}[scheme]:
                shown = f"{shown}:{port}"
            conn.sendall(f"HEAD / HTTP/1.1\r\nHost: {shown}\r\nUser-Agent: op06d-watchdog\r\n"
                         "Connection: close\r\n\r\n".encode("ascii", "replace"))
            first = conn.recv(64)
        except (socket.timeout, ConnectionResetError, BrokenPipeError):
            return NO_ANSWER  # connected, then nothing: a reset here is no refused port
        except ssl.SSLError:
            return ANSWERED  # a TLS handshake reply is an answer
        return ANSWERED if first else NO_ANSWER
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
        conn.close()
        if conn is not sock:
            sock.close()


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text.strip("[]"))
        return True
    except ValueError:
        return False
