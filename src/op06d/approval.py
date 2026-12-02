# SPDX-License-Identifier: AGPL-3.0-or-later
"""The operator approval prompt.

``ConsoleApprover`` implements ``op06d.tools.ApprovalHook`` for an
interactive terminal session. It is used ONLY when a run is actually
interactive - the approver-selection logic in ``op06d.cli`` falls back to
``DenyAllApprover`` for every unattended, piped, or ``--non-interactive``
run, so an intrusive action can never auto-approve itself just because no
one happened to be watching.

**Cross-platform timeout.** ``select()`` on stdin does not work on Windows,
so this reads the operator's line on a daemon thread and waits for it with
``Thread.join`` (in short slices) instead of trying to poll the file descriptor.
Timing out leaves that reader thread to die on its own (it is a daemon, so
it never blocks interpreter exit); the action is declined either way.

**Default-deny.** Only an explicit "y"/"yes" (case-insensitive) approves.
Anything else - "n", an empty line, EOF, a timeout, or any exception raised
while prompting - denies.

``read_line`` is that timed read on its own; the run brief's EXIT / RUN NOW
prompt (``op06d.cli``) uses it too. It applies Backspace and Delete characters
that reach it as text (``apply_erase``) before either prompt reads the answer.
"""

from __future__ import annotations

import queue
import threading
import time
from typing import Callable

from op06d.activity import clean
from op06d.redaction import scrub_text
from op06d.tools import ApprovalHook, ApprovalRequest

__all__ = ["ConsoleApprover", "apply_erase", "read_line"]

_YES = {"y", "yes"}


def read_line(input_fn: Callable[[], str], timeout: float) -> str | None:
    """One line from ``input_fn``, or None on a timeout, EOF or any error.
    The read runs on a daemon thread and is waited for with ``Thread.join``
    in short slices, which works on Windows as well as POSIX; a
    timed-out reader thread is abandoned (it never blocks interpreter exit)."""
    result: "queue.Queue[str | None]" = queue.Queue(maxsize=1)

    def reader() -> None:
        try:
            line = input_fn()
        except Exception:
            line = None
        try:
            result.put_nowait(line)
        except queue.Full:
            pass

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    # Short slices, so a signal handler (an operator stop) runs during the wait on
    # every platform, not only when the wait ends.
    deadline = time.monotonic() + float(timeout)
    while thread.is_alive():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        thread.join(min(remaining, 0.25))
    if thread.is_alive():
        return None  # timed out; the daemon reader thread is abandoned
    try:
        line = result.get_nowait()
    except queue.Empty:
        return None
    return apply_erase(line) if isinstance(line, str) else line


_ERASE = ("\b", "\x7f")  # Backspace (^H) and Delete (^?)


def apply_erase(text: str) -> str:
    """``text`` with each Backspace or Delete character applied: it removes the
    character before it (nothing at the start). A terminal whose erase character
    differs from the one the operator's keyboard sends (for example a container
    TTY under ``docker compose exec``) passes the keys through as characters, so
    a corrected answer such as ``rnu`` + 3 Backspaces + ``run`` arrives as typed."""
    out: list[str] = []
    for ch in text:
        if ch in _ERASE:
            if out:
                out.pop()
        else:
            out.append(ch)
    return "".join(out)


class ConsoleApprover(ApprovalHook):
    def __init__(
        self,
        *,
        timeout: float = 120.0,
        input_fn: Callable[[], str] = input,
        print_fn: Callable[[str], None] = print,
    ) -> None:
        self._timeout = float(timeout)
        self._input = input_fn
        self._print = print_fn

    def approve(self, request: ApprovalRequest) -> bool:
        try:
            self._print(self._render(request))
            answer = self._read_with_timeout()
        except Exception:
            return False
        return isinstance(answer, str) and answer.strip().lower() in _YES

    def _render(self, request: ApprovalRequest) -> str:
        # request.parameters is already redacted by GatedToolbox before this
        # is ever called - never a raw secret reaches this prompt. The target
        # and the reason can come from a model: no escape sequence or control
        # character reaches the terminal (op06d.activity.clean).
        return (
            "\n--- OP-06D: operator approval required ---\n"
            f"iteration : {request.iteration}\n"
            f"tool      : {clean(request.tool, 40)}\n"
            f"target    : {clean(request.target, 253)}\n"
            f"parameters: {clean(request.parameters, 400)}\n"
            f"risk      : {request.risk.name}\n"
            f"asked for : {clean('; '.join(request.approval_reasons), 400) or '-'}\n"
            f"reason    : {clean(scrub_text(str(request.reason or '')), 400)}\n"
            f"Approve? [y/N] (times out after {self._timeout:.0f}s and denies): "
        )

    def _read_with_timeout(self) -> str | None:
        return read_line(self._input, self._timeout)
