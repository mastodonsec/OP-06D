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
prompt (``op06d.cli``) uses it too.

**Line editing.** On a terminal, ``op06d run`` calls ``enable_line_editing``
before either prompt: Python's ``readline`` module (where it imports; not on
Windows) then gives ``input()`` visible Backspace, Delete and cursor keys. Its
history is off, so the Up key cannot recall an earlier ``run`` or ``y``. Where
the keys still reach the program as characters (no ``readline``, or a terminal
whose erase character differs from the keyboard's), ``read_line`` applies them
(``apply_erase``). After every read the terminal settings from before it are
put back, so a read that timed out or was stopped inside ``readline`` does not
leave the terminal without echo.

**Say back.** ``ConsoleApprover.last_answer`` holds the answer as read (after
those edits; None for no answer), and ``say_answer`` formats an answer for a
console line or an audit reason: printable, quoted, at most ``ANSWER_CHARS``
characters.
"""

from __future__ import annotations

import os
import queue
import sys
import threading
import time
from typing import Any, Callable

from op06d.activity import ANSWER_CHARS, clean, clip_answer, say_answer
from op06d.redaction import scrub_text
from op06d.tools import ApprovalHook, ApprovalRequest

__all__ = ["ANSWER_CHARS", "ConsoleApprover", "apply_erase", "clip_answer", "enable_line_editing",
           "read_line", "say_answer"]

_YES = {"y", "yes"}
_line_editing: bool | None = None


def enable_line_editing() -> bool:
    """Import ``readline`` once, if it imports, with its history off. True if
    ``input()`` now edits lines itself."""
    global _line_editing
    if _line_editing is None:
        try:
            import readline  # noqa: F401  (importing it is what enables line editing)

            readline.set_auto_history(False)
            readline.clear_history()
            _line_editing = True
        except Exception:
            _line_editing = False
    return _line_editing


def _terminal_state() -> Any:
    """stdin's terminal settings, or None (not a terminal, or no termios)."""
    try:
        import termios

        fd = sys.stdin.fileno()
        if os.isatty(fd):
            return fd, termios.tcgetattr(fd)
    except Exception:
        pass
    return None


def _restore_terminal(state: Any) -> None:
    if state is None:
        return
    try:
        import termios

        termios.tcsetattr(state[0], termios.TCSADRAIN, state[1])
    except Exception:
        pass


def read_line(input_fn: Callable[[], str], timeout: float) -> str | None:
    """One line from ``input_fn``, or None on a timeout, EOF or any error.
    The read runs on a daemon thread and is waited for with ``Thread.join``
    in short slices, which works on Windows as well as POSIX; a
    timed-out reader thread is abandoned (it never blocks interpreter exit)."""
    result: "queue.Queue[str | None]" = queue.Queue(maxsize=1)

    def reader() -> None:
        try:
            line = input_fn()
        except BaseException:  # EOF, an error, or readline giving up on a signal
            line = None
        try:
            result.put_nowait(line)
        except queue.Full:
            pass

    state = _terminal_state()
    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    # Short slices, so a signal handler (an operator stop) runs during the wait on
    # every platform, not only when the wait ends.
    deadline = time.monotonic() + float(timeout)
    try:
        while thread.is_alive():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            thread.join(min(remaining, 0.25))
    finally:
        # Put the terminal settings from before the read back. After an answer this
        # changes nothing; after a timeout or a stop, readline may have left the
        # terminal in its raw mode (no echo), with the reader abandoned or ended.
        _restore_terminal(state)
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
        self.last_answer: str | None = None  # the last answer as read; None for no answer

    def approve(self, request: ApprovalRequest) -> bool:
        self.last_answer = None
        try:
            self._print(self._render(request))
            answer = self._read_with_timeout()
        except Exception:
            return False
        if not isinstance(answer, str):
            return False
        self.last_answer = answer
        return answer.strip().lower() in _YES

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
