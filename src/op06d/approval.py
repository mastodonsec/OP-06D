# SPDX-License-Identifier: AGPL-3.0-or-later
"""The operator's prompts: the approval prompt, and the timed, re-asking read
that every prompt of ``op06d`` uses.

``ConsoleApprover`` implements ``op06d.tools.ApprovalHook`` for an
interactive terminal session. It is used ONLY when a run is actually
interactive - the approver-selection logic in ``op06d.cli`` falls back to
``DenyAllApprover`` for every unattended, piped, or ``--non-interactive``
run, so an intrusive action can never auto-approve itself just because no
one happened to be watching.

**Default-deny.** Only an explicit "y"/"yes" (case-insensitive, trimmed)
approves; "n"/"no" or an empty line declines, and so do EOF, a timeout, and any
exception raised while prompting.

**ask.** Every prompt (approval, the run brief's EXIT / RUN NOW, the
``runs --close`` confirmation) reads through ``ask``:

- *Typed-ahead input is discarded.* When stdin is a terminal, input typed
  before the question is shown (while a tool was running, say) is thrown away
  right before the prompt is printed: ``termios.tcflush(TCIFLUSH)`` on POSIX,
  the pending console keys on Windows. Only an answer typed after the prompt
  appeared counts.
- *Only the prompt's answers are accepted.* Anything else is said back with
  the answers that are accepted, and the prompt is asked again within the same
  overall timeout. An empty answer, EOF and the timeout end the prompt with
  its safe outcome (deny, EXIT, not closed).
- *No stale reader.* On a terminal the read runs on the calling (main) thread,
  so nothing is left reading stdin once a prompt ends. Every read waits in short
  slices and checks for an operator stop, then the deadline, between them, so a
  signal that did not wake the read is still acted on. POSIX with line editing:
  ``input()`` under a repeating ``SIGALRM`` timer whose handler makes those checks
  (readline keeps the line being typed across a tick). POSIX without it:
  ``select`` and ``os.read``, not ``input()``, because C stdio drops the part of a
  line it already read when a signal interrupts it. Windows: the console's keys
  are polled (``msvcrt``) with echo and Backspace. Stdin that is not a terminal (piped; tests'
  input functions) is read on a helper thread, one pending call per input
  function: a call left pending by a prompt that timed out is not repeated,
  and the line it returns goes to the next prompt only if it arrived after
  that prompt was shown (an earlier one is dropped as typed ahead). Nothing is
  flushed there: there is no terminal buffer.
- *A stop wins.* An operator stop raises ``RunInterrupted`` out of ``ask``, also
  when the deadline passes or an answer is read at the same moment: it is checked
  again after every read, before the answer is used.

``Asked`` reports the outcome, the answer as read, how many times the prompt
was asked again, and whether typed-ahead input was discarded (None when stdin
was not a terminal); the audit entries keep the last two.

**One-time code.** In a run with a control folder (``op06d.control``), the run brief
and each approval are answered with a code instead of ``run`` or ``y``, so that a grant
comes from someone who reads this terminal. ``ask_code`` makes one from ``CODE_ALPHABET``
for each prompt, shows it only in that prompt, and reads through the same loop as
``ask``. Enter, ``n``, ``no``, ``exit``, EOF, the timeout and ``CODE_ATTEMPTS`` wrong codes
keep the safe outcome. ``CodeAsked`` says how it ended and holds neither the code nor
what was typed.

**Line editing.** On a terminal, ``op06d run`` and ``op06d runs --close`` call
``enable_line_editing`` before their prompts: Python's ``readline`` module
(where it imports; not on Windows) then gives ``input()`` visible Backspace,
Delete and cursor keys. Its history is off, so the Up key cannot recall an
earlier ``run`` or ``y``. Where the keys still reach the program as characters
(no ``readline``, or a terminal whose erase character differs from the
keyboard's), the answer has them applied (``apply_erase``). After every read
the terminal settings from before it are put back, so a read that timed out or
was stopped inside ``readline`` does not leave the terminal without echo.

**Say back.** ``ConsoleApprover.last_answer`` holds the answer as read (after
those edits; None for no answer), and ``say_answer`` formats an answer for a
console line or an audit reason: printable, quoted, at most ``ANSWER_CHARS``
characters.
"""

from __future__ import annotations

import hmac
import os
import queue
import secrets
import select
import signal
import sys
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Collection

from op06d import interrupt
from op06d.activity import ANSWER_CHARS, clean, clip_answer, say_answer
from op06d.redaction import scrub_text
from op06d.tools import ApprovalHook, ApprovalRequest

__all__ = ["ANSWER_CHARS", "Asked", "CodeAsked", "ConsoleApprover", "apply_erase", "ask", "ask_code", "clip_answer",
           "enable_line_editing", "say_answer"]

APPROVE_ANSWERS = frozenset({"y", "yes", "n", "no"})
_YES = {"y", "yes"}
CODE_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"  # no 0, 1, I, L or O
CODE_CHARS = 6
CODE_ATTEMPTS = 3
CODE_DECLINES = frozenset({"n", "no", "exit"})
DIGEST_SHOWN = 12  # how much of a request's digest a prompt shows
_SLICE_S = 0.25  # the longest wait between checks, so a stop or the deadline is seen promptly
_TICK_S = 0.1  # the same, for a read of a POSIX terminal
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


@dataclass(frozen=True)
class Asked:
    """How a prompt ended. ``outcome``: ``accepted`` (``line`` is one of the
    prompt's answers), ``empty`` (Enter), ``eof`` or ``timeout``. ``line``: the
    last answer as read, after Backspace/Delete, also one that was not accepted
    before EOF or the timeout (None when nothing was answered).
    ``reasks``: how many times the prompt was asked again after an answer it
    does not accept. ``discarded``: whether input typed before the prompt was
    shown was thrown away (None: stdin was not a terminal, nothing to discard)."""
    outcome: str
    line: str | None
    reasks: int = 0
    discarded: bool | None = None

    @property
    def word(self) -> str:
        """The accepted answer, trimmed and lower-case ("" when none was accepted)."""
        return self.line.strip().lower() if self.outcome == "accepted" and self.line is not None else ""

    def audit(self) -> dict[str, Any]:
        """The fields an audit entry keeps beside ``answer_read``."""
        return {"typed_ahead_discarded": self.discarded, "reasks": self.reasks}


@dataclass(frozen=True)
class CodeAsked:
    """How a prompt for a one-time code ended. ``outcome``: ``accepted``,
    ``declined`` (``n``, ``no`` or ``exit``), ``empty`` (Enter), ``eof``,
    ``timeout`` or ``wrong_codes``. ``attempts``: how many codes were typed, the
    right one included. What was typed is not kept."""
    outcome: str
    attempts: int = 0
    discarded: bool | None = None

    @property
    def code_ok(self) -> bool:
        return self.outcome == "accepted"

    def audit(self) -> dict[str, Any]:
        """The fields an audit entry keeps."""
        return {"code_ok": self.code_ok, "attempts": self.attempts, "outcome": self.outcome,
                "typed_ahead_discarded": self.discarded}


class _TimedOut(Exception):
    """Raised between two slices of a POSIX terminal read, to end it at the deadline."""


def _check(deadline: float) -> None:
    """Between two slices of a read: a stop first, then the deadline."""
    interrupt.checkpoint()
    if time.monotonic() >= deadline:
        raise _TimedOut


class _PosixTerminal:
    """stdin as a POSIX terminal, read on the main thread (see the module docstring)."""

    terminal = True

    def __init__(self, fd: int, write: Callable[[str], None]) -> None:
        self._fd = fd
        self._write = write

    def discard(self) -> bool:
        with interrupt.polled():  # a stop never leaves the terminal's settings changed
            return self._discard()

    def _discard(self) -> bool:
        """Throw away what was typed before the prompt; True if there was anything.
        Pending bytes, including an unfinished line, are read without waiting (the
        canonical line buffer is opened up for that), then the input queue is flushed."""
        import termios

        found = False
        try:
            attrs = termios.tcgetattr(self._fd)
            raw = list(attrs)
            raw[3] = attrs[3] & ~termios.ICANON
            raw[6] = list(attrs[6])
            raw[6][termios.VMIN] = 0
            raw[6][termios.VTIME] = 0
            termios.tcsetattr(self._fd, termios.TCSANOW, raw)
            try:
                while os.read(self._fd, 4096):
                    found = True
            except OSError:
                pass
            finally:
                termios.tcsetattr(self._fd, termios.TCSANOW, attrs)
        except Exception:
            pass
        try:
            termios.tcflush(self._fd, termios.TCIFLUSH)
        except Exception:
            pass
        return found

    def read(self, prompt: str | None, asked_at: float, deadline: float) -> tuple[str | None, str]:
        if deadline - time.monotonic() <= 0:
            return None, "timeout"
        with interrupt.polled():  # a stop is raised by the checks below, never during the clean-up
            state = _terminal_state()
            try:
                line = self._edited(prompt, deadline) if _line_editing else self._plain(prompt, deadline)
            except _TimedOut:
                self._write("\n")
                return None, "timeout"
            except Exception:  # EOF, or the read failed: no answer
                return None, "eof"
            finally:
                # After an answer this changes nothing; after a timeout or a stop, readline may
                # have left the terminal in its raw mode (no echo).
                _restore_terminal(state)
            return line, "line"

    def _edited(self, prompt: str | None, deadline: float) -> str:
        """``input()`` through readline, under the repeating timer."""
        reading = True

        def tick(signum: int, frame: object) -> None:
            if reading:
                _check(deadline)

        previous = signal.signal(signal.SIGALRM, tick)
        try:
            signal.setitimer(signal.ITIMER_REAL, _TICK_S, _TICK_S)
            return input(prompt) if prompt is not None else input()
        finally:
            reading = False  # first: a tick from here on raises nothing
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)

    def _plain(self, prompt: str | None, deadline: float) -> str:
        """A line as the terminal delivers it, waited for in slices."""
        if prompt is not None:
            self._write(prompt)
        sys.stdout.flush()
        typed = b""
        while b"\n" not in typed:
            _check(deadline)
            wait = max(0.0, min(_TICK_S, deadline - time.monotonic()))
            if not select.select([self._fd], [], [], wait)[0]:
                continue
            chunk = os.read(self._fd, 4096)
            if not chunk:  # Ctrl+D: ends the input, or the line if part of one was read
                break
            typed += chunk
        if not typed:
            raise EOFError
        return typed.split(b"\n", 1)[0].decode(sys.stdin.encoding, sys.stdin.errors or "strict")


class _WindowsConsole:
    """stdin as a Windows console, polled on the calling thread (see the module docstring)."""

    terminal = True

    def __init__(self, write: Callable[[str], None], console: Any = None) -> None:
        if console is None:
            import msvcrt as console
        self._con = console
        self._write = write

    def discard(self) -> bool:
        found = False
        while self._con.kbhit():
            self._con.getwch()
            found = True
        return found

    def read(self, prompt: str | None, asked_at: float, deadline: float) -> tuple[str | None, str]:
        if prompt is not None:
            self._write(prompt)
        typed: list[str] = []
        while True:
            interrupt.checkpoint()
            while self._con.kbhit():
                ch = self._con.getwch()
                if ch in ("\r", "\n"):
                    self._write("\n")
                    return "".join(typed), "line"
                if ch in ("\x00", "\xe0"):  # a function or cursor key: its second code follows
                    self._con.getwch()
                elif ch == "\x03":  # Ctrl+C read as a key: the stop it would have been
                    signal.raise_signal(signal.SIGINT)
                elif ch == "\x1a":  # Ctrl+Z: end of input
                    self._write("\n")
                    return None, "eof"
                elif ch in _ERASE:
                    if typed:
                        typed.pop()
                        self._write("\b \b")
                elif ch.isprintable():
                    typed.append(ch)
                    self._write(ch)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._write("\n")
                return None, "timeout"
            time.sleep(min(remaining, 0.05))


_pending: dict[Any, "_FunctionSource"] = {}
_pending_lock = threading.Lock()


class _FunctionSource:
    """An input function (piped stdin, a test's fake) read on a helper thread,
    with at most one call pending per function (see the module docstring)."""

    terminal = False

    def __init__(self, fn: Callable[..., str]) -> None:
        self._fn = fn
        self._lines: "queue.Queue[tuple[float, str | None, str]]" = queue.Queue()
        self._calling = False

    @classmethod
    def of(cls, fn: Callable[..., str]) -> "_FunctionSource":
        with _pending_lock:
            return _pending.get(fn) or cls(fn)

    def discard(self) -> None:
        return None

    def _call(self, prompt: str | None) -> None:
        try:
            line, how = (self._fn(prompt) if prompt is not None else self._fn()), "line"
        except BaseException:  # EOF, an error, or a signal ending the read: no answer
            line, how = None, "eof"
        with _pending_lock:
            self._calling = False
            if _pending.get(self._fn) is self:
                del _pending[self._fn]
            self._lines.put((time.monotonic(), line, how))

    def read(self, prompt: str | None, asked_at: float, deadline: float) -> tuple[str | None, str]:
        while True:
            with _pending_lock:
                if not self._calling:
                    self._calling = True
                    _pending[self._fn] = self
                    threading.Thread(target=self._call, args=(prompt,), daemon=True,
                                     name="op06d-prompt-read").start()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None, "timeout"
            interrupt.checkpoint()
            try:
                at, line, how = self._lines.get(timeout=min(remaining, _SLICE_S))
            except queue.Empty:
                continue
            if at >= asked_at:
                return (line if isinstance(line, str) else None), how
            # Returned before this prompt was shown: typed ahead, dropped.


def _source(input_fn: Callable[..., str] | None, write: Callable[[str], None]) -> Any:
    """Where the answer is read from: the terminal itself when no input function is
    given and stdin is one (on the main thread), otherwise the input function."""
    if input_fn is None:
        try:
            tty = sys.stdin is not None and os.isatty(sys.stdin.fileno())
        except (OSError, ValueError, AttributeError):
            tty = False
        if tty and threading.current_thread() is threading.main_thread():
            if os.name == "nt":
                return _WindowsConsole(write)
            if hasattr(signal, "setitimer"):
                return _PosixTerminal(sys.stdin.fileno(), write)
        return _FunctionSource.of(input)
    return _FunctionSource.of(input_fn)


class _Prompt:
    """One prompt's reads, all within one deadline: what every prompt of op06d
    shares (typed-ahead input discarded, a stop wins, the erase keys applied)."""

    def __init__(self, timeout: float, write: Callable[[str], None], input_fn: Callable[..., str] | None,
                 prompt_in_input: bool, source: Any) -> None:
        self._src = source if source is not None else _source(input_fn, write)
        self._write = write
        self._in_input = prompt_in_input
        self.deadline = time.monotonic() + float(timeout)
        self.discarded: bool | None = None

    def read(self, shown: str) -> tuple[str | None, str]:
        """Show ``shown`` and read one answer: ``(answer, "line")``, or
        ``(None, "eof" or "timeout")``."""
        asked_at = time.monotonic()
        found = self._src.discard()
        if found is not None:
            self.discarded = bool(self.discarded) or found
        if self._in_input:
            above, newline, last = shown.rpartition("\n")
            if newline:  # libedit counts columns across a newline and wraps in the wrong place
                self._write(above + newline)
            line, how = self._src.read(last, asked_at, self.deadline)
        else:
            self._write(shown)
            line, how = self._src.read(None, asked_at, self.deadline)
        interrupt.checkpoint()  # a stop wins over the answer, EOF and the timeout
        if how != "line" or line is None:
            return None, how if how in ("eof", "timeout") else "eof"
        return apply_erase(line), "line"


def ask(text: str, *, accepted: Collection[str], again: str, timeout: float,
        write: Callable[[str], None], input_fn: Callable[..., str] | None = None,
        prompt_in_input: bool = False, source: Any = None) -> Asked:
    """Ask ``text`` until the answer is one of ``accepted`` (compared trimmed and
    lower-case), Enter, EOF, or ``timeout`` seconds have passed in all. Before
    each prompt, input typed ahead on a terminal is discarded. An answer that is
    not accepted is said back, followed by ``again``, and the prompt is asked
    again. ``write`` shows a prompt; with ``prompt_in_input`` the prompt is passed
    to the read instead (``input(prompt)``, so ``readline`` knows where the answer
    starts); of a prompt with several lines only the last one is, and ``write``, which
    must then write to stdout as ``input`` does and flush, shows the lines above it.
    ``input_fn`` None reads stdin; ``source`` is a test's stand-in."""
    words = {a.lower() for a in accepted}
    prompt = _Prompt(timeout, write, input_fn, prompt_in_input, source)
    reasks = 0
    last: str | None = None  # the last answer read, kept when a re-asked prompt then times out
    shown = text
    while True:
        line, how = prompt.read(shown)
        if line is None:
            return Asked(how, last, reasks, prompt.discarded)
        last = line
        word = line.strip().lower()
        if not word:
            return Asked("empty", line, reasks, prompt.discarded)
        if word in words:
            return Asked("accepted", line, reasks, prompt.discarded)
        if time.monotonic() >= prompt.deadline:
            return Asked("timeout", line, reasks, prompt.discarded)
        reasks += 1
        shown = f"not accepted{say_answer(line)}; {again}"


def _new_code() -> str:
    return "".join(secrets.choice(CODE_ALPHABET) for _ in range(CODE_CHARS))


def ask_code(text: Callable[[str], str], *, again: str, timeout: float, write: Callable[[str], None],
             input_fn: Callable[..., str] | None = None, prompt_in_input: bool = False,
             source: Any = None) -> CodeAsked:
    """Ask for a new one-time code, shown in ``text(code)``, until it is typed (in
    any case), the prompt is declined, or ``timeout`` seconds have passed in all.
    The code ends with this call. ``again`` follows the line that says a code was
    wrong. A failure to show or read the prompt is no answer. The other
    arguments are those of ``ask``."""
    code = _new_code()
    attempts = 0
    prompt: _Prompt | None = None
    try:
        prompt = _Prompt(timeout, write, input_fn, prompt_in_input, source)
        shown = text(code)
        while True:
            line, how = prompt.read(shown)
            if line is None:
                return CodeAsked(how, attempts, prompt.discarded)
            word = line.strip()
            if not word:
                return CodeAsked("empty", attempts, prompt.discarded)
            if word.lower() in CODE_DECLINES:
                return CodeAsked("declined", attempts, prompt.discarded)
            attempts += 1
            if hmac.compare_digest(word.upper().encode("utf-8", "replace"), code.encode("ascii")):
                return CodeAsked("accepted", attempts, prompt.discarded)
            if attempts >= CODE_ATTEMPTS:
                return CodeAsked("wrong_codes", attempts, prompt.discarded)
            if time.monotonic() >= prompt.deadline:
                return CodeAsked("timeout", attempts, prompt.discarded)
            shown = f"wrong code ({attempts} of {CODE_ATTEMPTS})\n{again}"
    except Exception:  # not raised on: an error could carry the prompt's text, and with it the code
        return CodeAsked("eof", attempts, prompt.discarded if prompt is not None else None)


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
        input_fn: Callable[[], str] | None = None,
        print_fn: Callable[[str], None] = print,
        code: bool = False,
    ) -> None:
        """``code``: ask for a one-time code instead of y or n. ``last_answer``
        then stays None, and ``last_asked`` is a ``CodeAsked``."""
        self._timeout = float(timeout)
        self._input = input_fn  # None: stdin (a terminal, when this approver is chosen)
        self._print = print_fn
        self._code = code
        self.last_answer: str | None = None  # the last answer as read; None for no answer
        self.last_asked: Asked | CodeAsked | None = None  # how the last prompt ended

    def approve(self, request: ApprovalRequest) -> bool:
        self.last_answer = None
        self.last_asked = None
        if self._code:
            by_code = ask_code(lambda code: self._render_code(request, code),
                               again="type the code shown above to approve (n or Enter denies): ",
                               timeout=self._timeout, write=self._print, input_fn=self._input)
            self.last_asked = by_code
            return by_code.code_ok
        try:
            asked = ask(self._render(request), accepted=APPROVE_ANSWERS,
                        again="answer y or n (Enter denies). Approve? [y/N]: ",
                        timeout=self._timeout, write=self._print, input_fn=self._input)
        except Exception:
            return False
        self.last_asked = asked
        self.last_answer = asked.line
        return asked.word in _YES

    def _render(self, request: ApprovalRequest) -> str:
        return (self._describe(request)
                + f"Approve? [y/N] (y or n; times out after {self._timeout:.0f}s and denies): ")

    def _render_code(self, request: ApprovalRequest, code: str) -> str:
        return (self._describe(request)
                + f"digest    : {request.request_digest[:DIGEST_SHOWN]}\n"
                f"code      : {code}\n"
                f"No answer within {self._timeout:.0f}s denies.\n"
                "Approve? Type the code (n or Enter denies): ")

    def _describe(self, request: ApprovalRequest) -> str:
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
        )
