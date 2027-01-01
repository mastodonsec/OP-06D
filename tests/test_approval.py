# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for the operator prompts (op06d.approval): ConsoleApprover's default-deny behaviour,
explicit yes/no, EOF and the timeout; ask's re-asking, its discarding of typed-ahead input and
its readers (an input function on a helper thread, the Windows console, a POSIX terminal
driven through a pty), with no reader left behind once a prompt ends."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import textwrap
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

import op06d.approval as approval
from op06d import interrupt
from op06d.approval import ConsoleApprover, apply_erase, ask
from op06d.tools import ApprovalRequest, Risk

ROOT = Path(__file__).resolve().parents[1]


def _answers(*lines):
    """An input function giving these lines, then Enter forever."""
    it = iter(lines)
    return lambda *prompt: next(it, "")


def _request(**overrides) -> ApprovalRequest:
    base = dict(
        iteration=1, tool="nmap", target="172.31.77.11",
        parameters={"profile": "aggressive"}, risk=Risk.INTRUSIVE, reason="test request",
    )
    base.update(overrides)
    return ApprovalRequest(**base)


def test_explicit_yes_approves():
    approver = ConsoleApprover(timeout=5, input_fn=lambda: "y", print_fn=lambda s: None)
    assert approver.approve(_request()) is True


def test_explicit_yes_full_word_approves():
    approver = ConsoleApprover(timeout=5, input_fn=lambda: "YES", print_fn=lambda s: None)
    assert approver.approve(_request()) is True


def test_explicit_no_denies():
    approver = ConsoleApprover(timeout=5, input_fn=lambda: "n", print_fn=lambda s: None)
    assert approver.approve(_request()) is False


def test_empty_line_denies():
    approver = ConsoleApprover(timeout=5, input_fn=lambda: "", print_fn=lambda s: None)
    assert approver.approve(_request()) is False


def test_an_answer_it_does_not_accept_is_asked_again_and_then_y_approves():
    printed: list[str] = []
    approver = ConsoleApprover(timeout=5, input_fn=_answers("garbage", "y"), print_fn=printed.append)
    assert approver.approve(_request()) is True
    assert approver.last_asked.reasks == 1 and approver.last_answer == "y"
    assert printed[1] == 'not accepted (answer: "garbage"); answer y or n (Enter denies). Approve? [y/N]: '


@pytest.mark.parametrize("typed", [("garbage", ""), ("sure whatever", "no"), ("ok", "nope", "N")])
def test_garbage_never_approves(typed):
    approver = ConsoleApprover(timeout=5, input_fn=_answers(*typed), print_fn=lambda s: None)
    assert approver.approve(_request()) is False
    assert approver.last_asked.reasks == len(typed) - 1


def test_garbage_until_the_timeout_denies_within_it():
    approver = ConsoleApprover(timeout=0.5, input_fn=lambda: time.sleep(0.05) or "maybe", print_fn=lambda s: None)
    started = time.monotonic()
    assert approver.approve(_request()) is False
    assert time.monotonic() - started < 2 and approver.last_asked.outcome == "timeout"
    assert approver.last_asked.reasks >= 1


@pytest.mark.parametrize("typed", [" Y ", "yes", "YES", "\tyEs\t"])
def test_yes_is_compared_trimmed_and_case_insensitive(typed):
    assert ConsoleApprover(timeout=5, input_fn=lambda: typed, print_fn=lambda s: None).approve(_request())


# Backspace (^H) and Delete (^?) that reach the prompt as characters, as they do in a
# container TTY whose erase character differs from the keyboard's.
@pytest.mark.parametrize("typed, approved", [
    ("n\by", True), ("n\x7fy", True), ("nope\b\b\b\byes", True), ("yx\b", True),
    ("y\b", False), ("y\x7f", False), ("yes\b", False), ("y\bn", False), ("\b\by", True),
    ("\b", False),
])
def test_backspace_and_delete_are_applied_before_the_answer_is_read(typed, approved):
    approver = ConsoleApprover(timeout=5, input_fn=_answers(typed), print_fn=lambda s: None)
    assert approver.approve(_request()) is approved


@pytest.mark.parametrize("raw, text", [
    ("rnu\b\b\brun", "run"), ("EXIT\b\b\b\brun", "run"), ("ab\x7fc", "ac"), ("\b\x7fa", "a"),
    ("abc", "abc"), ("", ""), ("a\b\b\b", ""),
])
def test_apply_erase(raw, text):
    assert apply_erase(raw) == text


def test_eof_denies():
    def raise_eof():
        raise EOFError

    approver = ConsoleApprover(timeout=5, input_fn=raise_eof, print_fn=lambda s: None)
    assert approver.approve(_request()) is False


def test_timeout_denies():
    def blocking_input():
        time.sleep(5)  # much longer than the approver's timeout below
        return "y"

    approver = ConsoleApprover(timeout=0.05, input_fn=blocking_input, print_fn=lambda s: None)
    started = time.monotonic()
    result = approver.approve(_request())
    elapsed = time.monotonic() - started

    assert result is False
    assert elapsed < 1.0  # it did not wait for the blocking input to return


def test_any_exception_while_prompting_denies():
    approver = ConsoleApprover(timeout=5, input_fn=lambda: "y", print_fn=lambda s: 1 / 0)
    assert approver.approve(_request()) is False


def test_prompt_shows_redacted_parameters_not_a_raw_secret():
    seen: list[str] = []
    request = _request(parameters={"api_token": "[REDACTED]"})
    approver = ConsoleApprover(timeout=5, input_fn=lambda: "n", print_fn=seen.append)
    approver.approve(request)
    rendered = "\n".join(seen)
    assert "[REDACTED]" in rendered
    assert "api_token" in rendered


# --- line editing -----------------------------------------------------------------------------

def test_line_editing_imports_readline_with_history_off(monkeypatch):
    import sys
    import types

    import op06d.approval as approval

    calls = []
    fake = types.SimpleNamespace(set_auto_history=lambda on: calls.append(("auto", on)),
                                 clear_history=lambda: calls.append(("clear",)))
    monkeypatch.setitem(sys.modules, "readline", fake)
    monkeypatch.setattr(approval, "_line_editing", None)
    assert approval.enable_line_editing() is True
    assert calls == [("auto", False), ("clear",)]
    assert approval.enable_line_editing() is True and len(calls) == 2  # once only


def test_without_readline_the_erase_fallback_still_applies(monkeypatch):
    import sys

    import op06d.approval as approval

    monkeypatch.setitem(sys.modules, "readline", None)  # import readline raises ImportError
    monkeypatch.setattr(approval, "_line_editing", None)
    assert approval.enable_line_editing() is False
    approver = ConsoleApprover(timeout=5, input_fn=lambda: "n\x7fy", print_fn=lambda s: None)
    assert approver.approve(_request()) is True and approver.last_answer == "y"


def test_a_reader_ended_by_a_signal_is_no_answer():
    def interrupted():
        raise KeyboardInterrupt  # what input() raises when readline gives up on a signal

    asked = ask("? ", accepted={"y"}, again="? ", timeout=5, write=lambda s: None, input_fn=interrupted)
    assert asked.outcome == "eof" and asked.line is None


def test_last_answer_is_none_without_an_answer():
    approver = ConsoleApprover(timeout=0.2, input_fn=lambda: time.sleep(2) or "y", print_fn=lambda s: None)
    approver.last_answer = "stale"
    assert approver.approve(_request()) is False and approver.last_answer is None


# --- ask: discarding typed-ahead input, re-asks, the overall timeout ----------------------------

class FakeTerminal:
    """A terminal source: ``ahead`` is what was typed before each prompt, ``lines`` the answers."""
    terminal = True

    def __init__(self, ahead, lines):
        self.ahead, self.lines, self.events = list(ahead), list(lines), []

    def discard(self):
        found = self.ahead.pop(0) if self.ahead else ""
        self.events.append(("discard", found))
        return bool(found)

    def read(self, prompt, asked_at, deadline):
        self.events.append(("read", prompt))
        return (self.lines.pop(0), "line") if self.lines else (None, "timeout")


def test_typed_ahead_input_is_discarded_before_each_prompt_is_shown():
    shown: list[str] = []
    term = FakeTerminal(ahead=["y\n", "run\n"], lines=["what", "n"])
    asked = ask("Approve? ", accepted={"y", "n"}, again="y or n: ", timeout=5,
                write=lambda s: (shown.append(s), term.events.append(("show", s))), source=term)
    assert asked.outcome == "accepted" and asked.word == "n" and asked.reasks == 1 and asked.discarded is True
    assert [e[0] for e in term.events] == ["discard", "show", "read", "discard", "show", "read"]


def test_discarded_is_false_when_nothing_was_typed_ahead():
    asked = ask("? ", accepted={"y"}, again="? ", timeout=5, write=lambda s: None,
                source=FakeTerminal(ahead=[], lines=["y"]))
    assert asked.discarded is False and asked.reasks == 0


def test_with_the_prompt_in_the_read_it_goes_to_the_read_not_to_write():
    term = FakeTerminal(ahead=[], lines=["x", "y"])
    ask("Q? ", accepted={"y"}, again="again: ", timeout=5, write=lambda s: pytest.fail("written"),
        prompt_in_input=True, source=term)
    assert [e for e in term.events if e[0] == "read"] == [("read", "Q? "),
                                                          ("read", 'not accepted (answer: "x"); again: ')]


def test_only_the_last_line_of_a_prompt_goes_to_the_read():
    term = FakeTerminal(ahead=["y\n"], lines=["y"])
    ask("one\ntwo\nQ? ", accepted={"y"}, again="again: ", timeout=5,
        write=lambda s: term.events.append(("show", s)), prompt_in_input=True, source=term)
    assert term.events == [("discard", "y\n"), ("show", "one\ntwo\n"), ("read", "Q? ")]


@pytest.mark.parametrize("lines, outcome", [([""], "empty"), (["  "], "empty"), ([], "timeout")])
def test_empty_and_timeout_end_the_prompt(lines, outcome):
    asked = ask("? ", accepted={"y"}, again="? ", timeout=5, write=lambda s: None,
                source=FakeTerminal(ahead=[], lines=lines))
    assert asked.outcome == outcome and asked.reasks == 0


def test_eof_ends_the_prompt():
    def eof():
        raise EOFError

    assert ask("? ", accepted={"y"}, again="? ", timeout=5, write=lambda s: None, input_fn=eof).outcome == "eof"


# --- the input-function reader: no stale reader ------------------------------------------------

def test_after_a_timed_out_prompt_a_line_typed_later_reaches_the_next_prompt():
    typed = threading.Event()
    calls: list[int] = []

    def slow_input():
        calls.append(1)
        typed.wait(10)
        return "y"

    first = ask("1? ", accepted={"y"}, again="? ", timeout=0.2, write=lambda s: None, input_fn=slow_input)
    assert first.outcome == "timeout"
    timer = threading.Timer(0.3, typed.set)  # the operator answers once the second prompt is up
    timer.start()
    second = ask("2? ", accepted={"y"}, again="? ", timeout=5, write=lambda s: None, input_fn=slow_input)
    timer.join()
    assert second.outcome == "accepted" and second.word == "y"
    assert len(calls) == 1  # the first prompt's pending read was reused, not doubled


def test_a_line_that_arrived_between_prompts_is_dropped_as_typed_ahead():
    release = threading.Event()
    lines = iter(["y", "n"])

    def slow_input():
        release.wait(10)
        return next(lines)

    assert ask("1? ", accepted={"y", "n"}, again="? ", timeout=0.2, write=lambda s: None,
               input_fn=slow_input).outcome == "timeout"
    release.set()  # "y" arrives while no prompt is shown
    time.sleep(0.2)
    second = ask("2? ", accepted={"y", "n"}, again="? ", timeout=5, write=lambda s: None, input_fn=slow_input)
    assert second.word == "n"


# --- the Windows console reader (a fake msvcrt) ------------------------------------------------

class FakeConsole:
    def __init__(self, keys=""):
        self.keys = list(keys)
        self.later: list[tuple[float, str]] = []

    def type_at(self, delay, keys):
        self.later.append((time.monotonic() + delay, keys))

    def _arrive(self):
        now = time.monotonic()
        for item in [i for i in self.later if i[0] <= now]:
            self.later.remove(item)
            self.keys.extend(item[1])

    def kbhit(self):
        self._arrive()
        return bool(self.keys)

    def getwch(self):
        return self.keys.pop(0)


def test_windows_console_typed_ahead_keys_are_discarded_and_the_answer_is_typed_after():
    console = FakeConsole("y\r")
    echoed: list[str] = []
    source = approval._WindowsConsole(echoed.append, console)
    console.type_at(0.1, "n\x08y\xe0K\r")  # n, Backspace, y, a cursor key (two codes), Enter
    asked = ask("? ", accepted={"y", "n"}, again="? ", timeout=5, write=echoed.append, source=source)
    assert asked.discarded is True and asked.word == "y" and asked.line == "y"
    assert "".join(echoed) == "? n\b \by\n"  # the cursor key is neither echoed nor typed


def test_windows_console_times_out_and_ctrl_z_is_eof():
    source = approval._WindowsConsole(lambda s: None, FakeConsole())
    assert ask("? ", accepted={"y"}, again="? ", timeout=0.2, write=lambda s: None, source=source).outcome == "timeout"
    console = FakeConsole()
    console.type_at(0.05, "\x1a")
    source = approval._WindowsConsole(lambda s: None, console)
    assert ask("? ", accepted={"y"}, again="? ", timeout=5, write=lambda s: None, source=source).outcome == "eof"


def test_windows_console_re_asks_on_garbage():
    console = FakeConsole()
    source = approval._WindowsConsole(lambda s: None, console)
    console.type_at(0.05, "maybe\r")
    console.type_at(0.3, "yes\r")
    asked = ask("? ", accepted={"y", "yes"}, again="? ", timeout=5, write=lambda s: None, source=source)
    assert asked.word == "yes" and asked.reasks == 1 and asked.discarded is False


# --- an operator stop around a prompt ---------------------------------------------------------

@pytest.fixture
def stop():
    controller = interrupt.StopController(force_exit=lambda code: None)
    with controller.active():
        yield controller


def _flag(controller):
    """What a signal leaves behind when nothing was raised for it."""
    controller.requested = interrupt.Stop(signal.SIGINT, datetime.now(timezone.utc))


def test_a_signal_between_the_check_and_the_region_raises(stop, monkeypatch):
    real = stop.check

    def check_then_signal():
        real()
        monkeypatch.setattr(stop, "check", real)
        signal.raise_signal(signal.SIGINT)

    monkeypatch.setattr(stop, "check", check_then_signal)
    with pytest.raises(interrupt.RunInterrupted):
        with stop.interruptible():
            pytest.fail("the region was entered after a stop")
    assert stop._depth == 0


def test_a_polled_part_raises_a_stop_only_at_its_end(stop):
    reached = []
    with pytest.raises(interrupt.RunInterrupted):
        with stop.interruptible():
            with stop.polled():
                signal.raise_signal(signal.SIGINT)
                reached.append("clean-up")
            reached.append("after")
    assert reached == ["clean-up"] and stop._depth == 0


@pytest.mark.parametrize("read", [("y", "line"), ("run", "line"), ("", "line"), ("what", "line"),
                                  (None, "timeout"), (None, "eof")])
def test_a_stop_wins_over_what_the_read_returns(stop, read):
    class Source(FakeTerminal):
        def read(self, prompt, asked_at, deadline):
            _flag(stop)
            return read

    with pytest.raises(interrupt.RunInterrupted):
        ask("? ", accepted={"y", "run"}, again="? ", timeout=5, write=lambda s: None, source=Source([], []))


def test_a_requested_stop_ends_the_windows_console_wait(stop):
    source = approval._WindowsConsole(lambda s: _flag(stop), FakeConsole())  # after the prompt is shown
    started = time.monotonic()
    with pytest.raises(interrupt.RunInterrupted):
        source.read("? ", started, started + 5)
    assert time.monotonic() - started < 1


def test_a_requested_stop_ends_the_wait_for_an_input_function(stop):
    release = threading.Event()

    def blocked():
        _flag(stop)
        release.wait(10)
        return "y"

    started = time.monotonic()
    try:
        with pytest.raises(interrupt.RunInterrupted):
            ask("? ", accepted={"y"}, again="? ", timeout=5, write=lambda s: None, input_fn=blocked)
        assert time.monotonic() - started < 1
    finally:
        release.set()


# --- a POSIX terminal, through a pty ----------------------------------------------------------

CHILD = textwrap.dedent("""
    import sys, time
    sys.path.insert(0, sys.argv[1])
    from op06d import approval, interrupt
    if sys.argv[2] == "readline":
        approval.enable_line_editing()
    timeout = float(sys.argv[3])
    def one(label):
        print(f"{label} SLEEPING", flush=True)
        time.sleep(1.0)
        asked = approval.ask(f"{label} ASK? ", accepted={"y", "n"}, again=f"{label} AGAIN? ", timeout=timeout,
                             write=lambda s: print(s, end="", flush=True))
        print(f"{label} RESULT {asked.outcome} {asked.line!r} reasks={asked.reasks} discarded={asked.discarded}",
              flush=True)
    stop = interrupt.StopController(force_exit=lambda code: None)
    try:
        with stop.active(), stop.interruptible():
            one("A")
            one("B")
    except interrupt.RunInterrupted:
        print("STOPPED", flush=True)
""")


# A stop in one exact window. ``unwoken``: the signal is handled by another thread, so it sets
# Python's flag without interrupting the main thread's read; with the long switch interval that
# thread runs only once the main thread is in a blocking call. ``discard``: the signal lands while
# the typed-ahead input is read with the terminal's settings changed. ``close``: no controller, as
# in ``op06d runs --close``.
STOP_CHILD = textwrap.dedent("""
    import os, signal, sys, termios, threading, time
    sys.path.insert(0, sys.argv[1])
    from op06d import approval, interrupt
    if sys.argv[2] == "readline":
        approval.enable_line_editing()
    timeout, case, signum = float(sys.argv[3]), sys.argv[4], getattr(signal, sys.argv[5])
    sys.setswitchinterval(1000)
    shown, sent = threading.Event(), []
    main = threading.main_thread().ident

    def signal_from_here():
        shown.wait()
        while sys._current_frames()[main].f_code.co_name not in ("read", "_plain", "_edited"):
            time.sleep(0.001)
        sent.append(time.monotonic())
        signal.pthread_kill(threading.get_ident(), signum)

    def write(text):
        print(text, end="", flush=True)
        shown.set()

    real_read = os.read
    def read_then_signal(fd, size):
        if not sent:
            sent.append(time.monotonic())
            signal.raise_signal(signum)
        return real_read(fd, size)

    if case == "discard":
        os.read = read_then_signal
    else:
        threading.Thread(target=signal_from_here, daemon=True).start()
    before = termios.tcgetattr(0)
    stop = interrupt.StopController(force_exit=lambda code: None)
    def prompt():
        return approval.ask("ASK? ", accepted={"y"}, again="AGAIN? ", timeout=timeout, write=write).outcome
    try:
        if case == "close":
            how = "OUTCOME " + prompt()
        else:
            with stop.active(), stop.interruptible():
                how = "OUTCOME " + prompt()
    except interrupt.RunInterrupted as exc:
        how = "STOPPED " + exc.stop.name
    except KeyboardInterrupt:
        how = "KEYBOARD"
    prompt_ended = time.monotonic() - sent[0] < 1
    print(f"{how} prompt={prompt_ended} terminal={termios.tcgetattr(0) == before} END", flush=True)
""")


class Pty:
    def __init__(self, tmp_path, mode, timeout, code=CHILD, extra=(), columns=None):
        import pty

        script = tmp_path / "child.py"
        script.write_text(code, encoding="utf-8")
        self.master, slave = pty.openpty()
        env = dict(os.environ, TERM="dumb")
        if columns is not None:
            import fcntl
            import struct
            import termios

            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, columns, 0, 0))
            env = {k: v for k, v in env.items() if k not in ("COLUMNS", "LINES")} | {"TERM": "xterm"}
        self.proc = subprocess.Popen([sys.executable, str(script), str(ROOT / "src"), mode, str(timeout), *extra],
                                     stdin=slave, stdout=slave, stderr=slave, env=env, close_fds=True,
                                     start_new_session=True,
                                     preexec_fn=lambda: __import__("fcntl").ioctl(0, __import__("termios").TIOCSCTTY, 0))
        os.close(slave)
        self.out = ""

    def until(self, text, timeout=10):
        import select

        deadline = time.monotonic() + timeout
        while text not in self.out:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError(f"{text!r} not seen in {self.out!r}")
            ready, _, _ = select.select([self.master], [], [], remaining)
            if ready:
                try:
                    chunk = os.read(self.master, 4096)
                except OSError:
                    chunk = b""
                if not chunk:
                    raise AssertionError(f"{text!r} not seen before the end: {self.out!r}")
                self.out += chunk.decode("utf-8", "replace")
        return self.out

    def type(self, text):
        os.write(self.master, text.encode())

    def close(self):
        try:
            self.proc.kill()
        except OSError:
            pass
        self.proc.wait(10)
        os.close(self.master)


posix_only = pytest.mark.skipif(os.name == "nt" or not hasattr(approval.signal, "setitimer"),
                                reason="a POSIX terminal (pty)")


@pytest.fixture(params=["plain", "readline"])
def pty_child(request, tmp_path):
    made = []

    def start(timeout=5, **kw):
        child = Pty(tmp_path, request.param, timeout, **kw)
        made.append(child)
        return child

    yield start
    for child in made:
        child.close()


@posix_only
def test_pty_typed_ahead_text_is_not_taken_as_the_answer(pty_child):
    child = pty_child()
    child.until("A SLEEPING")
    child.type("y\n")       # typed while "a tool runs"
    child.type("half-typ")   # and an unfinished line
    child.until("A ASK? ")
    child.type("n\n")
    out = child.until("A RESULT")
    assert "A RESULT accepted 'n' reasks=0 discarded=True" in child.until("discarded=True")
    assert "half-typn" not in out


@posix_only
def test_pty_garbage_then_y_approves_only_after_the_re_ask(pty_child):
    child = pty_child()
    child.until("A ASK? ")
    child.type("garbage\n")
    child.until('not accepted (answer: "garbage"); A AGAIN? ')
    child.type("y\n")
    assert "A RESULT accepted 'y' reasks=1 discarded=False" in child.until("A RESULT accepted")


@posix_only
def test_pty_after_a_timeout_a_line_typed_later_reaches_the_next_prompt(pty_child):
    child = pty_child(timeout=1)
    child.until("A ASK? ")
    child.until("A RESULT timeout None")
    child.until("B ASK? ")
    child.type("y\n")
    assert "B RESULT accepted 'y' reasks=0" in child.until("B RESULT")


@posix_only
def test_pty_ctrl_c_during_a_prompt_stops_cleanly(pty_child):
    child = pty_child()
    child.until("A ASK? ")
    child.type("\x03")
    out = child.until("STOPPED")
    assert "A RESULT" not in out
    assert child.proc.wait(10) == 0


@posix_only
@pytest.mark.parametrize("case, signum, ended", [
    ("unwoken", "SIGINT", ("STOPPED SIGINT",)), ("unwoken", "SIGTERM", ("STOPPED SIGTERM",)),
    ("discard", "SIGINT", ("STOPPED SIGINT",)),
    # With line editing, input() turns the late Ctrl+C into EOF on Python 3.13 and later. Both
    # mean "not closed" to op06d runs --close.
    ("close", "SIGINT", ("KEYBOARD", "OUTCOME eof")),
])
def test_pty_a_signal_that_does_not_wake_the_read_ends_the_prompt(pty_child, case, signum, ended):
    child = pty_child(code=STOP_CHILD, extra=(case, signum))
    out = child.until(" END")
    assert any(f"{how} prompt=True terminal=True END" in out for how in ended), out


@posix_only
def test_pty_a_line_sent_in_two_parts_is_read_whole(pty_child):
    child = pty_child()
    child.until("A ASK? ")
    child.type("n\x04")  # Ctrl+D hands over the unfinished line without ending it
    time.sleep(0.3)  # several checks pass between the two parts
    child.type("y\n")
    assert 'not accepted (answer: "ny"); A AGAIN? ' in child.until("A AGAIN? ")


# The run brief's and an approval's code prompts on an 80-column terminal. ``input`` is wrapped to
# say, at the end, whether a newline ever reached it.
CODE_CHILD = textwrap.dedent("""
    import builtins, sys
    sys.path.insert(0, sys.argv[1])
    from op06d import approval, interrupt
    from op06d.cli import ask_brief_code
    line_editing = sys.argv[2] == "readline" and approval.enable_line_editing()
    real, prompts = builtins.input, []
    def recorded(*prompt):
        prompts.extend(prompt)
        return real(*prompt)
    builtins.input = recorded
    stop = interrupt.StopController(force_exit=lambda code: None)
    try:
        with stop.active(), stop.interruptible():
            answer = ask_brief_code("1 action(s), plan sha256 0123456789ab", "ab" * 32, timeout=float(sys.argv[3]),
                                    prompt_in_input=line_editing)
        print(f"RESULT {answer.answer} attempts={answer.asked.attempts} newline={any(chr(10) in p for p in prompts)} "
              f"longest={max(map(len, prompts), default=0)} END", flush=True)
    except interrupt.RunInterrupted:
        print("STOPPED END", flush=True)
""")


def _code_prompt(pty_child):
    import fcntl
    import re
    import struct
    import termios

    child = pty_child(timeout=10, code=CODE_CHILD, columns=80)
    assert struct.unpack("HHHH", fcntl.ioctl(child.master, termios.TIOCGWINSZ, b"\0" * 8))[1] == 80
    out = child.until("[EXIT]: ")
    found = re.search(r"digest: abababababab\r\ncode  : ([2-9A-Z]{6})\r\nEXIT / RUN NOW\? ", out)
    assert found, repr(out)
    return child, found[1]


@posix_only
def test_pty_the_code_is_shown_unbroken_and_accepted(pty_child):
    child, code = _code_prompt(pty_child)
    child.type("WRONG2\n")
    child.until("wrong code (1 of 3)\r\n")
    child.until("or exit (Enter EXITs). [EXIT]: ")
    child.type(code.lower() + "\n")
    out = child.until(" END")
    assert "RESULT code attempts=2 newline=False" in out
    assert int(out.split("longest=")[1].split()[0]) < 80


@posix_only
def test_pty_ctrl_c_at_a_code_prompt_stops(pty_child):
    child, _ = _code_prompt(pty_child)
    child.type("\x03")
    assert "STOPPED END" in child.until(" END")
