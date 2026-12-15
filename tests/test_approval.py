# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for the operator prompts (op06d.approval): ConsoleApprover's default-deny behaviour,
explicit yes/no, EOF and the timeout; ask's re-asking, its discarding of typed-ahead input and
its readers (an input function on a helper thread, the Windows console, a POSIX terminal
driven through a pty), with no reader left behind once a prompt ends."""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path

import pytest

import op06d.approval as approval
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


class Pty:
    def __init__(self, tmp_path, mode, timeout):
        import pty

        script = tmp_path / "child.py"
        script.write_text(CHILD, encoding="utf-8")
        self.master, slave = pty.openpty()
        env = dict(os.environ, TERM="dumb")
        self.proc = subprocess.Popen([sys.executable, str(script), str(ROOT / "src"), mode, str(timeout)],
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

    def start(timeout=5):
        child = Pty(tmp_path, request.param, timeout)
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
