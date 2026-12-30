# SPDX-License-Identifier: AGPL-3.0-or-later
"""Audit log integrity: one writer per output folder (op06d.writer_lock),
a damaged log refused before anything is sent or written, the explicit
recovery into a new segment, segment-aware verification, and a run that
spans a recovery listed with every segment in the store and the report.
Fake tools; the platform lock calls are mocked where the platform is not
the one running the tests."""

from __future__ import annotations

import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import types
from pathlib import Path

import pytest

import op06d.cli as cli
import op06d.writer_lock as wl
from op06d import audit as audit_mod
from op06d.activity import ActivityStream
from op06d.audit import (
    AuditError,
    AuditLog,
    AuditLogDamaged,
    NothingToRecover,
    inspect_log,
    read_log,
    recover_log,
    verify_log,
)
from op06d.cli import main, run_engagement
from op06d.evidence import EvidenceStore
from test_close_runs import FakeTool, IP, _crashed_run, _db, _engagement, _fail_on_action, _fixed, _rows, _three

ENG_ID = "close-test"
SRC = str(Path(__file__).resolve().parents[1] / "src")


def _out(tmp_path: Path) -> Path:
    return tmp_path / "out"


def _seg(tmp_path: Path, n: int = 1) -> Path:
    name = f"{ENG_ID}.audit.jsonl" if n == 1 else f"{ENG_ID}.audit.{n}.jsonl"
    return _out(tmp_path) / "audit" / name


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _lock_is_free(folder: Path) -> bool:
    try:
        wl.acquire(folder, command="test").release()
    except wl.WriterLockHeld:
        return False
    return True


def _cli_run(tmp_path: Path, monkeypatch, *extra: str) -> int:
    monkeypatch.setattr(cli, "default_tools", lambda eng, **kw: [FakeTool()])
    monkeypatch.setattr(cli, "plan_targets", lambda eng, preview: cli.TargetPlan("once", tuple(_three(eng)), ()))
    return main(["run", "--run-now", "--engagement", str(_engagement(tmp_path)), "--out", str(_out(tmp_path)),
                 "--non-interactive", "--quiet", *extra])


# --- the writer lock ----------------------------------------------------------------------

def test_a_second_writer_is_refused_with_the_holders_record(tmp_path):
    held = wl.acquire(tmp_path, command="op06d run", engagement="acme")
    held.update(run_id="run-1")
    with pytest.raises(wl.WriterLockHeld) as refused:
        wl.acquire(tmp_path, command="op06d run")
    assert refused.value.folder == tmp_path and refused.value.lock_path == tmp_path / "op06d.lock"
    text = str(refused.value)
    assert "held by op06d run" in text and f"pid {os.getpid()}" in text
    assert "engagement acme" in text and "run run-1" in text and "since " in text
    held.release()
    held.release()  # a second release does nothing
    again = wl.acquire(tmp_path, command="op06d runs --close")
    again.release()
    assert wl.describe_holder(wl.read_holder(tmp_path / "op06d.lock")).startswith("last held by op06d runs --close")


def test_the_holder_record_is_information_only(tmp_path):
    # A record left by a holder that is gone (no released_at) does not hold the lock.
    (tmp_path / "op06d.lock").write_text(json.dumps({"command": "op06d run", "pid": 1}), encoding="utf-8")
    wl.acquire(tmp_path, command="op06d run").release()
    assert wl.describe_holder(None) == "the holder has not recorded itself in the lock file yet"
    assert wl.read_holder(tmp_path / "missing") is None


def test_a_holder_that_dies_releases_the_lock_with_its_process(tmp_path):
    code = ("import os, sys; sys.path.insert(0, sys.argv[1]); from op06d import writer_lock as wl; "
            "wl.acquire(sys.argv[2], command='op06d run'); print('held', flush=True); os._exit(9)")
    done = subprocess.run([sys.executable, "-c", code, SRC, str(tmp_path)], capture_output=True, text=True,
                          timeout=60)
    assert done.stdout.strip() == "held" and done.returncode == 9
    holder = wl.read_holder(tmp_path / "op06d.lock")
    assert holder["pid"] != os.getpid() and "released_at" not in holder  # it never released
    assert _lock_is_free(tmp_path)


def test_the_lock_held_by_another_process_is_seen(tmp_path):
    code = ("import os, sys; sys.path.insert(0, sys.argv[1]); from op06d import writer_lock as wl; "
            "wl.acquire(sys.argv[2], command='op06d run', engagement='acme'); print(os.getpid(), flush=True); "
            "sys.stdin.read()")
    proc = subprocess.Popen([sys.executable, "-c", code, SRC, str(tmp_path)], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, text=True)
    try:
        child = int(proc.stdout.readline().strip())  # the interpreter's pid (a venv launcher may sit between)
        with pytest.raises(wl.WriterLockHeld) as refused:
            wl.acquire(tmp_path, command="op06d run")
        assert refused.value.holder["pid"] == child and refused.value.holder["engagement"] == "acme"
    finally:
        proc.communicate("", timeout=30)
    assert _lock_is_free(tmp_path)


def test_the_posix_lock_calls(monkeypatch):
    calls = []
    fake = types.SimpleNamespace(LOCK_EX=2, LOCK_NB=4, LOCK_UN=8)

    def flock(fd, op):
        calls.append((fd, op))
        if fake.busy:
            raise BlockingIOError(11, "busy")

    fake.flock, fake.busy = flock, False
    monkeypatch.setitem(sys.modules, "fcntl", fake)
    assert wl._lock_posix(7) is True
    wl._unlock_posix(7)
    fake.busy = True
    assert wl._lock_posix(7) is False
    assert calls == [(7, 2 | 4), (7, 8), (7, 2 | 4)]


def test_the_windows_lock_calls_lock_a_byte_past_the_record(monkeypatch):
    calls = []
    fake = types.SimpleNamespace(LK_NBLCK=2, LK_UNLCK=0, busy=False)

    def locking(fd, mode, nbytes):
        calls.append(("locking", fd, mode, nbytes))
        if fake.busy:
            raise PermissionError(13, "locked")

    fake.locking = locking
    monkeypatch.setitem(sys.modules, "msvcrt", fake)
    monkeypatch.setattr(wl.os, "lseek", lambda fd, pos, how: calls.append(("seek", fd, pos)))
    assert wl._lock_windows(5) is True
    wl._unlock_windows(5)
    fake.busy = True
    assert wl._lock_windows(5) is False
    assert calls[:4] == [("seek", 5, wl.LOCK_OFFSET), ("locking", 5, 2, 1),
                         ("seek", 5, wl.LOCK_OFFSET), ("locking", 5, 0, 1)]
    assert wl.LOCK_OFFSET >= wl.RECORD_BYTES


@pytest.mark.parametrize("platform, expected", [("win32", "_lock_windows"), ("linux", "_lock_posix"),
                                                ("darwin", "_lock_posix")])
def test_the_lock_follows_the_platform(monkeypatch, platform, expected):
    monkeypatch.setattr(wl.sys, "platform", platform)
    assert wl._platform()[0].__name__ == expected


def test_a_refusing_platform_lock_reads_the_record(tmp_path):
    (tmp_path / "op06d.lock").write_text(json.dumps({"command": "op06d run", "pid": 4242, "run_id": "r9"}),
                                         encoding="utf-8")
    with pytest.raises(wl.WriterLockHeld) as refused:
        wl.acquire(tmp_path, command="x", platform=(lambda fd: False, lambda fd: None))
    assert refused.value.holder == {"command": "op06d run", "pid": 4242, "run_id": "r9"}
    assert "pid 4242" in str(refused.value) and "run r9" in str(refused.value)


# --- one run per output folder ------------------------------------------------------------------

def test_a_second_run_on_the_same_folder_is_refused_and_the_first_is_unaffected(tmp_path):
    second: dict = {}
    other = FakeTool("nmap")

    class StartsAnother(FakeTool):
        def run(self, target, parameters, *, hostname=None, deadline=None):
            if self.calls == 0:
                before = _seg(tmp_path).read_bytes()
                with pytest.raises(wl.WriterLockHeld) as refused:
                    run_engagement(_engagement(tmp_path / "second"), _out(tmp_path), tools=[other],
                                   non_interactive=True, resolver=lambda h: [IP], planner=_three,
                                   notice=lambda line: None, run_now=True)
                second["refused"] = refused.value
                second["unchanged"] = _seg(tmp_path).read_bytes() == before
            return super().run(target, parameters, hostname=hostname, deadline=deadline)

    first = _fixed(tmp_path, StartsAnother())
    assert first.status == "completed" and first.executed == 3
    assert second["unchanged"] and other.calls == 0  # nothing sent, nothing written
    assert second["refused"].holder["run_id"] == first.run_id
    entries = read_log(first.audit_log_path)
    assert {e.parameters.get("run_id") for e in entries if e.event != "log_opened"} == {first.run_id}
    assert [e.event for e in entries].count("log_opened") == 1
    assert _rows(_db(tmp_path), "SELECT count(*) FROM runs") == [(1,)]


def test_the_cli_refuses_a_second_run_with_a_clear_message(tmp_path, monkeypatch, capsys):
    _out(tmp_path).mkdir()
    held = wl.acquire(_out(tmp_path), command="op06d run", engagement=ENG_ID)
    held.update(run_id="run-in-progress")
    try:
        rc = _cli_run(tmp_path, monkeypatch)
    finally:
        held.release()
    err = capsys.readouterr().err
    assert rc == 2
    assert err.startswith(f"error: another op06d process is writing to {_out(tmp_path)}: held by op06d run")
    assert "run run-in-progress" in err and "One writer per output folder" in err
    assert "Nothing was sent and nothing was written." in err and "Traceback" not in err
    assert not (_out(tmp_path) / "audit").exists() and not _db(tmp_path).exists()


def test_the_lock_is_held_for_the_whole_run_and_released_after(tmp_path):
    seen = []

    class Checks(FakeTool):
        def run(self, *a, **kw):
            seen.append(_lock_is_free(_out(tmp_path)))
            return super().run(*a, **kw)

    summary = _fixed(tmp_path, Checks())
    assert seen == [False, False, False]
    holder = wl.read_holder(_out(tmp_path) / "op06d.lock")
    assert holder["run_id"] == summary.run_id and holder["engagement"] == ENG_ID and holder["released_at"]
    assert summary.report_html_path.is_file() and _lock_is_free(_out(tmp_path))


def test_the_lock_is_released_on_exit_at_the_brief(tmp_path):
    summary = run_engagement(_engagement(tmp_path), _out(tmp_path), tools=[FakeTool()], resolver=lambda h: [IP],
                             planner=_three, notice=lambda line: None, stdin_isatty=False, stdout_isatty=False)
    assert summary.status == "exited" and _lock_is_free(_out(tmp_path))


def test_the_lock_is_released_on_an_interrupt(tmp_path):
    summary = _fixed(tmp_path, FakeTool(on_call=2, signal_on=signal.SIGINT))
    assert summary.status == "interrupted" and _lock_is_free(_out(tmp_path))


def test_the_lock_is_released_on_an_internal_error(tmp_path, monkeypatch):
    _fail_on_action(monkeypatch, 2, RuntimeError("something broke"))
    with pytest.raises(RuntimeError):
        _fixed(tmp_path)
    assert _lock_is_free(_out(tmp_path))


def test_the_lock_is_released_when_the_process_is_exiting(tmp_path, monkeypatch):
    _crashed_run(tmp_path, monkeypatch)  # SystemExit during the second action
    assert _lock_is_free(_out(tmp_path))


def test_the_lock_is_released_when_the_run_is_refused_before_it_starts(tmp_path):
    _fixed(tmp_path)
    _seg(tmp_path).write_bytes(_seg(tmp_path).read_bytes() + b'{"v": 1, "se')
    with pytest.raises(AuditLogDamaged):
        _fixed(tmp_path)
    assert _lock_is_free(_out(tmp_path))


# --- runs --close takes the lock ------------------------------------------------------------

def test_runs_close_is_refused_while_the_folder_is_held(tmp_path, monkeypatch, capsys):
    run_id = _crashed_run(tmp_path, monkeypatch)
    with wl.acquire(_out(tmp_path), command="op06d run", engagement=ENG_ID) as held:
        held.update(run_id=run_id)
        rc = main(["runs", "--db", str(_db(tmp_path)), "--close", run_id, "--yes"])
    err = capsys.readouterr().err
    assert rc == 2 and f"run {run_id}" in err and "it is still running" in err and "Nothing was changed." in err
    assert _rows(_db(tmp_path), "SELECT status FROM runs") == [("running",)]


def test_runs_close_holds_the_lock_while_it_closes(tmp_path, monkeypatch, capsys):
    run_id = _crashed_run(tmp_path, monkeypatch)
    seen = []
    real = cli.close_run

    def spy(*a, **kw):
        seen.append(_lock_is_free(_out(tmp_path)))
        return real(*a, **kw)

    monkeypatch.setattr(cli, "close_run", spy)
    assert main(["runs", "--db", str(_db(tmp_path)), "--close", run_id, "--yes"]) == 0
    holder = wl.read_holder(_out(tmp_path) / "op06d.lock")
    assert holder["command"] == "op06d runs --close" and holder["run_id"] == run_id
    assert seen == [False] and _lock_is_free(_out(tmp_path))


# --- a damaged log is refused -----------------------------------------------------------------

def _entry_line(seq: int, prev: str, engagement: str = ENG_ID, reason: str = "r") -> bytes:
    from datetime import datetime, timezone

    e = audit_mod._entry(seq, prev, engagement, datetime.now(timezone.utc), "gate_decision", "x", "nmap", {},
                         True, reason)
    return e.model_dump_json().encode("utf-8") + b"\n"


def _damage(path: Path, kind: str) -> int:
    """Damage the log as ``kind``; return the line the damage starts at."""
    raw = path.read_bytes()
    lines = raw.split(b"\n")[:-1]
    last = json.loads(lines[-1])
    if kind == "torn_last_line":
        path.write_bytes(raw + b'{"v": 1, "seq": ' + str(last["seq"] + 1).encode() + b', "ts": "2026')
        return len(lines) + 1
    if kind == "malformed_entry":
        lines[3] = b"this is not an entry"
    elif kind == "hash_mismatch":
        entry = json.loads(lines[3])
        entry["reason"] = "edited"
        lines[3] = json.dumps(entry).encode()
    elif kind == "seq_gap":
        del lines[3]
    elif kind == "chain_break":
        lines.append(_entry_line(last["seq"] + 1, "f" * 64).rstrip(b"\n"))
        path.write_bytes(b"\n".join(lines) + b"\n")
        return len(lines)
    elif kind == "other_engagement":
        lines.append(_entry_line(last["seq"] + 1, last["hash"], engagement="someone-else").rstrip(b"\n"))
        path.write_bytes(b"\n".join(lines) + b"\n")
        return len(lines)
    path.write_bytes(b"\n".join(lines) + b"\n")
    return 4


DAMAGE = ["torn_last_line", "malformed_entry", "hash_mismatch", "seq_gap", "chain_break", "other_engagement"]


@pytest.mark.parametrize("kind", DAMAGE)
def test_a_damaged_log_is_refused_before_anything_is_sent(tmp_path, monkeypatch, capsys, kind):
    assert _cli_run(tmp_path, monkeypatch) == 0
    line = _damage(_seg(tmp_path), kind)
    damaged = _seg(tmp_path).read_bytes()
    capsys.readouterr()
    tool = FakeTool()
    monkeypatch.setattr(cli, "default_tools", lambda eng, **kw: [tool])
    rc = main(["run", "--run-now", "--engagement", str(_engagement(tmp_path)), "--out", str(_out(tmp_path)),
               "--non-interactive", "--quiet"])
    err = capsys.readouterr().err
    assert rc == 2 and tool.calls == 0 and "Traceback" not in err
    assert err.splitlines()[:4] == [
        "error: the audit log does not verify; nothing was sent and nothing was written to it.",
        f"  file:   {_seg(tmp_path)}",
        f"  line:   {line}",
        err.splitlines()[3],
    ]
    assert err.splitlines()[3].startswith(f"  damage: {audit_mod.DAMAGE_DESCRIPTIONS[kind]}: ")
    assert (f'  op06d audit recover --out {_out(tmp_path)} --engagement {ENG_ID} --reason "<why>"'
            in err.splitlines())
    assert _seg(tmp_path).read_bytes() == damaged
    assert _rows(_db(tmp_path), "SELECT count(*) FROM runs") == [(1,)]


@pytest.mark.parametrize("kind", DAMAGE)
def test_each_kind_of_damage_names_its_line_offset_and_length(tmp_path, kind):
    _fixed(tmp_path)
    line = _damage(_seg(tmp_path), kind)
    raw = _seg(tmp_path).read_bytes()
    with pytest.raises(AuditLogDamaged) as damaged:
        read_log(_seg(tmp_path))
    d = damaged.value
    assert (d.kind, d.line, d.path) == (kind, line, _seg(tmp_path))
    assert d.offset == sum(len(x) + 1 for x in raw.split(b"\n")[:line - 1])
    assert d.offset + d.length == len(raw) and d.recoverable


def test_runs_close_refuses_a_damaged_log_with_the_recovery_command(tmp_path, monkeypatch, capsys):
    run_id = _crashed_run(tmp_path, monkeypatch)
    _damage(_seg(tmp_path), "torn_last_line")
    rc = main(["runs", "--db", str(_db(tmp_path)), "--close", run_id, "--yes"])
    err = capsys.readouterr().err
    assert rc == 2
    assert err.startswith(f"error: the audit log does not verify; run {run_id} was not closed and nothing was "
                          "changed.")
    assert f"op06d audit recover --out {_out(tmp_path)} --engagement {ENG_ID}" in err
    assert _lock_is_free(_out(tmp_path))


def test_an_unreadable_log_before_the_run_is_an_error_not_a_traceback(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli.AuditLog, "for_engagement",
                        classmethod(lambda cls, *a, **k: (_ for _ in ()).throw(AuditError("cannot read it"))))
    assert _cli_run(tmp_path, monkeypatch) == 2
    err = capsys.readouterr().err
    assert err == "error: cannot read it. Nothing was sent.\n"


# --- recovery -------------------------------------------------------------------------------

def _recover(tmp_path, reason="power cut during the run") -> int:
    return main(["audit", "recover", "--out", str(_out(tmp_path)), "--engagement", ENG_ID, "--reason", reason])


def test_recovery_starts_a_new_segment_and_never_changes_the_damaged_one(tmp_path, monkeypatch, capsys):
    _fixed(tmp_path)
    valid = read_log(_seg(tmp_path))
    _damage(_seg(tmp_path), "torn_last_line")
    before, sha_before, size = _seg(tmp_path).read_bytes(), _sha(_seg(tmp_path)), _seg(tmp_path).stat().st_size
    assert _recover(tmp_path) == 0
    out = capsys.readouterr().out
    assert _seg(tmp_path).read_bytes() == before and _sha(_seg(tmp_path)) == sha_before
    assert sorted(p.name for p in (_out(tmp_path) / "audit").iterdir()) == [
        f"{ENG_ID}.audit.2.jsonl", f"{ENG_ID}.audit.jsonl"]
    [first] = [json.loads(x) for x in _seg(tmp_path, 2).read_bytes().splitlines()]
    p = first["parameters"]
    assert first["event"] == "log_recovered" and first["seq"] == valid[-1].seq + 1
    assert first["prev_hash"] == valid[-1].hash and first["tool"] == "operator"
    assert p["previous_segment"] == f"{ENG_ID}.audit.jsonl" and p["segment"] == f"{ENG_ID}.audit.2.jsonl"
    assert (p["previous_sha256"], p["previous_size"]) == (sha_before, size)
    assert (p["last_valid_seq"], p["last_valid_hash"]) == (valid[-1].seq, valid[-1].hash)
    unreadable = len(before) - len(b"".join(x + b"\n" for x in before.split(b"\n")[:-1]))
    assert p["damage"]["kind"] == "torn_last_line" and p["damage"]["line"] == len(valid) + 1
    assert p["damage"]["offset"] == size - unreadable and p["damage"]["length"] == unreadable
    assert p["reason"] == "power cut during the run"
    assert p["operator"]["pid"] == os.getpid() and p["operator"]["host"] and "user" in p["operator"]
    assert verify_log(_seg(tmp_path)) == verify_log(_seg(tmp_path, 2)) == len(valid) + 1
    assert out.splitlines()[0] == f"audit log:   {_seg(tmp_path)}"
    assert f"new segment: {_seg(tmp_path, 2)}" in out
    assert f"log_recovered: seq {len(valid) + 1}, continues the chain from seq {len(valid)}" in out
    # the next run writes to the new segment, and the chain verifies across both
    summary = _fixed(tmp_path)
    assert summary.audit_log_path == _seg(tmp_path, 2) and _seg(tmp_path).read_bytes() == before
    entries = read_log(_seg(tmp_path))
    assert [e.seq for e in entries] == list(range(1, len(entries) + 1))
    assert AuditLog(_seg(tmp_path), ENG_ID).path == _seg(tmp_path, 2)


def test_a_damaged_second_segment_is_recovered_into_a_third(tmp_path, capsys):
    _fixed(tmp_path)
    _damage(_seg(tmp_path), "seq_gap")
    assert _recover(tmp_path) == 0
    _fixed(tmp_path)
    second = _seg(tmp_path, 2).read_bytes()
    _damage(_seg(tmp_path, 2), "torn_last_line")
    assert _recover(tmp_path, "disk full") == 0
    assert _seg(tmp_path, 3).is_file()
    [first] = [json.loads(x) for x in _seg(tmp_path, 3).read_bytes().splitlines()]
    assert first["parameters"]["previous_segment"] == f"{ENG_ID}.audit.2.jsonl"
    assert _seg(tmp_path, 2).read_bytes().startswith(second)
    state = inspect_log(_seg(tmp_path))
    assert state.problem is None and [s.sealed for s in state.segments] == [True, True, False]
    assert verify_log(_seg(tmp_path, 3)) == len(state.entries)


def test_recovery_is_refused_when_the_log_verifies(tmp_path, capsys):
    _fixed(tmp_path)
    assert _recover(tmp_path) == 2
    err = capsys.readouterr().err
    assert "verifies" in err and "nothing to recover; nothing was written" in err
    assert not _seg(tmp_path, 2).exists()
    with pytest.raises(NothingToRecover):
        recover_log(_seg(tmp_path), ENG_ID, reason="x", operator={})


def test_recovery_is_refused_while_the_folder_is_held(tmp_path, capsys):
    _fixed(tmp_path)
    _damage(_seg(tmp_path), "torn_last_line")
    with wl.acquire(_out(tmp_path), command="op06d run"):
        assert _recover(tmp_path) == 2
    assert "another op06d process is writing" in capsys.readouterr().err and not _seg(tmp_path, 2).exists()


@pytest.mark.parametrize("args", [["--reason", " "], ["--engagement", "../x"]])
def test_recovery_needs_a_reason_and_an_engagement_id(tmp_path, capsys, args):
    _fixed(tmp_path)
    base = {"--out": str(_out(tmp_path)), "--engagement": ENG_ID, "--reason": "why"}
    base.update(dict(zip(args[::2], args[1::2])))
    assert main(["audit", "recover", *[x for kv in base.items() for x in kv]]) == 2


def test_a_sealed_segment_changed_after_the_recovery_does_not_verify(tmp_path, capsys):
    _fixed(tmp_path)
    _damage(_seg(tmp_path), "torn_last_line")
    assert _recover(tmp_path) == 0
    _seg(tmp_path).write_bytes(_seg(tmp_path).read_bytes() + b"more")
    with pytest.raises(AuditLogDamaged) as damaged:
        read_log(_seg(tmp_path))
    assert damaged.value.kind == "segment_link" and not damaged.value.recoverable
    assert "previous_sha256" in damaged.value.detail
    assert _recover(tmp_path) == 2
    assert "a recovery cannot seal this" in capsys.readouterr().err and not _seg(tmp_path, 3).exists()


def test_a_missing_segment_does_not_verify(tmp_path):
    _fixed(tmp_path)
    _damage(_seg(tmp_path), "torn_last_line")
    recover_log(_seg(tmp_path), ENG_ID, reason="x", operator={})
    _seg(tmp_path, 2).rename(_seg(tmp_path, 3))
    with pytest.raises(AuditLogDamaged) as damaged:
        read_log(_seg(tmp_path, 3))
    assert damaged.value.kind == "missing_segment" and not damaged.value.recoverable


def test_a_segment_after_one_that_verifies_does_not_verify(tmp_path):
    _fixed(tmp_path)
    _damage(_seg(tmp_path), "torn_last_line")
    recover_log(_seg(tmp_path), ENG_ID, reason="x", operator={})
    raw = _seg(tmp_path).read_bytes()
    _seg(tmp_path).write_bytes(raw[:raw.rfind(b"\n") + 1])  # the torn line removed: it verifies on its own
    with pytest.raises(AuditLogDamaged, match="nothing to recover"):
        read_log(_seg(tmp_path))


def test_segment_names():
    assert audit_mod.segment_name("acme", 1) == "acme.audit.jsonl"
    assert audit_mod.segment_name("acme", 12) == "acme.audit.12.jsonl"
    assert audit_mod.parse_segment_name("acme.audit.jsonl") == ("acme", 1)
    assert audit_mod.parse_segment_name("acme.audit.3.jsonl") == ("acme", 3)
    assert audit_mod.parse_segment_name("x.audit.2.audit.jsonl") == ("x.audit.2", 1)
    assert audit_mod.parse_segment_name("acme.audit.1.jsonl") is None
    assert audit_mod.parse_segment_name("notes.jsonl") is None


# --- op06d audit verify ---------------------------------------------------------------------

def test_verify_prints_each_segment_and_the_result(tmp_path, capsys):
    _fixed(tmp_path)
    n = verify_log(_seg(tmp_path))
    assert main(["audit", "verify", "--out", str(_out(tmp_path)), "--engagement", ENG_ID]) == 0
    assert capsys.readouterr().out.splitlines() == [
        f"audit log: {_seg(tmp_path)}",
        f"segment 1: {ENG_ID}.audit.jsonl  {n} entries (seq 1-{n})  {_seg(tmp_path).stat().st_size} bytes  "
        f"sha256 {_sha(_seg(tmp_path))}",
        f"result: verified, {n} entries in 1 segment(s)",
    ]


def test_verify_shows_a_sealed_tail_and_the_recovery(tmp_path, capsys):
    _fixed(tmp_path)
    n = verify_log(_seg(tmp_path))
    _damage(_seg(tmp_path), "torn_last_line")
    assert _recover(tmp_path, "power cut") == 0
    capsys.readouterr()
    assert main(["audit", "verify", "--out", str(_out(tmp_path)), "--engagement", ENG_ID]) == 0
    lines = capsys.readouterr().out.splitlines()
    size = _seg(tmp_path).stat().st_size
    assert lines[1] == (f"segment 1: {ENG_ID}.audit.jsonl  {n} entries (seq 1-{n})  {size} bytes  "
                        f"sha256 {_sha(_seg(tmp_path))}")
    assert lines[2].startswith(f"  sealed: from line {n + 1}, ") and lines[2].endswith(
        "torn last line (an unfinished write: no line end); kept in the file, not part of the chain")
    assert lines[3].startswith(f"segment 2: {ENG_ID}.audit.2.jsonl  1 entries (seq {n + 1}-{n + 1})")
    assert lines[4].startswith(f"  starts with log_recovered (seq {n + 1}, ") and "reason: power cut; by " in lines[4]
    assert lines[5] == f"result: verified, {n + 1} entries in 2 segment(s)"


def test_verify_reports_damage_and_the_recovery_command(tmp_path, capsys):
    _fixed(tmp_path)
    _damage(_seg(tmp_path), "hash_mismatch")
    assert main(["audit", "verify", "--out", str(_out(tmp_path)), "--engagement", ENG_ID]) == 1
    out = capsys.readouterr().out
    assert f"result: does NOT verify: {ENG_ID}.audit.jsonl, line 4: hash mismatch (the entry was changed)" in out
    assert f'to start a new segment beside it: op06d audit recover --out {_out(tmp_path)}' in out


def test_verify_without_a_log(tmp_path, capsys):
    (_out(tmp_path) / "audit").mkdir(parents=True)
    assert main(["audit", "verify", "--out", str(_out(tmp_path)), "--engagement", ENG_ID]) == 2
    assert "no audit log at" in capsys.readouterr().err


# --- a run that spans a recovery ------------------------------------------------------------

def test_a_run_spanning_a_recovery_lists_every_segment_in_the_store_and_the_report(tmp_path, monkeypatch, capsys):
    run_id = _crashed_run(tmp_path, monkeypatch)
    _damage(_seg(tmp_path), "torn_last_line")
    assert _recover(tmp_path) == 0
    assert main(["runs", "--db", str(_db(tmp_path)), "--close", run_id, "--yes"]) == 0
    with EvidenceStore.read_snapshot(_db(tmp_path)) as store:
        run = store.get_run(run_id)
    assert run.audit_log_path == str(_seg(tmp_path))  # the segment the run started in
    assert run.audit_segments == [{"path": str(_seg(tmp_path)), "sha256": _sha(_seg(tmp_path))},
                                  {"path": str(_seg(tmp_path, 2)), "sha256": _sha(_seg(tmp_path, 2))}]
    assert run.audit_log_sha256 == _sha(_seg(tmp_path, 2))
    [html] = list(_out(tmp_path).glob("*.html"))
    text = html.read_text(encoding="utf-8")
    assert "this run spans a recovery of the audit log" in text
    for n in (1, 2):
        assert f"<li><code>{_seg(tmp_path, n)}</code> (sha256 <code>{_sha(_seg(tmp_path, n))}</code>)</li>" in text
    events = [e.event for e in read_log(_seg(tmp_path, 2))]  # the chain verifies across both segments
    assert events.index("log_recovered") < events.index("run_recovered")


def test_a_run_in_one_segment_keeps_the_report_as_it_was(tmp_path):
    summary = _fixed(tmp_path)
    with EvidenceStore.read_snapshot(_db(tmp_path)) as store:
        run = store.get_run(summary.run_id)
    assert run.audit_segments == []
    text = summary.report_html_path.read_text(encoding="utf-8")
    assert (f"<p><strong>Audit log:</strong> <code>{_seg(tmp_path)}</code> (sha256 <code>{_sha(_seg(tmp_path))}"
            "</code>)</p>") in text
    assert "spans a recovery" not in text


def test_a_run_that_starts_after_a_recovery_is_in_one_segment(tmp_path):
    _fixed(tmp_path)
    _damage(_seg(tmp_path), "torn_last_line")
    recover_log(_seg(tmp_path), ENG_ID, reason="x", operator={})
    summary = _fixed(tmp_path)
    with EvidenceStore.read_snapshot(_db(tmp_path)) as store:
        run = store.get_run(summary.run_id)
    assert run.audit_log_path == str(_seg(tmp_path, 2)) and run.audit_segments == []
    assert run.audit_log_sha256 == _sha(_seg(tmp_path, 2))


# --- the activity stream ------------------------------------------------------------------------

def test_log_recovered_is_one_audit_line(tmp_path):
    import io

    _fixed(tmp_path)
    _damage(_seg(tmp_path), "torn_last_line")
    done = recover_log(_seg(tmp_path), ENG_ID, reason="x", operator={})
    out = io.StringIO()
    stream = ActivityStream(out, mode="text")
    stream.on_audit(done.entry)
    stream.close()
    [line] = out.getvalue().splitlines()
    assert " audit    log recovered: close-test.audit.jsonl sealed at line " in line
    assert "(torn_last_line); continues in close-test.audit.2.jsonl" in line


# --- every writer takes the lock ------------------------------------------------------------------

WRITERS = ["src/op06d/cli.py", "src/op06d/console.py", "lab/scan_driver.py", "lab/steps/end_to_end.py", "lab/steps/openvas_scope.py"]


def test_every_module_that_opens_an_audit_log_for_writing_takes_the_writer_lock():
    root = Path(__file__).resolve().parents[1]
    opening = set()
    for path in [*root.joinpath("src").rglob("*.py"), *root.joinpath("lab").rglob("*.py")]:
        if re.search(r"\bAuditLog(\(|\.for_engagement\()", path.read_text(encoding="utf-8")):
            opening.add(path.relative_to(root).as_posix())
    # audit.py defines it; closing.py opens a log only for a caller that holds the lock.
    assert opening - {"src/op06d/audit.py", "src/op06d/closing.py"} == set(WRITERS)
    for name in WRITERS:
        assert "acquire(" in root.joinpath(name).read_text(encoding="utf-8"), name
