# SPDX-License-Identifier: AGPL-3.0-or-later
"""op06d.reader: runs, findings and the audit log of an output folder, read
while a run may be writing them."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

from op06d import evidence_read, reader
from op06d.audit import AuditLog, inspect_log, read_log, recover_log
from op06d.cli import main
from op06d.engagement import load_engagement
from op06d.evidence import EvidenceError, EvidenceStore

ROOT = Path(__file__).resolve().parents[1]
SRC = str(ROOT / "src")
ENG = load_engagement(ROOT / "examples" / "engagement.yaml")
ENG_ID = ENG.engagement
RUN_A, RUN_B = "run-a", "run-b"

POSIX_PERMISSIONS = os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() != 0
needs_posix_permissions = pytest.mark.skipif(
    not POSIX_PERMISSIONS, reason="needs POSIX permissions and a non-root user")


# --- a store ---------------------------------------------------------------------------

def _add(db: Path, run_id: str, n: int, *, outcome: str = "executed", severity: str = "low") -> None:
    """One action, one finding and one issue, in one transaction."""
    conn = sqlite3.connect(db, isolation_level=None)
    try:
        _insert(conn, run_id, n, outcome, severity)
    finally:
        conn.close()


def _insert(conn: sqlite3.Connection, run_id: str, n: int, outcome: str = "executed", severity: str = "low") -> None:
    conn.execute("BEGIN IMMEDIATE")
    action = f"{run_id}-{n:06d}"
    conn.execute("INSERT INTO actions (action_id, run_id, iteration, tool, target, parameters_redacted_json, "
                 "gate_stage, gate_allowed, gate_reason, risk, outcome, resolved_ips_json, executed, observed_at, "
                 "gate_seq) VALUES (?,?,?,'nmap','a.example','{}','allow',?,'why','ACTIVE_RECON',?,'[\"192.0.2.1\"]',"
                 "?,?,?)", (action, run_id, n, int(outcome != "denied"), outcome, int(outcome == "executed"),
                            f"{n:06d}", n))
    conn.execute("INSERT INTO findings (run_id, action_id, finding_id, source_tool, category, title, severity, "
                 "evidence_json, references_json, cve_json, tags_json) VALUES (?,?,?,'nmap','x',?,?,'{}','[]','[]',"
                 "'[]')", (run_id, action, f"f{n}", "t" * 200, severity))
    conn.execute("INSERT INTO issues (run_id, action_id, kind, detail) VALUES (?,?,'k',?)", (run_id, action, str(n)))
    conn.execute("COMMIT")


def _store(out: Path) -> tuple[EvidenceStore, str]:
    out.mkdir(parents=True, exist_ok=True)
    store = EvidenceStore(out / "evidence.db")
    return store, store.start_run(ENG)


def _finished(out: Path) -> str:
    store, run_id = _store(out)
    _add(store.path, run_id, 1, severity="high")
    _add(store.path, run_id, 2)
    _add(store.path, run_id, 3, outcome="denied")
    store.record_planner(run_id, {"planner": "llm", "model": "m-1", "termination": "objective_met"})
    store.mark_degraded_findings(run_id, ["f3"], reason="degraded", audit_seq=9)
    store.finish_run(run_id, status="completed")
    return run_id


def _folder(out: Path) -> dict[str, tuple[int, int, str]]:
    return {p.relative_to(out).as_posix(): (p.stat().st_size, p.stat().st_mtime_ns,
                                            hashlib.sha256(p.read_bytes()).hexdigest())
            for p in sorted(out.rglob("*")) if p.is_file()}


# --- runs ------------------------------------------------------------------------------

def test_list_runs_says_what_each_run_is(tmp_path):
    run_id = _finished(tmp_path / "a")
    fixed_store, fixed = _store(tmp_path / "b")
    fixed_store.record_address_plan(fixed, {"groups": []})
    _, unknown = _store(tmp_path / "b")
    listed = reader.list_runs([tmp_path / "a", str(tmp_path / "b")])
    assert not listed.errors and [r.run_id for r in listed.runs] == [run_id, fixed, unknown]
    run, second, third = listed.runs
    assert run.out == str(tmp_path / "a") and run.engagement == ENG_ID and run.started_at < run.ended_at
    assert (run.status, run.planner, run.model, run.termination) == ("completed", "llm", "m-1", "objective_met")
    assert (run.counts.executed, run.counts.denied, run.counts.findings) == (2, 1, 2)
    assert run.findings_by_severity == {"high": 1, "low": 1}  # f3 was collected while its target was degraded
    assert (second.status, second.ended_at, second.planner, second.model) == ("running", None, "fixed", None)
    assert third.planner is None


def test_a_folder_that_cannot_be_read_does_not_hide_the_others(tmp_path):
    run_id = _finished(tmp_path / "good")
    (tmp_path / "empty").mkdir()
    (tmp_path / "bad").mkdir()
    (tmp_path / "bad" / "evidence.db").write_bytes(b"not a database, whatever its name says" * 200)
    listed = reader.list_runs([tmp_path / "empty", tmp_path / "bad", tmp_path / "good", tmp_path / "missing"])
    assert [r.run_id for r in listed.runs] == [run_id]
    assert [(Path(e.out).name, e.kind) for e in listed.errors] == [
        ("empty", "NotFound"), ("bad", "Unreadable"), ("missing", "NotFound")]
    assert "not a database" in listed.errors[1].message


def test_get_run_is_the_whole_run(tmp_path):
    run_id = _finished(tmp_path)
    detail = reader.get_run(tmp_path, run_id)
    assert detail.run.run_id == run_id and [f.finding_id for f in detail.findings] == ["f1", "f2", "f3"]
    assert [i.detail for i in detail.issues] == ["1", "2", "3"] and set(detail.degraded_findings) == {"f3"}
    assert [(g.action_id, g.allowed, g.reason, g.seq) for g in detail.gate_decisions] == [
        (a.action_id, a.gate_allowed, "why", n) for n, a in enumerate(detail.actions, 1)]
    assert [g.allowed for g in detail.gate_decisions] == [True, True, False]
    with pytest.raises(reader.NotFound, match="no such run"):
        reader.get_run(tmp_path, "nope")
    with pytest.raises(reader.NotFound, match="no evidence store"):
        reader.get_run(tmp_path / "missing", run_id)
    assert not (tmp_path / "missing").exists()


def test_a_damaged_store_is_unreadable_not_busy(tmp_path, monkeypatch):
    monkeypatch.setattr(evidence_read, "COPY_WAIT_S", 0)
    monkeypatch.setattr(evidence_read, "COPY_MAX_WAIT_S", 0)
    run_id = _finished(tmp_path)
    db = tmp_path / "evidence.db"
    raw = bytearray(db.read_bytes())
    raw[4096:] = b"\x55" * (len(raw) - 4096)
    db.write_bytes(raw)
    with pytest.raises(reader.Unreadable, match="damaged"):
        reader.get_run(tmp_path, run_id)


# --- a store that changes while it is read ------------------------------------------------

@pytest.mark.parametrize("change", ["grow", "same_size_and_mtime", "vanish", "wal_appears"])
def test_a_copy_during_which_a_file_changed_is_discarded(tmp_path, monkeypatch, change):
    monkeypatch.setattr(evidence_read, "COPY_WAIT_S", 0)
    run_id = _finished(tmp_path)
    db = tmp_path / "evidence.db"
    original, times = db.read_bytes(), (db.stat().st_atime_ns, db.stat().st_mtime_ns)
    copyfile, copies = shutil.copyfile, []

    def copy_then_change(src, dst):
        copyfile(src, dst)
        if Path(src) != db:
            return
        copies.append(src)
        if len(copies) == 1:
            if change == "grow":
                db.write_bytes(original + b"\0" * 4096)
            elif change == "same_size_and_mtime":
                db.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
                os.utime(db, ns=times)
            elif change == "vanish":
                db.rename(tmp_path / "away")
            else:
                (tmp_path / "evidence.db-wal").write_bytes(b"")
        elif len(copies) == 2 and change != "wal_appears":
            db.write_bytes(original)

    def settle(_):
        if change == "vanish":
            (tmp_path / "away").rename(db)
            monkeypatch.setattr(time, "sleep", lambda _: None)

    monkeypatch.setattr(evidence_read.shutil, "copyfile", copy_then_change)
    monkeypatch.setattr(time, "sleep", settle)
    assert reader.get_run(tmp_path, run_id).run.run_id == run_id
    assert len(copies) >= 2


def test_a_store_that_never_settles_is_busy_after_a_bounded_number_of_copies(tmp_path, monkeypatch):
    monkeypatch.setattr(evidence_read, "COPY_WAIT_S", 0)
    run_id = _finished(tmp_path)
    db, copyfile, copies = tmp_path / "evidence.db", shutil.copyfile, []

    def copy_then_touch(src, dst):
        copyfile(src, dst)
        copies.append(src)
        os.utime(db, ns=(0, len(copies) * 10**9))

    monkeypatch.setattr(evidence_read.shutil, "copyfile", copy_then_touch)
    with pytest.raises(reader.StoreBusy) as busy:
        reader.get_run(tmp_path, run_id)
    assert isinstance(busy.value, EvidenceError) and len(copies) == evidence_read.COPY_ATTEMPTS
    assert [e.kind for e in reader.list_runs([tmp_path]).errors] == ["StoreBusy"]


WRITER = textwrap.dedent("""
    import sqlite3, sys, time
    from pathlib import Path
    sys.path[:0] = [sys.argv[1], sys.argv[2]]
    from test_reader import _add, _insert
    db, run_id, pause, hold = Path(sys.argv[3]), sys.argv[4], float(sys.argv[5]), sys.argv[6] == "hold"
    conn = sqlite3.connect(db, isolation_level=None) if hold else None
    n = 0
    while True:
        n += 1
        if conn is None:
            _add(db, run_id, n)  # its own connection: the last to close checkpoints and removes the -wal
        else:
            _insert(conn, run_id, n)
            if n % 40 == 0:
                conn.execute("PRAGMA wal_checkpoint(RESTART)")
        if n == 5:
            print("writing", flush=True)
        time.sleep(pause)
""")


def _write_and_read(out: Path, *, pause: float, hold: bool, before_reading=lambda: None) -> tuple[int, int]:
    """Read ``out`` for some seconds while another process commits to it."""
    store, run_id = _store(out)
    proc = subprocess.Popen([sys.executable, "-c", WRITER, SRC, str(Path(__file__).parent), str(store.path), run_id,
                             str(pause), "hold" if hold else "reopen"], stdout=subprocess.PIPE, text=True)
    good = busy = seen = 0
    try:
        assert proc.stdout.readline().strip() == "writing"
        before_reading()
        end = time.monotonic() + 3
        while time.monotonic() < end:
            try:
                detail = reader.get_run(out, run_id)
            except reader.StoreBusy:
                busy += 1
                continue
            n = len(detail.actions)
            assert n >= max(seen, 5) and len(detail.findings) == len(detail.issues) == n
            assert [i.detail for i in detail.issues] == [str(k) for k in range(1, n + 1)]
            good, seen = good + 1, n
        assert proc.poll() is None  # the reader never stopped the writer
    finally:
        proc.kill()
        proc.communicate()
    return good, busy


@pytest.mark.parametrize("hold", [True, False])
def test_every_read_beside_a_writer_that_never_pauses_is_consistent_or_busy(tmp_path, hold):
    good, busy = _write_and_read(tmp_path / "out", pause=0, hold=hold)
    assert good + busy > 0


def test_reads_succeed_beside_a_writer_that_pauses(tmp_path):
    good, _ = _write_and_read(tmp_path / "out", pause=0.2, hold=True)
    assert good > 0


@needs_posix_permissions
def test_a_folder_the_reader_cannot_write_is_read_while_a_run_writes(tmp_path):
    out = tmp_path / "out"
    try:
        good, _ = _write_and_read(out, pause=0.2, hold=True, before_reading=lambda: out.chmod(0o555))
    finally:
        out.chmod(0o755)
    assert good > 0


# --- reading changes nothing ---------------------------------------------------------------

def _log(out: Path) -> AuditLog:
    (out / "audit").mkdir(parents=True, exist_ok=True)
    return AuditLog(out / "audit" / f"{ENG_ID}.audit.jsonl", ENG_ID)


def _segment(out: Path, n: int = 1) -> Path:
    return out / "audit" / (f"{ENG_ID}.audit.jsonl" if n == 1 else f"{ENG_ID}.audit.{n}.jsonl")


def _fill(out: Path) -> AuditLog:
    """log_opened, two entries of run a, one of run b, one after it."""
    log = _log(out)
    log.record("log_opened")
    log.set_run(RUN_A)
    log.record("one")
    log.record("two")
    log.set_run(RUN_B)
    log.record("three")
    log.clear_run()
    log.record("four")
    return log


def test_a_read_leaves_the_out_folder_as_it_was(tmp_path):
    out = tmp_path / "out"
    run_id = _finished(out)
    _fill(out)
    holder = sqlite3.connect(out / "evidence.db")  # keeps the -wal, as a run in progress does
    holder.execute("SELECT count(*) FROM runs").fetchone()
    try:
        _add(out / "evidence.db", run_id, 4)
        before = _folder(out)
        assert before["evidence.db-wal"][0] > 0
        assert len(reader.get_run(out, run_id).actions) == 4  # the last one is only in the -wal
        assert len(reader.list_runs([out]).runs) == 1
        reader.events(out, ENG_ID)
        reader.verify_audit(out, ENG_ID)
        assert _folder(out) == before
    finally:
        holder.close()


def test_the_reader_loads_no_tool_code(tmp_path):
    out = tmp_path / "out"
    run_id = _finished(out)
    _fill(out)
    code = textwrap.dedent("""
        import sys
        sys.path.insert(0, sys.argv[1])
        from op06d import reader
        out, engagement, run_id = sys.argv[2:]
        assert reader.list_runs([out]).runs and reader.get_run(out, run_id).findings
        assert reader.events(out, engagement).entries and reader.verify_audit(out, engagement).verified
        print([m for m in sys.modules if m.startswith(("op06d.tools", "op06d.orchestrator", "op06d.plugins",
                                                       "op06d.registry", "op06d.report", "op06d.run_report"))])
    """)
    done = subprocess.run([sys.executable, "-c", code, SRC, str(out), ENG_ID, run_id], capture_output=True, text=True,
                          timeout=60)
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "[]"


# --- the audit log ----------------------------------------------------------------------------

def _names(page) -> list[str]:
    return [e.event for e in page.entries]


def test_events_after_a_cursor_are_the_new_ones(tmp_path):
    log = _fill(tmp_path)
    page = reader.events(tmp_path, ENG_ID)
    assert page.entries == read_log(log.path) and not page.partial
    again = reader.events(tmp_path, ENG_ID, page.cursor)
    assert again.entries == [] and again.cursor == page.cursor
    log.record("five")
    log.record("six")
    new = reader.events(tmp_path, ENG_ID, page.cursor)
    assert _names(new) == ["five", "six"] and [e.seq for e in new.entries] == [6, 7]


def test_an_empty_log_is_followed_from_its_start(tmp_path):
    log = _log(tmp_path)
    with pytest.raises(reader.NotFound, match="no audit log"):
        reader.events(tmp_path, ENG_ID)
    log.path.touch()
    page = reader.events(tmp_path, ENG_ID)
    assert page.entries == []
    log.record("one")
    assert _names(reader.events(tmp_path, ENG_ID, page.cursor)) == ["one"]


def test_the_run_id_filter_leaves_out_other_runs_and_entries_outside_a_run(tmp_path):
    log = _fill(tmp_path)
    page = reader.events(tmp_path, ENG_ID, run_id=RUN_A)
    assert _names(page) == ["one", "two"]
    assert _names(reader.events(tmp_path, ENG_ID, run_id=RUN_B)) == ["three"]
    assert page.cursor == reader.events(tmp_path, ENG_ID).cursor  # it moves past what was left out
    log.set_run(RUN_A)
    log.record("five")
    assert _names(reader.events(tmp_path, ENG_ID, page.cursor, run_id=RUN_A)) == ["five"]


def test_a_partial_last_line_is_pending_until_it_is_complete(tmp_path):
    log = _fill(tmp_path)
    log.record("five")
    raw = log.path.read_bytes()
    start = raw[:-1].rfind(b"\n") + 1
    log.path.write_bytes(raw[:start + 40])
    page = reader.events(tmp_path, ENG_ID)
    assert _names(page) == ["log_opened", "one", "two", "three", "four"] and page.partial
    waiting = reader.events(tmp_path, ENG_ID, page.cursor)
    assert waiting.entries == [] and waiting.partial and waiting.cursor == page.cursor
    verdict = reader.verify_audit(tmp_path, ENG_ID)  # strict: a torn last line is damage there
    assert not verdict.verified and verdict.damage["kind"] == "torn_last_line"
    log.path.write_bytes(raw)
    done = reader.events(tmp_path, ENG_ID, page.cursor)
    assert _names(done) == ["five"] and not done.partial


def _tamper(path: Path, seq: int) -> None:
    lines = path.read_bytes().splitlines(keepends=True)
    lines[seq - 1] = re.sub(rb'"event":"\w+"', b'"event":"tampered"', lines[seq - 1])
    path.write_bytes(b"".join(lines))


def test_a_tampered_new_entry_is_damage_at_its_place_in_the_file(tmp_path):
    log = _fill(tmp_path)
    page = reader.events(tmp_path, ENG_ID)
    log.record("five")
    log.record("six")
    _tamper(log.path, 7)
    with pytest.raises(reader.LogDamaged) as damaged:
        reader.events(tmp_path, ENG_ID, page.cursor)
    whole = inspect_log(log.path).problem
    assert damaged.value.damage.as_dict() == whole.as_dict() and whole.line == 7 and whole.kind == "hash_mismatch"


def test_only_new_entries_and_the_one_at_the_cursor_are_verified(tmp_path):
    log = _fill(tmp_path)
    page = reader.events(tmp_path, ENG_ID)
    log.record("five")
    good = log.path.read_bytes()
    lines = good.splitlines(keepends=True)
    lines[1] = lines[1].replace(b'"one"', b'"eno"')  # behind the cursor, same length
    log.path.write_bytes(b"".join(lines))
    assert _names(reader.events(tmp_path, ENG_ID, page.cursor)) == ["five"]
    assert not reader.verify_audit(tmp_path, ENG_ID).verified
    lines = good.splitlines(keepends=True)
    lines[4] = lines[4].replace(b'"four"', b'"ruof"')  # the entry at the cursor
    log.path.write_bytes(b"".join(lines))
    with pytest.raises(reader.LogChanged, match="not the one read before"):
        reader.events(tmp_path, ENG_ID, page.cursor)


def test_a_file_shorter_than_the_cursor_or_gone_is_an_error(tmp_path):
    log = _fill(tmp_path)
    page = reader.events(tmp_path, ENG_ID)
    raw = log.path.read_bytes()
    for keep in (raw[:-3], raw[:raw[:-1].rfind(b"\n") + 1], b""):
        log.path.write_bytes(keep)
        with pytest.raises(reader.LogChanged, match="shorter"):
            reader.events(tmp_path, ENG_ID, page.cursor)
    log.path.unlink()
    with pytest.raises(reader.LogChanged, match="does not exist"):
        reader.events(tmp_path, ENG_ID, page.cursor)


def _tear_and_recover(out: Path, n: int = 1) -> AuditLog:
    with open(_segment(out, n), "ab") as f:
        f.write(b'{"v":1,"seq":')
    recover_log(_segment(out), ENG_ID, reason="killed", operator={})
    return _log(out)


@pytest.mark.parametrize("unread", [0, 2])
def test_the_read_goes_on_in_the_segment_a_recovery_started(tmp_path, unread):
    log = _fill(tmp_path)
    page = reader.events(tmp_path, ENG_ID)
    for i in range(unread):
        log.record(f"late{i}")
    log = _tear_and_recover(tmp_path)
    log.record("next")
    expected = [f"late{i}" for i in range(unread)] + ["log_recovered", "next"]
    new = reader.events(tmp_path, ENG_ID, page.cursor)
    assert _names(new) == expected and not new.partial
    log = _tear_and_recover(tmp_path, 2)  # and into a third
    assert log.path == _segment(tmp_path, 3)
    log.record("last")
    assert _names(reader.events(tmp_path, ENG_ID, new.cursor)) == ["log_recovered", "last"]
    assert _names(reader.events(tmp_path, ENG_ID, page.cursor)) == [*expected, "log_recovered", "last"]
    assert reader.events(tmp_path, ENG_ID).entries == read_log(_segment(tmp_path))


def test_a_segment_that_does_not_continue_the_one_before_is_damage(tmp_path):
    _fill(tmp_path)
    page = reader.events(tmp_path, ENG_ID)
    _tear_and_recover(tmp_path)
    with open(_segment(tmp_path), "ab") as f:
        f.write(b"more")  # the sealed segment changed after the recovery
    with pytest.raises(reader.LogDamaged) as damaged:
        reader.events(tmp_path, ENG_ID, page.cursor)
    assert damaged.value.damage.kind == "segment_link"
    _segment(tmp_path, 2).rename(_segment(tmp_path, 3))
    with pytest.raises(reader.LogDamaged) as damaged:
        reader.events(tmp_path, ENG_ID, page.cursor)
    assert damaged.value.damage.kind == "missing_segment"


def test_a_recovery_from_before_the_cursor_is_a_changed_log(tmp_path):
    _fill(tmp_path)
    page = reader.events(tmp_path, ENG_ID)
    _segment(tmp_path).write_bytes(_segment(tmp_path).read_bytes().replace(b'"two"', b'"owt"'))  # seq 3
    recover_log(_segment(tmp_path), ENG_ID, reason="edited", operator={})
    with pytest.raises(reader.LogChanged, match="before the cursor"):
        reader.events(tmp_path, ENG_ID, page.cursor)


@pytest.mark.parametrize("cursor", ["", "x", "é", "e30=", "bnVsbA==", "WzFd"])
def test_what_is_not_a_cursor_is_refused(tmp_path, cursor):
    _fill(tmp_path)
    with pytest.raises(reader.InvalidCursor):
        reader.events(tmp_path, ENG_ID, cursor)


def test_a_cursor_belongs_to_its_engagement_and_an_engagement_id_is_not_a_path(tmp_path):
    _fill(tmp_path)
    page = reader.events(tmp_path, ENG_ID)
    with pytest.raises(reader.InvalidCursor, match="other"):
        reader.events(tmp_path, "other", page.cursor)
    for call in (reader.events, reader.verify_audit):
        with pytest.raises(reader.NotFound, match="not an engagement id"):
            call(tmp_path, "../x")


@pytest.mark.parametrize("state", ["good", "torn", "tampered", "recovered", "missing"])
def test_verify_audit_has_the_verdict_of_audit_verify(tmp_path, capsys, state):
    if state != "missing":
        _fill(tmp_path)
    else:
        (tmp_path / "audit").mkdir()
    if state == "torn":
        _segment(tmp_path).write_bytes(_segment(tmp_path).read_bytes()[:-5])
    elif state == "tampered":
        _tamper(_segment(tmp_path), 2)
    elif state == "recovered":
        _tear_and_recover(tmp_path)
    code = main(["audit", "verify", "--out", str(tmp_path), "--engagement", ENG_ID])
    printed = capsys.readouterr().out
    if state == "missing":
        with pytest.raises(reader.NotFound):
            reader.verify_audit(tmp_path, ENG_ID)
        assert code == 2
        return
    verdict = reader.verify_audit(tmp_path, ENG_ID)
    assert verdict.verified == (code == 0) == (state in ("good", "recovered"))
    assert all(f"{s.size} bytes  sha256 {s.sha256}" in printed for s in verdict.segments)
    if verdict.verified:
        assert f"verified, {verdict.entries} entries in {len(verdict.segments)} segment(s)" in printed
    else:
        assert verdict.damage["detail"] in printed


def test_events_beside_a_process_that_appends(tmp_path):
    """Every page is whole entries, and together they are the log."""
    code = textwrap.dedent("""
        import sys
        sys.path.insert(0, sys.argv[1])
        from op06d.audit import AuditLog
        log = AuditLog(sys.argv[2], sys.argv[3])
        for i in range(300):
            log.record("event", reason="x" * 5000)
    """)
    path = _log(tmp_path).path
    path.touch()
    proc = subprocess.Popen([sys.executable, "-c", code, SRC, str(path), ENG_ID])
    entries, cursor = [], None
    try:
        while True:
            ended = proc.poll() is not None
            page = reader.events(tmp_path, ENG_ID, cursor)
            entries, cursor = entries + page.entries, page.cursor
            if ended:
                break
    finally:
        proc.kill()
        proc.wait()
    assert proc.returncode == 0 and entries == read_log(path) and len(entries) == 300


# --- op06d runs --------------------------------------------------------------------------------

def test_op06d_runs_prints_one_line_per_run(tmp_path, capsys):
    run_id = _finished(tmp_path)
    db = (tmp_path / "evidence.db").rename(tmp_path / "copied.db")  # any file name
    store = EvidenceStore(db)
    first, second = store.get_run(run_id), store.start_run(ENG)
    assert main(["runs", "--db", str(db)]) == 0
    assert capsys.readouterr().out.splitlines() == [
        f"{run_id}  {ENG_ID}  started={first.started_at}  finished={first.ended_at}  status=completed  "
        "executed=2 denied=1 declined=0 tool_errors=0 findings=2",
        f"{second}  {ENG_ID}  started={store.get_run(second).started_at}  finished=-  status=running  "
        "executed=0 denied=0 declined=0 tool_errors=0 findings=0"]
    assert main(["runs", "--db", str(tmp_path / "none.db")]) == 2
    assert capsys.readouterr().err == f"error: no evidence store at {tmp_path / 'none.db'}\n"


def test_the_cursor_is_plain_json_without_log_content(tmp_path):
    _fill(tmp_path)
    value = json.loads(base64.urlsafe_b64decode(reader.events(tmp_path, ENG_ID).cursor))
    assert set(value) == {"engagement", "segment", "offset", "lines", "last", "seq", "hash", "prev"}
