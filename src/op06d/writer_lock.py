# SPDX-License-Identifier: AGPL-3.0-or-later
"""One writer per output folder: an OS file lock on ``<folder>/op06d.lock``.

``op06d run`` takes it before the audit log is opened (so before
``run_started`` and before anything is sent to a target or the egress
gateway) and holds it until the run is closed and its report written.
``op06d runs --close`` and ``op06d audit recover`` take it too, and so does
every lab step that writes an audit log. Readers (``verify_log``, report
rendering, ``op06d audit verify``) do not.

The lock is the operating system's, never the file's content:
``fcntl.flock`` on POSIX, ``msvcrt.locking`` on Windows, both non-blocking.
A process that dies releases it with its file handles. The file also records
the holder (command, pid, host, engagement, run id, start time) for the
message a second writer prints; that record is information only. A holder
that released the lock marks its record ``released_at``, so the record of a
holder that is gone is shown as "last held by", never trusted as a lock.

On Windows the locked byte lies past the holder record (``LOCK_OFFSET``),
because a byte range locked with ``msvcrt.locking`` cannot be read by any
other handle; the record at the start of the file stays readable.

``probe`` says whether the lock is held without taking it, so it can never
make a starting run fail, and without writing anything.
"""

from __future__ import annotations

import json
import os
import platform as _platform_info
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

LOCK_NAME = "op06d.lock"
RECORD_BYTES = 4096  # the holder record, padded with spaces; rewritten in place, never truncated
LOCK_OFFSET = 1 << 20  # Windows: the byte that is locked, past the record

_FIELD_CHARS = 200


class WriterLockHeld(Exception):
    """Another process holds the writer lock on the folder."""

    def __init__(self, folder: Path, lock_path: Path, holder: dict[str, Any] | None) -> None:
        self.folder, self.lock_path, self.holder = folder, lock_path, holder
        super().__init__(f"another op06d process is writing to {folder}: {describe_holder(holder)}")


class WriterLockError(Exception):
    """The lock file could not be created, opened or locked for another reason."""


def _clean(value: object) -> str:
    text = "".join(c if c.isprintable() else "?" for c in str(value))
    return text[:_FIELD_CHARS]


def describe_holder(holder: dict[str, Any] | None) -> str:
    """One line for the holder record, as a second writer shows it."""
    if not holder:
        return "the holder has not recorded itself in the lock file yet"
    parts = [_clean(holder.get("command") or "op06d")]
    if holder.get("pid") is not None:
        parts.append(f"pid {_clean(holder['pid'])}")
    if holder.get("host"):
        parts.append(f"on host {_clean(holder['host'])}")
    if holder.get("engagement"):
        parts.append(f"engagement {_clean(holder['engagement'])}")
    if holder.get("run_id"):
        parts.append(f"run {_clean(holder['run_id'])}")
    if holder.get("started_at"):
        parts.append(f"since {_clean(holder['started_at'])}")
    text = ", ".join(parts)
    if holder.get("released_at"):
        return f"last held by {text} (released at {_clean(holder['released_at'])})"
    return f"held by {text}"


def read_holder(lock_path: str | Path) -> dict[str, Any] | None:
    """The holder record in a lock file, or None when there is none or it cannot be read."""
    try:
        with open(lock_path, "rb") as f:
            raw = f.read(RECORD_BYTES)
    except OSError:
        return None
    try:
        record = json.loads(raw.decode("utf-8").strip() or "null")
    except (UnicodeDecodeError, ValueError):
        return None
    return record if isinstance(record, dict) else None


# --- the operating system's lock, per platform -------------------------------------------

def _lock_posix(fd: int) -> bool:
    import fcntl

    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return False
    return True


def _unlock_posix(fd: int) -> None:
    import fcntl

    fcntl.flock(fd, fcntl.LOCK_UN)


def _lock_windows(fd: int) -> bool:
    import msvcrt

    os.lseek(fd, LOCK_OFFSET, os.SEEK_SET)
    try:
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
    except OSError:  # held by another handle (EACCES / EDEADLOCK)
        return False
    return True


def _unlock_windows(fd: int) -> None:
    import msvcrt

    os.lseek(fd, LOCK_OFFSET, os.SEEK_SET)
    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)


def _platform() -> tuple[Callable[[int], bool], Callable[[int], None]]:
    if sys.platform == "win32":
        return _lock_windows, _unlock_windows
    return _lock_posix, _unlock_posix


# --- looking at the lock without taking it ------------------------------------------------

HELD, FREE, UNKNOWN = "held", "free", "unknown"
# /proc/locks shows only the locks of processes this process's PID namespace can
# see; in the machine's first one (this inode number, fixed by Linux) that is all of them.
_FIRST_PID_NAMESPACE = "pid:[4026531836]"
# File systems whose locks are all this kernel's. On a network or shared one, another machine may hold the lock.
_LOCAL_FILE_SYSTEMS = frozenset({"ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "tmpfs"})


@dataclass(frozen=True)
class LockState:
    state: str  # HELD, FREE or UNKNOWN
    holder: dict[str, Any] | None = None  # the record in the lock file: information only


def _probe_windows(path: Path, holder: dict[str, Any] | None) -> str:
    """The locked byte cannot be read while another handle holds it. A holder
    in a container or on another machine does not show up here, so an unlocked
    byte means free only when this machine took the lock last."""
    fd = os.open(path, os.O_RDONLY | os.O_BINARY)
    try:
        os.lseek(fd, LOCK_OFFSET, os.SEEK_SET)
        try:
            os.read(fd, 1)
        except PermissionError:
            return HELD
    finally:
        os.close(fd)
    return FREE if holder and holder.get("host") == host_name() else UNKNOWN


def _mount_of(fd: int, proc: Path) -> tuple[str, str]:
    """``(major:minor, file system type)`` of the mount the open file is on."""
    match = re.search(r"^mnt_id:\s*(\d+)$", (proc / f"self/fdinfo/{fd}").read_text(), re.M)
    for line in (proc / "self/mountinfo").read_text(errors="replace").splitlines():
        fields = line.split()
        if match and fields[0] == match[1]:
            return fields[2], fields[fields.index("-") + 1]
    raise OSError("the mount is not listed")


def _probe_linux(path: Path, proc: Path = Path("/proc")) -> str:
    """Whether /proc/locks lists a lock on the file."""
    fd = os.open(path, os.O_RDONLY)
    try:
        inode = os.fstat(fd).st_ino
        device, file_system = _mount_of(fd, proc)
    finally:
        os.close(fd)
    major, minor = (int(n) for n in device.split(":"))
    wanted = f"{major:02x}:{minor:02x}:{inode}"
    for line in (proc / "locks").read_text().splitlines():
        fields = line.split()
        if fields[1:2] == ["FLOCK"] and wanted in fields:
            return HELD
    sees_all = os.readlink(proc / "self/ns/pid") == _FIRST_PID_NAMESPACE
    return FREE if sees_all and file_system in _LOCAL_FILE_SYSTEMS else UNKNOWN


def probe(folder: str | Path) -> LockState:
    """Whether a process holds the writer lock on ``folder``. It never takes the
    lock, not even for a moment, and writes nothing. ``UNKNOWN`` when that
    cannot be told from here, such as from inside a container."""
    path = Path(folder) / LOCK_NAME
    holder = read_holder(path)
    try:
        if sys.platform == "win32":
            state = _probe_windows(path, holder)
        elif sys.platform == "linux":
            state = _probe_linux(path)
        else:
            state = UNKNOWN
    except FileNotFoundError:
        state = UNKNOWN if path.exists() or not Path(folder).is_dir() else FREE  # no lock file: nobody holds it
    except (OSError, ValueError):
        state = UNKNOWN
    return LockState(state, holder)


def host_name() -> str:
    """This machine's name, as the holder record and log_recovered record it."""
    return _platform_info.node() or "unknown"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


_mine: list[WriterLock] = []  # the locks this process holds


def held_here() -> list[str]:
    """The commands this process holds a writer lock for: ``op06d run`` while it runs a scan."""
    return [str(lock.record.get("command")) for lock in list(_mine)]


class WriterLock:
    """The writer lock on one folder, held from ``acquire`` until ``release``.
    ``with acquire(...) as lock:`` releases it on every way out of the block."""

    def __init__(self, folder: Path, fd: int, record: dict[str, Any], unlock: Callable[[int], None]) -> None:
        self.folder = folder
        self.path = folder / LOCK_NAME
        self.record = record
        self._fd: int | None = fd
        self._unlock = unlock

    @property
    def held(self) -> bool:
        return self._fd is not None

    def update(self, **fields: Any) -> None:
        """Add fields to the holder record (the run id, once the run exists)."""
        if self._fd is None:
            return
        self.record = {**self.record, **{k: v for k, v in fields.items() if v is not None}}
        _write_record(self._fd, self.record)

    def release(self) -> None:
        """Mark the record released, unlock and close. Safe to call more than once."""
        fd, self._fd = self._fd, None
        if fd is None:
            return
        if self in _mine:
            _mine.remove(self)
        try:
            try:
                _write_record(fd, {**self.record, "released_at": _now()})
            except OSError:
                pass  # the record is information only; the lock is what counts
            try:
                self._unlock(fd)
            except OSError:
                pass  # closing the file releases it anyway
        finally:
            os.close(fd)

    def __enter__(self) -> WriterLock:
        return self

    def __exit__(self, *exc: object) -> None:
        self.release()


def _write_record(fd: int, record: dict[str, Any]) -> None:
    data = json.dumps(record, sort_keys=True, default=str).encode("utf-8")
    if len(data) > RECORD_BYTES - 1:
        data = json.dumps({k: record.get(k) for k in ("command", "pid", "host", "started_at")},
                          default=str).encode("utf-8")[:RECORD_BYTES - 1]
    os.lseek(fd, 0, os.SEEK_SET)
    os.write(fd, data + b"\n" + b" " * (RECORD_BYTES - 1 - len(data)))
    os.fsync(fd)


def acquire(folder: str | Path, *, command: str, engagement: str | None = None, run_id: str | None = None,
            platform: tuple[Callable[[int], bool], Callable[[int], None]] | None = None) -> WriterLock:
    """Take the writer lock on ``folder`` without waiting. Raises
    ``WriterLockHeld`` (with the holder record) when another process holds
    it, ``WriterLockError`` when the lock file cannot be used. ``platform``
    (tests) replaces the operating system's lock and unlock calls."""
    folder = Path(folder)
    path = folder / LOCK_NAME
    lock, unlock = platform or _platform()
    try:
        flags = os.O_RDWR | os.O_CREAT
        if sys.platform == "win32":
            flags |= os.O_BINARY
        fd = os.open(path, flags, 0o644)
    except OSError as exc:
        raise WriterLockError(f"cannot open the lock file {path}: {exc.strerror or exc}") from None
    try:
        locked = lock(fd)
    except OSError as exc:
        os.close(fd)
        raise WriterLockError(f"cannot lock {path}: {exc.strerror or exc}") from None
    if not locked:
        os.close(fd)
        raise WriterLockHeld(folder, path, read_holder(path))
    record = {"command": command, "pid": os.getpid(), "host": host_name(), "started_at": _now()}
    if engagement:
        record["engagement"] = engagement
    if run_id:
        record["run_id"] = run_id
    held = WriterLock(folder, fd, record, unlock)
    _mine.append(held)
    try:
        _write_record(fd, record)
    except OSError as exc:
        held.release()
        raise WriterLockError(f"cannot write the lock file {path}: {exc.strerror or exc}") from None
    return held
