# SPDX-License-Identifier: AGPL-3.0-or-later
"""The tool processes a run starts: their process group, their death with
OP-06D, and the record of them in the evidence store.

POSIX: ``op06d.tools.run_subprocess`` starts every tool in its own session,
so its process group holds the tool and everything the tool starts.
``GroupProcess`` is the handle the stop paths (an operator stop, the deadline
guard, the timeout kill) signal: it signals the whole group, and falls back to
the tool's own pid when the group is gone. On Linux the tool also gets
``PR_SET_PDEATHSIG = SIGKILL``, so it dies if OP-06D is killed. Windows: the
process is used as it is.

While a run is in progress (``recording``), each started tool is recorded for
the run (``EvidenceStore.record_child``) and the record is cleared when the
tool exits. ``op06d runs --close`` reads what is left: ``matches`` says whether
a recorded process is still the same one (Linux: its /proc start time; macOS:
its command name), and ``stop`` stops it.
"""

from __future__ import annotations

import os
import signal
import sys
import time
from contextlib import contextmanager
from typing import Any, Callable, Iterator

__all__ = [
    "GroupProcess", "pdeathsig_preexec", "proc_starttime", "command_name", "recording",
    "started", "ended", "alive", "matches", "stop",
]

POSIX = os.name == "posix"
LINUX = sys.platform.startswith("linux")
_PR_SET_PDEATHSIG = 1
_MAXCOMLEN = 16  # macOS: proc_name returns at most this many characters


class GroupProcess:
    """A ``subprocess.Popen`` started in its own session, signalled as a group."""

    def __init__(self, proc: Any) -> None:
        self.proc = proc
        self.pgid = proc.pid  # start_new_session: the tool leads its own group

    @property
    def pid(self) -> int:
        return self.proc.pid

    def poll(self) -> int | None:
        """None while the tool or anything left in its group is still running."""
        code = self.proc.poll()
        if code is None:
            return None
        try:
            os.killpg(self.pgid, 0)
        except OSError:
            return code
        return None

    def send_signal(self, sig: int) -> None:
        try:
            os.killpg(self.pgid, sig)
            return
        except ProcessLookupError:
            pass  # the group is gone
        except OSError:
            pass
        try:
            self.proc.send_signal(sig)  # no-op once the tool has been waited for
        except OSError:
            pass

    def terminate(self) -> None:
        self.send_signal(signal.SIGTERM)

    def kill(self) -> None:
        self.send_signal(signal.SIGKILL)

    def wait(self, timeout: float | None = None) -> int:
        return self.proc.wait(timeout)


_prctl: Any = None


def pdeathsig_preexec() -> Callable[[], None] | None:
    """Linux only: a ``preexec_fn`` that makes the child die with SIGKILL when
    its parent dies. None where prctl is not available."""
    global _prctl
    if not LINUX:
        return None
    if _prctl is None:
        try:
            import ctypes
            import ctypes.util

            libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
            _prctl = libc.prctl
        except (OSError, AttributeError, ImportError):
            _prctl = False
    if not _prctl:
        return None
    prctl, parent = _prctl, os.getpid()

    def preexec() -> None:
        prctl(_PR_SET_PDEATHSIG, int(signal.SIGKILL), 0, 0, 0)
        if os.getppid() != parent:  # the parent died before prctl took effect
            os.kill(os.getpid(), signal.SIGKILL)

    return preexec


def proc_starttime(pid: int) -> int | None:
    """Linux: the process's start time (``/proc/<pid>/stat`` field 22, clock
    ticks since boot). None elsewhere or when the process is gone."""
    if not LINUX:
        return None
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            stat = f.read().decode("ascii", "replace")
        return int(stat.rsplit(")", 1)[1].split()[19])
    except (OSError, IndexError, ValueError):
        return None


def command_name(pid: int) -> str | None:
    """macOS: the process's command name (libproc ``proc_name``, at most
    ``MAXCOMLEN`` characters), or None. Starts no process."""
    if sys.platform != "darwin":
        return None
    try:
        import ctypes

        libproc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
        buf = ctypes.create_string_buffer(256)
        n = libproc.proc_name(int(pid), buf, ctypes.sizeof(buf))
    except (OSError, AttributeError, ValueError):
        return None
    return buf.value.decode("utf-8", "replace") if n > 0 else None


# -- the record of a run's tool processes -------------------------------------------

_recorder: tuple[Callable[..., Any], Callable[[Any], None]] | None = None


@contextmanager
def recording(start: Callable[..., Any], end: Callable[[Any], None]) -> Iterator[None]:
    """While active, ``started`` calls ``start(tool=, pid=, pgid=, proc_starttime=)``
    and ``ended`` calls ``end(token)`` with what ``start`` returned."""
    global _recorder
    previous, _recorder = _recorder, (start, end)
    try:
        yield
    finally:
        _recorder = previous


def started(tool: str, pid: int, pgid: int | None) -> Any:
    """Record a started tool process (best effort: a failed record never stops the tool)."""
    if _recorder is None:
        return None
    try:
        return _recorder[0](tool=tool, pid=pid, pgid=pgid, proc_starttime=proc_starttime(pid))
    except Exception:
        return None


def ended(token: Any) -> None:
    if _recorder is None or token is None:
        return
    try:
        _recorder[1](token)
    except Exception:
        pass


# -- the recovery command ------------------------------------------------------------

def alive(pid: int) -> bool:
    if not POSIX or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def matches(*, pid: int, tool: str, recorded_starttime: int | None) -> tuple[bool, str]:
    """Whether the recorded process is alive and still the tool OP-06D started,
    with the reason when it is not."""
    if not POSIX:
        return False, "not checked on this platform"
    if not alive(pid):
        return False, "not running"
    if LINUX:
        now = proc_starttime(pid)
        if recorded_starttime is None or now is None or now != recorded_starttime:
            return False, "pid now belongs to another process (start time differs)"
        return True, "start time matches"
    if sys.platform == "darwin":
        name = command_name(pid)
        if name is None or name != os.path.basename(tool)[:_MAXCOMLEN]:
            return False, f"pid now belongs to another process (command {name!r})"
        return True, "command name matches"
    return False, "not checked on this platform"


def stop(pid: int, pgid: int | None, *, grace: float = 3.0) -> str:
    """Terminate the process group (or the pid), then kill it after ``grace``
    seconds. Returns how it ended: ``terminated``, ``killed`` or ``gone``."""

    def send(sig: int) -> bool:
        if pgid:
            try:
                os.killpg(pgid, sig)
                return True
            except OSError:
                pass
        try:
            os.kill(pid, sig)
            return True
        except OSError:
            return False

    if not send(signal.SIGTERM):
        return "gone"
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline:
        if not _group_alive(pid, pgid):
            return "terminated"
        time.sleep(0.05)
    send(signal.SIGKILL)
    return "killed"


def _group_alive(pid: int, pgid: int | None) -> bool:
    if pgid:
        try:
            os.killpg(pgid, 0)
            return True
        except OSError:
            pass
    if not alive(pid):
        return False
    # A zombie (exited, not yet waited for by its parent) is not running.
    if LINUX:
        try:
            with open(f"/proc/{pid}/stat", "rb") as f:
                return f.read().decode("ascii", "replace").rsplit(")", 1)[1].split()[0] != "Z"
        except (OSError, IndexError):
            return False
    return True
