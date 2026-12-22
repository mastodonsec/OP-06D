# SPDX-License-Identifier: AGPL-3.0-or-later
"""Stops a lab target once a run has scanned it, or while a tool scans it, to
check that OP-06D notices a target that degrades during a run.

Host-side, stdlib only. It watches a run's audit log (the ``*.jsonl`` files in
``--audit-dir``, as the run writes them under ``lab/captures/``) for an entry
of ``--tool`` on ``--target`` written after this script started, waits
``--delay`` seconds, then runs ``docker compose -f lab/docker-compose.yml kill
<service>``. With ``--when executed`` (the default) the entry is the action's
``action_executed`` (the tool is done), so the run's later actions against that
target meet a stopped container. With ``--when started`` it is the allowed
``gate_decision`` that starts the action, so the target stops while the tool
runs. OP-06D itself never gets Docker access: this script runs on the host,
next to the run.

    python lab/stop_target_after.py --audit-dir lab/captures/degraded/audit --target dvwa.lab --service dvwa

    python lab/stop_target_after.py --audit-dir lab/captures/watchdog/audit --target juice-shop.lab --service juice-shop --tool ffuf --when started --delay 90

Exit status: 0 when the target was stopped, 1 when the entry did not appear
within ``--timeout`` seconds or the compose call failed.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib
import subprocess
import sys
import time
from typing import Callable, Iterable

COMPOSE_FILE = "lab/docker-compose.yml"
POLL_S = 0.2
EXECUTED, STARTED = "executed", "started"


def _parse_ts(value: object) -> dt.datetime | None:
    if not isinstance(value, str):
        return None
    try:
        ts = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=dt.timezone.utc)


def executed(lines: Iterable[str], tool: str, target: str, since: dt.datetime, when: str = EXECUTED) -> bool:
    """Whether ``lines`` (audit log lines) hold an entry of ``tool`` on
    ``target`` written at or after ``since``: its ``action_executed``, or with
    ``when`` ``started`` its allowed ``gate_decision``."""
    for line in lines:
        try:
            entry = json.loads(line)
        except ValueError:
            continue  # a line still being written
        if not isinstance(entry, dict):
            continue
        if when == STARTED:
            if entry.get("event") != "gate_decision" or entry.get("allowed") is not True:
                continue
        elif entry.get("event") != "action_executed":
            continue
        if entry.get("tool") != tool or str(entry.get("target") or "").strip("'\"") != target:
            continue
        ts = _parse_ts(entry.get("ts"))
        if ts is not None and ts >= since:
            return True
    return False


def wait_for(audit_dir: pathlib.Path, tool: str, target: str, since: dt.datetime, timeout: float, *,
             when: str = EXECUTED, sleep: Callable[[float], None] = time.sleep,
             monotonic: Callable[[], float] = time.monotonic) -> bool:
    """Poll ``audit_dir`` until ``executed`` holds for one of its logs, or ``timeout`` passes."""
    end = monotonic() + timeout
    while True:
        for path in sorted(audit_dir.glob("*.jsonl")) if audit_dir.is_dir() else []:
            try:
                text = path.read_text(encoding="utf-8")
            except OSError:
                continue
            if executed(text.splitlines(), tool, target, since, when):
                return True
        if monotonic() >= end:
            return False
        sleep(POLL_S)


def main(argv: list[str] | None = None, *, run: Callable[..., subprocess.CompletedProcess] = subprocess.run,
         now: Callable[[], dt.datetime] = lambda: dt.datetime.now(dt.timezone.utc),
         sleep: Callable[[float], None] = time.sleep) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--audit-dir", required=True, type=pathlib.Path,
                        help="the run's audit folder on the host, e.g. lab/captures/degraded/audit")
    parser.add_argument("--target", required=True, help="the action target to wait for, e.g. dvwa.lab")
    parser.add_argument("--service", required=True, help="the compose service to stop, e.g. dvwa")
    parser.add_argument("--tool", default="nmap", help="the tool whose action to wait for (default nmap)")
    parser.add_argument("--when", choices=(EXECUTED, STARTED), default=EXECUTED,
                        help="stop after the tool's action has executed (default) or once it has started")
    parser.add_argument("--delay", type=float, default=0.0,
                        help="seconds to wait after that before stopping the service (default 0)")
    parser.add_argument("--timeout", type=float, default=1800.0, help="seconds to wait (default 1800)")
    args = parser.parse_args(argv)
    if args.delay < 0:
        parser.error("--delay must not be negative")
    since = now()
    print(f"waiting for {args.tool} on {args.target} to have {args.when} in {args.audit_dir} ...", flush=True)
    if not wait_for(args.audit_dir, args.tool, args.target, since, args.timeout, when=args.when):
        print(f"no {args.tool} action on {args.target} {args.when} within {args.timeout:g}s; "
              f"{args.service} left running", file=sys.stderr)
        return 1
    if args.delay:
        print(f"{args.tool} on {args.target} {args.when}; stopping {args.service} in {args.delay:g}s ...",
              flush=True)
        sleep(args.delay)
    done = run(["docker", "compose", "-f", COMPOSE_FILE, "kill", args.service], check=False)
    if done.returncode != 0:
        print(f"docker compose kill {args.service} failed (exit {done.returncode})", file=sys.stderr)
        return 1
    print(f"{args.tool} on {args.target} {args.when}; stopped {args.service} at "
          f"{now().isoformat(timespec='seconds')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
