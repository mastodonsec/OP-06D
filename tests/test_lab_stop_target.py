# SPDX-License-Identifier: AGPL-3.0-or-later
"""Docker-free tests of lab/stop_target_after.py: it stops the service only
after the run's action_executed entry for the tool on the target (or, with
--when started, its allowed gate_decision), written after it started, and
after --delay; it gives up after its timeout without stopping anything.
Also: lab/engagement-degraded.yaml is lab/engagement-juice-shop.yaml with dvwa.lab first."""

from __future__ import annotations

import datetime as dt
import json
import pathlib
import subprocess
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "lab"))

import stop_target_after as stopper  # noqa: E402

START = dt.datetime(2026, 12, 1, 10, 0, tzinfo=dt.timezone.utc)


def _line(event, tool, target, minutes, **more):
    ts = (START + dt.timedelta(minutes=minutes)).isoformat().replace("+00:00", "Z")
    return json.dumps({"event": event, "tool": tool, "target": target, "ts": ts, **more})


def test_only_the_tools_executed_entry_on_the_target_after_the_start_counts():
    lines = [_line("action_executed", "nmap", "dvwa.lab", -1),      # an earlier run's
             _line("gate_decision", "nmap", "'dvwa.lab'", 1),
             _line("action_executed", "httpx", "'dvwa.lab'", 1),
             _line("action_executed", "nmap", "'juice-shop.lab'", 1),
             '{"event": "action_exe']                                  # still being written
    assert not stopper.executed(lines, "nmap", "dvwa.lab", START)
    assert stopper.executed(lines + [_line("action_executed", "nmap", "'dvwa.lab'", 2)], "nmap", "dvwa.lab", START)


def test_started_is_the_tools_allowed_gate_decision_on_the_target():
    lines = [_line("gate_decision", "ffuf", "'juice-shop.lab'", 1, allowed=False),
             _line("gate_decision", "watchdog", "'juice-shop.lab'", 1, allowed=True),
             _line("gate_decision", "ffuf", "'dvwa.lab'", 1, allowed=True),
             _line("gate_decision", "ffuf", "'juice-shop.lab'", -1, allowed=True)]  # an earlier run's
    assert not stopper.executed(lines, "ffuf", "juice-shop.lab", START, "started")
    started = lines + [_line("gate_decision", "ffuf", "'juice-shop.lab'", 2, allowed=True)]
    assert stopper.executed(started, "ffuf", "juice-shop.lab", START, "started")
    assert not stopper.executed(started, "ffuf", "juice-shop.lab", START)  # not executed yet


class Compose:
    def __init__(self, returncode=0):
        self.calls, self.returncode = [], returncode

    def __call__(self, argv, check=False):
        self.calls.append(argv)
        return subprocess.CompletedProcess(argv, self.returncode)


def test_it_stops_the_service_once_the_entry_is_there(tmp_path):
    (tmp_path / "lab.audit.jsonl").write_text(_line("action_executed", "nmap", "'dvwa.lab'", 1) + "\n",
                                              encoding="utf-8")
    compose = Compose()
    rc = stopper.main(["--audit-dir", str(tmp_path), "--target", "dvwa.lab", "--service", "dvwa", "--timeout", "0"],
                      run=compose, now=lambda: START)
    assert rc == 0 and compose.calls == [["docker", "compose", "-f", "lab/docker-compose.yml", "kill", "dvwa"]]


def test_with_when_started_it_stops_the_service_after_the_delay(tmp_path):
    (tmp_path / "lab.audit.jsonl").write_text(
        _line("gate_decision", "openvas", "'dvwa.lab'", 1, allowed=True) + "\n", encoding="utf-8")
    compose, sleeps = Compose(), []
    rc = stopper.main(["--audit-dir", str(tmp_path), "--target", "dvwa.lab", "--service", "dvwa", "--tool", "openvas",
                       "--when", "started", "--delay", "90", "--timeout", "0"],
                      run=compose, now=lambda: START, sleep=sleeps.append)
    assert rc == 0 and sleeps == [90.0]
    assert compose.calls == [["docker", "compose", "-f", "lab/docker-compose.yml", "kill", "dvwa"]]


def test_it_gives_up_without_stopping_anything(tmp_path):
    compose = Compose()
    rc = stopper.main(["--audit-dir", str(tmp_path / "absent"), "--target", "dvwa.lab", "--service", "dvwa",
                       "--timeout", "0"], run=compose, now=lambda: START)
    assert rc == 1 and compose.calls == []
    assert stopper.main(["--audit-dir", str(tmp_path), "--target", "dvwa.lab", "--service", "dvwa", "--timeout",
                         "0"], run=Compose(1), now=lambda: START - dt.timedelta(hours=1)) == 1


def test_wait_for_polls_until_its_timeout(tmp_path):
    clock = {"t": 0.0}
    sleeps = []

    def sleep(s):
        sleeps.append(s)
        clock["t"] += s

    assert not stopper.wait_for(tmp_path, "nmap", "dvwa.lab", START, 1.0, sleep=sleep, monotonic=lambda: clock["t"])
    assert sleeps and all(s == stopper.POLL_S for s in sleeps)


def test_the_degraded_engagement_is_the_juice_shop_engagement_with_dvwa_first():
    base = yaml.safe_load((ROOT / "lab" / "engagement-juice-shop.yaml").read_text(encoding="utf-8"))
    degraded = yaml.safe_load((ROOT / "lab" / "engagement-degraded.yaml").read_text(encoding="utf-8"))
    assert base.pop("engagement") != degraded.pop("engagement")
    assert degraded["scope"]["in_scope"] == ["dvwa.lab", "juice-shop.lab", "172.31.77.11", "172.31.77.10"]
    assert sorted(degraded["scope"]["in_scope"]) == sorted(base["scope"]["in_scope"])
    assert {k: v for k, v in degraded.items() if k != "scope"} == {k: v for k, v in base.items() if k != "scope"}
    assert degraded["scope"]["out_of_scope"] == base["scope"]["out_of_scope"]
