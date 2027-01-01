# SPDX-License-Identifier: AGPL-3.0-or-later
"""Target health: a target that degrades during a run is quarantined, the
operator is alerted and the report leads with it.

The thresholds file (bundled, versioned, fail closed) and the engagement's
stricter-only ``target_health`` block; ``assess`` on each hard and soft
signal and its edges (the ffuf numbers are those of the Juice Shop case: 4,055
of 7,417 planned requests sent, 293 errors, stopped at its time limit); each
plugin's ``health_signals`` hook; the toolbox's decision path with the
confirmation probe (answers, silent, refused by the gate, at most five ports);
the quarantine for the fixed and the LLM planner; the all-quarantined
termination; OpenVAS refused before the egress check; the tripping action's
findings kept in the store but out of counts and merges; the report, audit
and activity stream; a healthy run unchanged; and ``op06d runs --close``. No
test sends a packet: the probe is replaced, and a real one fails the test."""

from __future__ import annotations

import hashlib
import io
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

import op06d.health_probe as health_probe
from op06d.activity import ActivityStream
from op06d.audit import AuditLog, read_log
from op06d.cli import main, run_engagement
from op06d.engagement import EngagementError, parse_engagement
from op06d.evidence import STATUS_TARGETS_DEGRADED, EvidenceStore
from op06d.gate import Gate
from op06d.llm import LLMSettings
from op06d.nuclei_tool import parse_request_stats
from op06d.orchestrator import Orchestrator, Termination
from op06d.plugins import ffuf as ffuf_plugin
from op06d.plugins import httpx as httpx_plugin
from op06d.plugins import nmap as nmap_plugin
from op06d.plugins import nuclei as nuclei_plugin
from op06d.report import DEGRADED_APPENDIX, DISRUPTION_HEADING, build_report, render_markdown
from op06d.report_render import render_html
from op06d.target_health import (
    DEFAULT_TARGET_HEALTH_PATH,
    HARD,
    SOFT,
    THRESHOLDS,
    TargetHealthError,
    assess,
    checked_signals,
    connection_state,
    load_target_health,
    no_answer,
)
from op06d.toolchain import TOOLCHAIN_ENV
from op06d.tools import GatedToolbox, Outcome, ToolAction, ToolOutput
from test_cli import FakeFfufTool, FakeHttpxTool, FakeNmapTool, FakeNucleiTool
from test_httpx_tool import HTTPX, Runner as HttpxRunner

RULES = load_target_health()
A, B = "203.0.113.11", "203.0.113.10"  # dvwa.test, shop.test
NAMES = {"dvwa.test": A, "shop.test": B}
DEFAULTS = {"request_error_ratio": 0.05, "request_errors_min": 25, "time_limit_sent_ratio": 0.8,
            "request_rate_ratio": 0.5, "request_rate_min_seconds": 30, "connection_failures_min_requests": 5,
            "watchdog_start_seconds": 60, "watchdog_interval_seconds": 30, "watchdog_silent_rounds": 2}
# The Juice Shop case: ffuf at max_rps 50 drove the target out of memory.
JUICE_SENT, JUICE_PLANNED, JUICE_ERRORS = 4055, 7417, 293


@pytest.fixture(autouse=True)
def _no_real_probe(monkeypatch):
    """No test sends a packet: the confirmation probe fails the test unless a test replaces it."""
    monkeypatch.delenv(TOOLCHAIN_ENV, raising=False)

    def refuse(address, port, timeout):
        raise AssertionError(f"the real probe was called: {address}:{port}")

    monkeypatch.setattr(health_probe, "tcp_connect", refuse)


class Probe:
    """The confirmation probe: answers from a script (port -> result), records each call."""

    def __init__(self, answer="silent", **per_port):
        self.answer, self.per_port, self.calls = answer, per_port, []

    def __call__(self, address, port, timeout):
        self.calls.append((address, port, timeout))
        return self.per_port.get(str(port), self.answer)


# --- the thresholds file -------------------------------------------------------------------

def test_the_bundled_thresholds_load_with_their_version_and_hash():
    raw = Path(DEFAULT_TARGET_HEALTH_PATH).read_bytes()
    assert RULES.version == "4" and RULES.file == "target_health.json"
    assert RULES.sha256 == hashlib.sha256(raw).hexdigest()
    assert dict(RULES.thresholds) == DEFAULTS
    assert set(json.loads(raw)) == {"description", "version", "thresholds"}


def _bad(tmp_path, data) -> str:
    path = tmp_path / "target_health.json"
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    return str(path)


GOOD = {"description": "x", "version": "1", "thresholds": DEFAULTS}
BROKEN = {
    "not json": "{",
    "not an object": [],
    "no version": {"description": "x", "thresholds": DEFAULTS},
    "empty version": {**GOOD, "version": " "},
    "extra key": {**GOOD, "rules": {}},
    "missing threshold": {**GOOD, "thresholds": {k: v for k, v in DEFAULTS.items() if k != "request_errors_min"}},
    "unknown threshold": {**GOOD, "thresholds": {**DEFAULTS, "cpu": 1}},
    "ratio above 1": {**GOOD, "thresholds": {**DEFAULTS, "request_error_ratio": 1.5}},
    "ratio of 0": {**GOOD, "thresholds": {**DEFAULTS, "time_limit_sent_ratio": 0}},
    "fractional count": {**GOOD, "thresholds": {**DEFAULTS, "request_errors_min": 2.5}},
    "bool": {**GOOD, "thresholds": {**DEFAULTS, "request_errors_min": True}},
    "string": {**GOOD, "thresholds": {**DEFAULTS, "request_rate_ratio": "0.5"}},
}


@pytest.mark.parametrize("case", sorted(BROKEN))
def test_an_unusable_thresholds_file_fails_closed(tmp_path, case):
    with pytest.raises(TargetHealthError, match="target health thresholds"):
        load_target_health(_bad(tmp_path, BROKEN[case]))


def test_a_missing_thresholds_file_fails_closed(tmp_path):
    with pytest.raises(TargetHealthError, match="could not read"):
        load_target_health(str(tmp_path / "absent.json"))


def test_a_run_with_an_unusable_thresholds_file_does_not_start(tmp_path):
    nmap = FakeNmapTool()
    with pytest.raises(TargetHealthError):
        run_engagement(_engagement(tmp_path / "e.yaml", ["shop.test"]), tmp_path / "out", tools=[nmap],
                       resolver=_resolver, non_interactive=True, run_now=True,
                       target_health_path=_bad(tmp_path, BROKEN["missing threshold"]))
    assert nmap.calls == [] and not (tmp_path / "out" / "evidence.db").exists()


# --- the engagement's target_health block ----------------------------------------------------

def _engagement_data(in_scope, **extra):
    now = datetime.now(timezone.utc)
    return {
        "engagement": "health-test",
        "authorization": {"client": "Test Client", "signed_scope_ref": "SOW-1", "authorized_by": "ops@example.com",
                          "window": [(now - timedelta(hours=1)).isoformat(), (now + timedelta(hours=2)).isoformat()]},
        "scope": {"in_scope": list(in_scope), "out_of_scope": []},
        "intensity": {"max_rps": 50, "destructive": False},
        "objective": "target health test",
        **extra,
    }


def _engagement(path: Path, in_scope, **extra) -> Path:
    path.write_text(yaml.safe_dump(_engagement_data(in_scope, **extra)), encoding="utf-8")
    return path


def _resolver(host):
    return [NAMES[host]]


STRICTER = {"request_error_ratio": 0.02, "request_errors_min": 10, "time_limit_sent_ratio": 0.9,
            "request_rate_ratio": 0.75, "request_rate_min_seconds": 10, "connection_failures_min_requests": 3,
            "watchdog_start_seconds": 30, "watchdog_interval_seconds": 15, "watchdog_silent_rounds": 1}
LOOSER = {"request_error_ratio": 0.1, "request_errors_min": 50, "time_limit_sent_ratio": 0.5,
          "request_rate_ratio": 0.25, "request_rate_min_seconds": 60, "connection_failures_min_requests": 10,
          "watchdog_start_seconds": 120, "watchdog_interval_seconds": 60, "watchdog_silent_rounds": 3}


def test_the_engagement_may_make_every_threshold_stricter():
    eng = parse_engagement(yaml.safe_dump(_engagement_data([A], target_health=STRICTER)))
    assert eng.target_health.values() == STRICTER
    rules = RULES.tightened(eng.target_health.values())
    assert dict(rules.thresholds) == STRICTER and dict(rules.engagement) == STRICTER
    assert rules.as_dict()["engagement"] == STRICTER and rules.sha256 == RULES.sha256
    same = parse_engagement(yaml.safe_dump(_engagement_data([A], target_health=DEFAULTS)))
    assert dict(RULES.tightened(same.target_health.values()).thresholds) == DEFAULTS
    assert parse_engagement(yaml.safe_dump(_engagement_data([A]))).target_health is None


@pytest.mark.parametrize("name", sorted(THRESHOLDS))
def test_the_engagement_may_not_loosen_a_threshold(name):
    with pytest.raises(EngagementError, match=f"{name}: .* would loosen the target_health.json value"):
        parse_engagement(yaml.safe_dump(_engagement_data([A], target_health={name: LOOSER[name]})))
    with pytest.raises(TargetHealthError, match=f"target_health.{name}: .* would loosen"):
        RULES.tightened({name: LOOSER[name]})


@pytest.mark.parametrize("block, message", [
    ({"request_errors_min": 12.5}, "must be a whole number"),
    ({"request_errors_min": True}, "must be a number"),
    ({"request_error_ratio": "0.01"}, "must be a number"),
    ({"request_error_ratio": 0}, "must be greater than 0"),
    ({"request_errors_min": None}, "give a value or leave the key out"),
    ({"cpu_load": 0.5}, "cpu_load"),
])
def test_the_engagement_block_refuses_unusable_values(block, message):
    with pytest.raises(EngagementError, match=message):
        parse_engagement(yaml.safe_dump(_engagement_data([A], target_health=block)))


# --- assess: each signal and its edges ----------------------------------------------------

def _requests(sent, errors, planned=None, stopped=False, paced=True):
    return {"kind": "requests", "sent": sent, "errors": errors, "planned": planned,
            "stopped_at_time_limit": stopped, "paced": paced}


def _assess(*signals, seen=frozenset({80}), alive=True, max_rps=50, seconds=0.0, rules=RULES, tool="ffuf"):
    return assess(checked_signals(list(signals)), tool=tool, seen_open=seen, seen_alive=alive,
                  max_rps=max_rps, seconds=seconds, rules=rules)


def _codes(found):
    return [(s.level, s.code) for s in found]


def test_the_juice_shop_case_gives_three_soft_signals_and_no_hard_one():
    found = _assess(_requests(JUICE_SENT, JUICE_ERRORS, JUICE_PLANNED, stopped=True), seconds=600)
    assert _codes(found) == [(SOFT, "request_errors"), (SOFT, "time_limit"), (SOFT, "request_rate")]
    errors, limit, rate = (s.text for s in found)
    assert errors == "293 of the 4055 requests ffuf sent failed (7.2%; threshold 5% and at least 25)"
    assert limit == ("ffuf stopped at its time limit with 4055 of 7417 planned requests sent (54.7%; "
                     "threshold 80%)")
    assert rate == "ffuf achieved 6.8 requests/s over 600s, under 50% of max_rps 50 (25/s)"


def test_the_juice_shop_errors_alone_and_the_time_limit_alone_each_count():
    assert _codes(_assess(_requests(JUICE_SENT, JUICE_ERRORS))) == [(SOFT, "request_errors")]
    assert _codes(_assess(_requests(JUICE_SENT, 0, JUICE_PLANNED, stopped=True))) == [(SOFT, "time_limit")]
    # the same counts without the stop at the time limit: the requests were all sent in time
    assert _assess(_requests(JUICE_SENT, 0, JUICE_PLANNED, stopped=False)) == []


@pytest.mark.parametrize("sent, errors, expected", [
    (500, 25, True),    # 5.0% and 25: both thresholds met
    (501, 25, False),   # 4.99%
    (480, 24, False),   # 5% but under the minimum of 25 errors
    (100, 24, False),   # 24%, still under the minimum
    (100, 25, True),
])
def test_request_errors_edges(sent, errors, expected):
    found = _assess(_requests(sent, errors))
    assert (_codes(found) == [(SOFT, "request_errors")]) is expected, found


@pytest.mark.parametrize("sent, planned, expected", [(5933, 7417, True), (5934, 7417, False),
                                                     (799, 1000, True), (800, 1000, False)])
def test_time_limit_edges(sent, planned, expected):
    found = _assess(_requests(sent, 0, planned, stopped=True))
    assert (_codes(found) == [(SOFT, "time_limit")]) is expected, found


@pytest.mark.parametrize("sent, seconds, paced, expected", [
    (749, 30, True, True),     # 24.97/s against 25/s
    (750, 30, True, False),    # exactly half of max_rps
    (10, 29, True, False),     # too short an action to judge its rate
    (10, 30, False, False),    # not paced at max_rps (nuclei)
])
def test_request_rate_edges(sent, seconds, paced, expected):
    found = _assess(_requests(sent, 0, paced=paced), seconds=seconds)
    assert (_codes(found) == [(SOFT, "request_rate")]) is expected, found


def test_every_request_failing_is_hard_from_the_minimum():
    assert _codes(_assess(_requests(5, 5))) == [(HARD, "all_requests_failed")]
    assert _codes(_assess(_requests(JUICE_SENT, JUICE_SENT, JUICE_PLANNED, stopped=True))) == [
        (HARD, "all_requests_failed")]
    assert _assess(_requests(4, 4)) == []  # too few requests to say
    assert _assess(_requests(0, 0)) == []


@pytest.mark.parametrize("state", ["refused", "reset", "silent"])
def test_a_port_seen_open_that_is_now_closed_is_hard(state):
    found = _assess({"kind": "port", "port": 80, "state": state, "detail": "httpx: x"})
    assert _codes(found) == [(HARD, "port_lost")]
    assert found[0].text == f"port 80/tcp, open earlier in this run, is now {state} (httpx: x)"


def test_a_port_never_seen_open_or_still_open_says_nothing():
    assert _assess({"kind": "port", "port": 81, "state": "refused"}) == []
    assert _assess({"kind": "port", "port": 80, "state": "open"}) == []


def test_host_unresponsive_and_connection_failures_are_hard():
    assert _codes(_assess({"kind": "host_unresponsive", "detail": "nmap: host down"})) == [
        (HARD, "host_unresponsive")]
    assert _codes(_assess({"kind": "connection_failed", "detail": "no route to host"})) == [
        (HARD, "connection_failed")]


def test_nothing_counts_for_an_address_the_run_never_saw_answer():
    assert _assess({"kind": "host_unresponsive"}, _requests(5, 5), seen=frozenset(), alive=False) == []


def test_stricter_engagement_thresholds_detect_sooner():
    rules = RULES.tightened({"request_errors_min": 10, "request_error_ratio": 0.02})
    assert _assess(_requests(500, 10)) == []
    assert _codes(_assess(_requests(500, 10), rules=rules)) == [(SOFT, "request_errors")]


def test_malformed_signals_are_dropped():
    assert checked_signals([{"kind": "port", "port": 0, "state": "refused"},
                            {"kind": "port", "port": 80, "state": "maybe"},
                            {"kind": "requests", "sent": -1, "errors": 0},
                            {"kind": "requests", "sent": True, "errors": 0},
                            {"kind": "cpu"}, "x", {"kind": "host_unresponsive", "address": 5}]) == []
    assert checked_signals("not a list") == []


@pytest.mark.parametrize("text, state", [
    ('22 chain="connection refused"', "refused"),
    ("dial tcp 1.2.3.4:80: connect: connection reset by peer", "reset"),
    ("read tcp 1.2.3.4:5->6.7.8.9:22: read: connection reset by peer", None),  # after the connect
    ("dial tcp 1.2.3.4:80: i/o timeout", "silent"),
    ("dial tcp 1.2.3.4:80: connect: no route to host", "silent"),
    ("read tcp 1.2.3.4:5->6.7.8.9:80: i/o timeout", None),  # a slow answer, not a closed port
    ('malformed HTTP response "SSH-2.0-OpenSSH_9.6"', None),
    ('443 chain="no route to host"', "silent"),  # httpx 1.13.1, a stopped container
    ("context deadline exceeded", None),  # the same, or a port that took the connection and never answered
    (None, None),
])
def test_connection_state_names_only_connect_failures(text, state):
    assert connection_state(text) == state


@pytest.mark.parametrize("text, expected", [
    ("context deadline exceeded", True),
    ("read tcp 1.2.3.4:5->6.7.8.9:80: i/o timeout", True),
    ("dial tcp 1.2.3.4:80: i/o timeout", False),  # silent: names the connect
    ('443 chain="no route to host"', False),
    ("8080", False),
    (None, False),
])
def test_no_answer_is_a_timeout_that_names_no_connection_state(text, expected):
    assert no_answer(text) is expected


def test_a_port_seen_open_that_sends_no_answer_is_soft():
    found = _assess({"kind": "port", "port": 80, "state": "no_answer", "detail": "httpx: context deadline exceeded"},
                    tool="httpx")
    assert _codes(found) == [(SOFT, "port_no_answer")]
    assert found[0].text == ("port 80/tcp, open earlier in this run, sent httpx no answer before its timeout "
                             "(httpx: context deadline exceeded)")
    assert _assess({"kind": "port", "port": 81, "state": "no_answer"}) == []


def test_a_tool_stopped_at_its_own_timeout_is_soft():
    found = _assess({"kind": "timeout", "detail": "nuclei did not finish within 600s"}, tool="nuclei")
    assert _codes(found) == [(SOFT, "tool_timeout")]
    assert found[0].text == "nuclei did not finish within its time limit (nuclei did not finish within 600s)"


# --- the plugins' health_signals hooks -----------------------------------------------------

def test_nmap_reports_host_and_port_states():
    findings = {"hosts": [
        {"status": "up", "addresses": [{"address": A, "type": "ipv4"}], "ports": [
            {"port": 80, "protocol": "tcp", "state": "open", "reason": "syn-ack"},
            {"port": 443, "protocol": "tcp", "state": "closed", "reason": "reset"},
            {"port": 8080, "protocol": "tcp", "state": "filtered", "reason": "no-response"},
            {"port": 53, "protocol": "udp", "state": "closed"}]},
        {"status": "down", "addresses": [{"address": B, "type": "ipv4"}]},
        {"status": "up", "timed_out": True, "addresses": [{"address": "203.0.113.12", "type": "ipv4"}]},
    ]}
    got = [(s.get("address"), s["kind"], s.get("port"), s.get("state")) for s in nmap_plugin.health_signals(findings)]
    assert got == [(A, "port", 80, "open"), (A, "port", 443, "refused"), (A, "port", 8080, "silent"),
                   (B, "host_unresponsive", None, None)]
    unreachable = {"hosts": [], "error": {"code": "host_unreachable", "message": "0 hosts up"}}
    assert [s["kind"] for s in nmap_plugin.health_signals(unreachable)] == ["host_unresponsive"]
    assert nmap_plugin.health_signals("not a result") == []


def test_httpx_reports_answers_and_connect_failures_only():
    findings = {"results": [
        {"port": 80, "answered": True},
        {"port": 443, "answered": False, "error": "dial tcp 1.2.3.4:443: connect: connection refused"},
        {"port": 22, "answered": False, "error": 'malformed HTTP response "SSH-2.0"'},
        {"port": 8080, "answered": False, "error": "read tcp x: read: connection reset by peer"},
    ]}
    got = [(s["port"], s["state"]) for s in httpx_plugin.health_signals(findings)]
    assert got == [(80, "open"), (443, "refused")]
    failed = {"status": "error", "error": {"code": "httpx_failed", "message": "dial tcp: no route to host"}}
    assert [s["kind"] for s in httpx_plugin.health_signals(failed)] == ["connection_failed"]
    stopped = {"status": "error", "error": {"code": "deadline_reached", "message": "connection refused"}}
    assert httpx_plugin.health_signals(stopped) == []


def _httpx_on_stopped_dvwa(fixture, ports):
    stdout = (Path(__file__).parent / "fixtures" / fixture).read_text(encoding="utf-8")
    tool = httpx_plugin.HttpxTool(20, httpx_path=HTTPX, runner=HttpxRunner(stdout), which=lambda name: HTTPX)
    out = tool.run("172.31.77.11", {}, open_ports=ports)
    assert out.status == "ok"
    return out.findings


def test_httpx_on_a_stopped_target_degrades_it():
    # The recorded output: one failed record, https://<ip>:443, "context deadline exceeded".
    signals = httpx_plugin.health_signals(_httpx_on_stopped_dvwa("httpx_dvwa_stopped.jsonl", (80,)))
    assert [(s["port"], s["state"]) for s in signals] == [(80, "no_answer")]
    assert _codes(_assess(*checked_signals(signals), tool="httpx")) == [(SOFT, "port_no_answer")]
    # The same stop, reported as no route to host: silent at the connection, so hard.
    signals = httpx_plugin.health_signals(_httpx_on_stopped_dvwa("httpx_dvwa_stopped_two_ports.jsonl", (80, 8080)))
    assert [(s["port"], s["state"]) for s in signals] == [(80, "silent")]
    assert _codes(_assess(*checked_signals(signals), tool="httpx")) == [(HARD, "port_lost")]


def test_a_timeout_on_an_address_that_answers_elsewhere_says_nothing():
    findings = {"results": [{"port": 80, "answered": True},
                            {"port": 3389, "answered": False, "error": "context deadline exceeded"}]}
    assert [(s["port"], s["state"]) for s in httpx_plugin.health_signals(findings)] == [(80, "open")]


def _juice_ffuf_services():
    return [{"scheme": "http", "port": 3000, "requests": JUICE_SENT, "planned_requests": JUICE_PLANNED,
             "errors": JUICE_ERRORS, "stopped_at_maxtime": True, "stopped_at_deadline": False}]


def test_ffuf_reports_the_juice_shop_requests():
    [signal] = ffuf_plugin.health_signals({"services": _juice_ffuf_services()})
    assert signal == {"kind": "requests", "sent": JUICE_SENT, "errors": JUICE_ERRORS, "planned": JUICE_PLANNED,
                      "stopped_at_time_limit": True, "paced": True}
    two = _juice_ffuf_services() + [{"scheme": "https", "port": 443, "requests": 100, "planned_requests": 100,
                                     "errors": 0, "stopped_at_maxtime": False}]
    [both] = ffuf_plugin.health_signals({"services": two})
    assert (both["sent"], both["planned"], both["errors"]) == (JUICE_SENT + 100, JUICE_PLANNED + 100, JUICE_ERRORS)


def test_ffuf_at_the_actions_deadline_is_no_time_limit_signal():
    services = [{**_juice_ffuf_services()[0], "stopped_at_deadline": True}]
    [signal] = ffuf_plugin.health_signals({"services": services})
    assert signal["stopped_at_time_limit"] is False
    assert ffuf_plugin.health_signals({"services": [{"requests": "4055", "errors": 1, "planned_requests": 2}]}) == []


def test_nuclei_reads_its_stats_and_the_unresponsive_skip():
    stderr = "\n".join([
        '{"duration":"0:00:10","errors":"3","requests":"120","templates":"2820"}',
        "[INF] Skipped 203.0.113.11:80 from target list as found unresponsive 30 times",
        '{"duration":"0:00:20","errors":"40","requests":"400"}',
        "not json {",
    ])
    stats = parse_request_stats(stderr)
    assert (stats["requests"], stats["errors"], stats["unresponsive"]) == (400, 40, True)
    assert [p["port"] for p in stats["unresponsive_ports"]] == [80]
    assert parse_request_stats("") == {"requests": None, "errors": None, "unresponsive": False,
                                       "unresponsive_ports": []}
    signals = nuclei_plugin.health_signals({"summary": stats})
    assert [(s["kind"], s.get("port"), s.get("state")) for s in signals] == [("port", 80, "no_answer")]
    # A skip line that names no port is about the host.
    no_port = nuclei_plugin.health_signals({"summary": {"unresponsive": True, "unresponsive_ports": []}})
    assert [s["kind"] for s in no_port] == ["host_unresponsive"]


def test_nuclei_reads_the_skip_line_it_prints_for_a_stopped_target():
    # nuclei v3.11.1 against the stopped lab container (the line -silent hides).
    stderr = ('[INF] Skipped 172.31.77.11:80 from target list as found unresponsive permanently: Get '
              '"http://172.31.77.11:80/wp-content/tmp/db/wp_users.sql": cause="port closed or filtered" '
              'address=172.31.77.11:80 chain="no route to host"\n'
              '{"duration":"0:00:03","errors":"24","hosts":"1","requests":"22","templates":"2894"}\n')
    stats = parse_request_stats(stderr)
    assert (stats["requests"], stats["errors"], stats["unresponsive"]) == (22, 24, True)
    signals = checked_signals(nuclei_plugin.health_signals({"summary": stats}))
    assert [(s["kind"], s.get("port"), s.get("state")) for s in signals] == [("port", 80, "silent")]
    assert _codes(_assess(*signals, tool="nuclei")) == [(HARD, "port_lost")]


@pytest.mark.parametrize("requests, errors", [(195, 197), (1000, 100), (2510, 172), (160, 160)])
def test_nuclei_request_stats_are_no_signal(requests, errors):
    # Its stats include the ports it guesses for a bare address (80, 443), closed on Juice Shop.
    summary = {"requests": requests, "errors": errors, "unresponsive": False, "unresponsive_ports": []}
    assert nuclei_plugin.health_signals({"summary": summary}) == []


def test_nuclei_skipping_a_port_the_run_never_saw_open_says_nothing_about_the_host():
    # Juice Shop serves 3000 only; nuclei given the bare address also tries 80 and skips it.
    stderr = ('[INF] Skipped 172.31.77.10:80 from target list as found unresponsive permanently: Get '
              '"http://172.31.77.10:80/": address=172.31.77.10:80 chain="connection refused"\n')
    signals = checked_signals(nuclei_plugin.health_signals({"summary": parse_request_stats(stderr)}))
    assert [(s["kind"], s["port"], s["state"]) for s in signals] == [("port", 80, "refused")]
    assert _assess(*signals, seen=frozenset({3000}), tool="nuclei") == []


def test_nuclei_stopped_at_its_own_timeout_is_a_soft_signal():
    timeout = {"status": "error", "error": {"code": "timeout", "message": "nuclei did not finish within 600s"}}
    assert nuclei_plugin.health_signals(timeout) == [{"kind": "timeout",
                                                      "detail": "nuclei did not finish within 600s"}]
    for code in ("deadline_reached", "interrupted", "nuclei_failed"):
        assert nuclei_plugin.health_signals({"status": "error", "error": {"code": code, "message": "x"}}) == []


# --- the toolbox's decision path -------------------------------------------------------------

class Nuclei(FakeNucleiTool):
    """nuclei whose summary carries a scripted health picture per target."""

    def __init__(self, **by_target):
        super().__init__()
        self.by_target = by_target

    def run(self, target, parameters, *, hostname=None, deadline=None):
        out = super().run(target, parameters, hostname=hostname, deadline=deadline)
        out.findings["summary"].update(self.by_target.get(target, {}))
        return out


class Nmap(FakeNmapTool):
    """nmap with a chosen set of open TCP ports."""

    def __init__(self, ports=(80,)):
        super().__init__()
        self.ports = ports

    def run(self, target, parameters, *, hostname=None, deadline=None):
        out = super().run(target, parameters, hostname=hostname, deadline=deadline)
        [template] = out.findings["hosts"][0]["ports"]
        out.findings["hosts"][0]["ports"] = [{**template, "port": p} for p in self.ports]
        return out


class Yes:
    def approve(self, request):
        return True


UNRESPONSIVE = {"unresponsive": True}
# nuclei skipped port 80 (seen open) on a timeout that names no connection step: a soft signal.
STRAINED = {"unresponsive": True, "unresponsive_ports": [{"port": 80, "cause": "context deadline exceeded"}]}


def _box(tmp_path, tools, *, probe=None, in_scope=(A, B), gate_cls=Gate, **extra):
    eng = parse_engagement(yaml.safe_dump(_engagement_data(in_scope, **extra)))
    log = AuditLog.for_engagement(eng, tmp_path / "audit")
    gate = gate_cls(eng, resolver=_resolver, audit_pin=log.record_dns_pin)
    box = GatedToolbox(eng, gate, log, tools, approver=Yes(), probe=probe)
    return box, log


def _run(box, *actions):
    return [box.execute(ToolAction(tool, target, {}), iteration=n) for n, (tool, target) in enumerate(actions, 1)]


def _events(log, *names):
    return [e for e in read_log(log.path) if e.event in names]


def test_a_hard_signal_quarantines_at_once_without_a_probe(tmp_path):
    probe = Probe()
    box, log = _box(tmp_path, [FakeNmapTool(), Nuclei(**{A: UNRESPONSIVE})], probe=probe)
    nmap, nuclei = _run(box, ("nmap", A), ("nuclei", A))
    assert nmap.health == () and nuclei.executed
    [event] = nuclei.health
    assert event["state"] == "degraded" and event["address"] == A and event["probe"] is None
    assert [s["code"] for s in event["signals"]] == ["host_unresponsive"]
    assert probe.calls == [] and box.quarantined() == (A,)
    [entry] = _events(log, "target_degraded")
    assert entry.seq == event["audit_seq"] and entry.tool == "nuclei" and A in entry.target
    p = entry.parameters
    assert p["thresholds"]["file"] == "target_health.json" and p["thresholds"]["version"] == "4"
    assert p["thresholds"]["sha256"] == RULES.sha256 and p["thresholds"]["thresholds"] == DEFAULTS
    assert p["executed_seq"] == _events(log, "action_executed")[-1].seq  # the action that tripped it
    assert "quarantined: no further action is sent to it in this run" in entry.reason


def test_a_quarantined_address_is_refused_before_the_gate_and_other_targets_carry_on(tmp_path):
    box, log = _box(tmp_path, [FakeNmapTool(), Nuclei(**{A: UNRESPONSIVE})], probe=Probe())
    _run(box, ("nmap", A), ("nuclei", A))
    pins_before = len(_events(log, "dns_pin"))
    again = box.execute(ToolAction("nmap", A, {}), iteration=3)
    assert again.outcome is Outcome.DENIED and not again.executed and again.decision.stage == "tool"
    assert again.decision.reason.startswith(f"deny: target_degraded: {A} was found degraded at ")
    assert "during nuclei on 203.0.113.11 (step 2) and is quarantined for the rest of this run" in \
        again.decision.reason
    [refusal] = _events(log, "gate_decision")[-1:]
    assert not refusal.allowed and refusal.reason == again.decision.reason  # refused before the gate
    assert len(_events(log, "dns_pin")) == pins_before
    assert box.preview(ToolAction("nmap", A, {})).reason.startswith("deny: target_degraded: ")
    other = box.execute(ToolAction("nmap", B, {}), iteration=5)
    assert other.executed and box.quarantined() == (A,) and not box.all_quarantined()


def test_a_range_holding_a_quarantined_address_is_refused(tmp_path):
    box, _ = _box(tmp_path, [FakeNmapTool(), Nuclei(**{A: UNRESPONSIVE})], probe=Probe(),
                  in_scope=("203.0.113.0/28",))
    _run(box, ("nmap", A), ("nuclei", A))
    assert box.execute(ToolAction("nmap", "203.0.113.0/28", {}), iteration=3).decision.reason.startswith(
        "deny: target_degraded: ")
    assert not box.all_quarantined()  # a listed range: its addresses are not known one by one


def test_a_soft_signal_that_a_probe_answers_is_suspect_and_the_next_one_quarantines(tmp_path):
    probe = Probe("answered")
    box, log = _box(tmp_path, [FakeNmapTool(), Nuclei(**{A: STRAINED})], probe=probe)
    _, first = _run(box, ("nmap", A), ("nuclei", A))
    [event] = first.health
    assert event["state"] == "suspect" and probe.calls == [(A, 80, 5.0)]
    assert event["probe"] == {"method": "tcp_connect", "ports": [80], "timeout_s": 5.0, "sent": True,
                              "results": [{"port": 80, "result": "answered"}]}
    [suspect] = _events(log, "target_suspect")
    assert "testing continues, and the next such signal quarantines it" in suspect.reason
    [probe_gate] = [e for e in _events(log, "gate_decision") if e.parameters.get("probe")]
    assert probe_gate.tool == "target_health" and probe_gate.allowed
    assert probe_gate.parameters["address"] == A and probe_gate.parameters["ports"] == [80]
    assert box.quarantined() == ()

    second = box.execute(ToolAction("nuclei", A, {}), iteration=3)
    [event] = second.health
    assert event["state"] == "degraded" and event["probe"] is None and len(probe.calls) == 1
    assert event["previously"]["state"] == "suspect"
    assert box.quarantined() == (A,)
    assert "it was already suspect" in _events(log, "target_degraded")[0].reason


def test_a_soft_signal_that_no_port_answers_quarantines(tmp_path):
    probe = Probe("silent")
    box, log = _box(tmp_path, [Nmap(ports=(80, 443)), Nuclei(**{A: STRAINED})], probe=probe)
    _, nuclei = _run(box, ("nmap", A), ("nuclei", A))
    [event] = nuclei.health
    assert event["state"] == "degraded" and probe.calls == [(A, 80, 5.0), (A, 443, 5.0)]
    assert "probe: 80/tcp silent, 443/tcp silent, nothing answered" in _events(log, "target_degraded")[0].reason


def test_httpx_on_a_stopped_target_quarantines_it_right_after_httpx(tmp_path):
    stdout = (Path(__file__).parent / "fixtures" / "httpx_dvwa_stopped.jsonl").read_text(encoding="utf-8")
    httpx = httpx_plugin.HttpxTool(20, httpx_path=HTTPX, runner=HttpxRunner(stdout.replace("172.31.77.11", A)),
                                   which=lambda name: HTTPX)
    probe = Probe("silent")
    box, log = _box(tmp_path, [FakeNmapTool(), httpx, FakeFfufTool()], probe=probe)
    _, probed = _run(box, ("nmap", A), ("httpx", A))
    assert probed.status == "ok"
    [event] = probed.health
    assert event["state"] == "degraded" and [s["code"] for s in event["signals"]] == ["port_no_answer"]
    assert probe.calls == [(A, 80, 5.0)] and box.quarantined() == (A,)
    ffuf = box.execute(ToolAction("ffuf", A, {}), iteration=3)
    assert ffuf.outcome is Outcome.DENIED and ffuf.decision.reason.startswith("deny: target_degraded: ")


class TimedOutNuclei(FakeNucleiTool):
    def run(self, target, parameters, *, hostname=None, deadline=None):
        return ToolOutput({"status": "error", "error": {"code": "timeout",
                                                        "message": "nuclei did not finish within 600s"}},
                          status="timeout")


def test_nuclei_stopped_at_its_own_timeout_sends_the_probe(tmp_path):
    probe = Probe("silent")
    box, _ = _box(tmp_path, [FakeNmapTool(), TimedOutNuclei()], probe=probe)
    _, nuclei = _run(box, ("nmap", A), ("nuclei", A))
    [event] = nuclei.health
    assert [s["code"] for s in event["signals"]] == ["tool_timeout"] and probe.calls == [(A, 80, 5.0)]
    assert event["state"] == "degraded"


def test_the_probe_stops_at_the_first_answer_and_tries_at_most_five_ports(tmp_path):
    probe = Probe("silent", **{"443": "answered"})
    box, _ = _box(tmp_path, [Nmap(ports=(9000, 8443, 8080, 3000, 443, 80, 22)), Nuclei(**{A: STRAINED})],
                  probe=probe)
    _run(box, ("nmap", A), ("nuclei", A))
    assert [p for _, p, _ in probe.calls] == [22, 80, 443]
    silent = Probe("refused")
    box, _ = _box(tmp_path / "2", [Nmap(ports=(9000, 8443, 8080, 3000, 443, 80, 22)), Nuclei(**{A: STRAINED})],
                  probe=silent)
    _, nuclei = _run(box, ("nmap", A), ("nuclei", A))
    assert [p for _, p, _ in silent.calls] == [22, 80, 443, 3000, 8080]
    assert nuclei.health[0]["probe"]["ports"] == [22, 80, 443, 3000, 8080]
    assert nuclei.health[0]["state"] == "degraded"


class ProbeOutOfScopeGate(Gate):
    """Denies the check after the scripted one, as out of scope: the probe's."""

    deny_after = None
    checks = 0

    def check(self, target, *, audit):
        self.checks += 1
        if self.deny_after is not None and self.checks > self.deny_after:
            return super().check("192.0.2.200", audit=audit)
        return super().check(target, audit=audit)


def test_a_probe_the_gate_refuses_is_not_sent_and_leaves_the_address_suspect(tmp_path):
    probe = Probe("silent")
    ProbeOutOfScopeGate.deny_after = 2  # nmap and nuclei pass; the probe is denied
    box, log = _box(tmp_path, [FakeNmapTool(), Nuclei(**{A: STRAINED})], probe=probe, gate_cls=ProbeOutOfScopeGate)
    _, nuclei = _run(box, ("nmap", A), ("nuclei", A))
    [event] = nuclei.health
    assert event["state"] == "suspect" and probe.calls == []
    assert event["probe"]["sent"] is False and "scope" in event["probe"]["why"]
    [denied] = [e for e in _events(log, "gate_decision") if e.parameters.get("probe")]
    assert not denied.allowed and denied.tool == "target_health"
    assert box.quarantined() == ()


def test_signals_for_one_address_do_not_touch_another(tmp_path):
    box, _ = _box(tmp_path, [FakeNmapTool(), Nuclei(**{A: UNRESPONSIVE})], probe=Probe())
    results = _run(box, ("nmap", A), ("nmap", B), ("nuclei", A), ("nuclei", B), ("nmap", B))
    assert [r.executed for r in results] == [True, True, True, True, True]
    assert box.quarantined() == (A,) and [r.health for r in results][3] == ()


def test_every_in_scope_address_quarantined(tmp_path):
    box, _ = _box(tmp_path, [FakeNmapTool(), Nuclei(**{A: UNRESPONSIVE, B: UNRESPONSIVE})], probe=Probe(),
                  in_scope=("dvwa.test", B))
    _run(box, ("nmap", "dvwa.test"), ("nuclei", "dvwa.test"))
    assert box.quarantined() == (A,) and not box.all_quarantined()
    _run(box, ("nmap", B), ("nuclei", B))
    assert box.all_quarantined()


def test_a_healthy_action_sends_no_probe_and_records_nothing(tmp_path):
    box, log = _box(tmp_path, [FakeNmapTool(), Nuclei(**{A: {"requests": 1000, "errors": 3}})], probe=Probe())
    results = _run(box, ("nmap", A), ("nuclei", A), ("nmap", A))
    assert all(r.executed and r.health == () for r in results)
    assert not _events(log, "target_degraded", "target_suspect")
    assert not [e for e in _events(log, "gate_decision") if e.parameters.get("probe")]


# --- OpenVAS ------------------------------------------------------------------------------------

def test_openvas_on_a_quarantined_address_is_refused_before_the_egress_check(tmp_path, monkeypatch):
    import fake_egress
    from op06d.plugins import openvas
    from op06d.registry import build_tools
    from test_egress import ENV, IP as VAS_IP, NoGmp, _data

    monkeypatch.setenv(ENV, "test-password")
    monkeypatch.setattr(openvas.OpenvasHandle, "_gvm_connect", staticmethod(NoGmp.connect))
    guard, _, egress_probe, _ = fake_egress.opened([VAS_IP])
    eng = parse_engagement(yaml.safe_dump(_data(datetime.now(timezone.utc))))
    [tool] = [t for t in build_tools(eng) if t.name == "openvas"]
    log = AuditLog.for_engagement(eng, tmp_path / "audit")
    gate = Gate(eng, resolver=lambda h: [VAS_IP], audit_pin=log.record_dns_pin)
    box = GatedToolbox(eng, gate, log, [FakeNmapTool(), Nuclei(**{VAS_IP: UNRESPONSIVE}), tool],
                       approver=Yes(), egress=guard, probe=Probe())
    _run(box, ("nmap", VAS_IP), ("nuclei", VAS_IP))
    probes_before = list(egress_probe.probes)
    result = box.execute(ToolAction("openvas", VAS_IP, {}), iteration=3)
    assert result.outcome is Outcome.DENIED and not result.executed
    assert result.decision.reason.startswith("deny: target_degraded: ")
    assert egress_probe.probes == probes_before  # the egress check never ran


# --- the fixed planner: a whole run --------------------------------------------------------

class DeadHttpx(FakeHttpxTool):
    """httpx finding the ports nmap saw open on dvwa.test refused."""

    def run(self, target, parameters, *, hostname=None, deadline=None, open_ports=()):
        out = super().run(target, parameters, hostname=hostname, deadline=deadline, open_ports=open_ports)
        if target == A:
            out.findings["results"] = [{"port": p, "answered": False, "url": f"http://{target}:{p}",
                                        "error": f"dial tcp {target}:{p}: connect: connection refused"}
                                       for p in open_ports]
        return out


class JuiceFfuf(FakeFfufTool):
    """ffuf on dvwa.test with the Juice Shop numbers: 4,055 of 7,417 sent, 293 errors, stopped at -maxtime."""

    def run(self, target, parameters, *, hostname=None, deadline=None, http_services=()):
        out = super().run(target, parameters, hostname=hostname, deadline=deadline, http_services=http_services)
        if target == A:
            for s in out.findings["services"]:
                s.update(requests=JUICE_SENT, planned_requests=JUICE_PLANNED, errors=JUICE_ERRORS,
                         stopped_at_maxtime=True, stopped_at_deadline=False)
        return out


def _fixed_run(tmp_path, httpx=None, ffuf=None, in_scope=("dvwa.test", "shop.test"), activity=None):
    tools = [FakeNmapTool(), httpx or FakeHttpxTool(), ffuf or FakeFfufTool(), FakeNucleiTool()]
    summary = run_engagement(_engagement(tmp_path / "e.yaml", list(in_scope)), tmp_path / "out", tools=tools,
                             resolver=_resolver, non_interactive=True, run_now=True, activity=activity)
    return summary, tools


def _stored(summary):
    with EvidenceStore.read_snapshot(summary.evidence_db_path) as store:
        return store.reconstruct_run(summary.run_id)


def test_a_healthy_run_is_unchanged(tmp_path):
    summary, tools = _fixed_run(tmp_path)
    assert summary.status == "completed" and summary.executed == 8 and summary.denied == 0
    assert summary.severity_counts == {"info": 6, "low": 2}  # the fake nuclei's finding, once per name
    run = _stored(summary)
    assert run.health_events == [] and run.degraded_findings == {}
    entries = read_log(summary.audit_log_path)
    assert not [e for e in entries if e.event in ("target_degraded", "target_suspect")]
    assert not [e for e in entries if e.event == "gate_decision" and e.tool == "target_health"]
    md = render_markdown(build_report(run))
    assert DISRUPTION_HEADING not in md and DEGRADED_APPENDIX not in md and "target_degraded" not in md


def test_a_target_that_degrades_is_quarantined_and_the_others_carry_on(tmp_path):
    stream_out = io.StringIO()
    activity = ActivityStream(stream_out, colour=False)
    summary, (nmap, httpx, ffuf, nuclei) = _fixed_run(tmp_path, httpx=DeadHttpx(), activity=activity)
    assert summary.status == "completed"
    assert [c[0] for c in ffuf.calls] == [B] and [c[0] for c in nuclei.calls] == [B]
    assert [c[0] for c in nmap.calls] == [A, B]
    with EvidenceStore.read_snapshot(summary.evidence_db_path) as store:
        actions = store.list_actions(summary.run_id)
    refused = [(a.tool, a.target) for a in actions if "target_degraded" in (a.gate_reason or "")]
    assert refused == [("ffuf", "dvwa.test"), ("nuclei", "dvwa.test")]

    run = _stored(summary)
    [event] = run.health_events
    assert event["address"] == A and event["state"] == "degraded" and event["tool"] == "httpx"
    assert [s["code"] for s in event["signals"]] == ["port_lost"]

    # the operator alert, at once
    [alert] = [e for e in activity.events if e.kind == "health"]
    assert alert.colour == "red" and alert.outcome == "degraded" and alert.fields["address"] == A
    assert alert.text.startswith(f"TARGET DEGRADED {A} (dvwa.test) during [2/8] httpx: port 80/tcp, open earlier "
                                 "in this run, is now refused")
    assert alert.text.endswith("Quarantined: OP-06D sends it nothing more in this run. Call the client's stop "
                               "contact now.")
    assert "TARGET DEGRADED" in stream_out.getvalue()

    # the report leads with it
    report = build_report(run)
    [d] = report.executive_summary.disruptions
    assert d.address == A and d.tool == "httpx"
    md = render_markdown(report)
    executive = md[md.index("## Executive Summary"):]
    executive = executive[:executive.index("\n## ", 5)]
    assert executive.index(f"### {DISRUPTION_HEADING}") < executive.index("\n", len("## Executive Summary") + 2) \
        + 2  # the section opens with it
    assert any(i.kind == "target_degraded" for i in report.limitations.issues)
    assert report.limitations.issues[0].kind == "target_degraded"
    assert any("target was degraded and quarantined" in g for g in report.executive_summary.coverage_gaps)
    html = render_html(report)
    assert DISRUPTION_HEADING in html and 'class="disruption"' in html


def test_the_tripping_actions_findings_are_kept_but_not_counted(tmp_path, monkeypatch):
    probe = Probe("silent")
    monkeypatch.setattr(health_probe, "tcp_connect", probe)
    summary, (_, _, ffuf, nuclei) = _fixed_run(tmp_path, ffuf=JuiceFfuf())
    assert probe.calls == [(A, 80, 5.0)]
    assert [c[0] for c in nuclei.calls] == [B]  # dvwa's nuclei refused after ffuf degraded it
    # dvwa: nmap (low) and httpx (info) count; its ffuf finding does not; shop: all four
    assert summary.severity_counts == {"info": 4, "low": 2}

    with EvidenceStore.read_snapshot(summary.evidence_db_path) as store:
        findings = store.list_findings(summary.run_id)
        degraded = store.degraded_findings(summary.run_id)
        counts = store.run_counts()[summary.run_id]
    [ffuf_a] = [f for f in findings if f.source_tool == "ffuf" and f.ip == A]
    assert set(degraded) == {ffuf_a.finding_id}  # kept in the store, unchanged, and marked
    mark = degraded[ffuf_a.finding_id]
    [entry] = [e for e in read_log(summary.audit_log_path) if e.event == "target_degraded"]
    assert mark["audit_seq"] == entry.seq and "the action that showed 203.0.113.11 degraded" in mark["reason"]
    assert counts.findings == len(findings) - 1
    assert [s["code"] for s in entry.parameters["signals"]] == ["request_errors", "time_limit"]
    assert entry.parameters["probe"]["results"] == [{"port": 80, "result": "silent"}]

    run = _stored(summary)
    report = build_report(run)
    shown = {f.finding_id for g in report.findings.groups for f in g.findings}
    assert ffuf_a.finding_id not in shown
    assert [f.finding_id for f in report.findings.degraded] == [ffuf_a.finding_id]
    md = render_markdown(report)
    appendix = md[md.index(f"## Appendix: {DEGRADED_APPENDIX.lower()}"):]
    assert f"| `{ffuf_a.finding_id}` | ffuf | info | dvwa.test | 80/tcp | Web path /admin (HTTP 200) |" in appendix
    assert "293 of the 4055 requests ffuf sent failed" in md


def test_when_every_target_is_quarantined_the_run_ends(tmp_path):
    summary, (_, _, ffuf, nuclei) = _fixed_run(tmp_path, httpx=DeadHttpx(), in_scope=("dvwa.test",))
    assert summary.status == STATUS_TARGETS_DEGRADED == "targets_degraded"
    assert summary.termination == "targets_degraded"
    assert ffuf.calls == [] and nuclei.calls == []
    with EvidenceStore.read_snapshot(summary.evidence_db_path) as store:
        stop = store.get_interruption(summary.run_id)
        assert store.get_run(summary.run_id).status == "targets_degraded"
    assert stop["targets_degraded"] is True and stop["quarantined"] == [A]
    assert len(stop["not_run"]) == 2
    md = render_markdown(build_report(_stored(summary)))
    assert DISRUPTION_HEADING in md and "targets_degraded" in md


# --- the LLM planner -------------------------------------------------------------------------

class ScriptLLM:
    def __init__(self, replies):
        self.replies, self.calls = list(replies), []
        self.last_usage = None

    def complete(self, system, messages):
        self.calls.append([dict(m) for m in messages])
        return self.replies.pop(0)


def _act(tool, target):
    return json.dumps({"type": "action", "tool": tool, "target": target, "parameters": {}, "reason": "look"})


DONE = json.dumps({"type": "done", "summary": "done"})


def _llm_run(tmp_path, replies, in_scope):
    llm = ScriptLLM(replies)
    tools = [FakeNmapTool(), Nuclei(**{A: UNRESPONSIVE}), FakeHttpxTool()]
    summary = run_engagement(_engagement(tmp_path / "e.yaml", list(in_scope)), tmp_path / "out", tools=tools,
                             resolver=_resolver, non_interactive=True, planner_mode="llm",
                             llm_settings=LLMSettings("local"), llm=llm, notice=lambda line: None, run_now=True)
    return summary, llm, tools


def test_the_llm_planner_is_told_and_its_actions_on_the_address_are_refused(tmp_path):
    summary, llm, (nmap, nuclei, _) = _llm_run(tmp_path, [
        _act("nmap", "dvwa.test"), _act("nuclei", "dvwa.test"), _act("nmap", "dvwa.test"), _act("nmap", "shop.test"),
        DONE], ("dvwa.test", "shop.test"))
    assert summary.status == "completed" and [c[0] for c in nmap.calls] == [A, B]
    told = "\n".join(m["content"] for m in llm.calls[2] if m["role"] == "user")
    assert f"Target {A} is degraded and quarantined: it is off limits for the rest of this run" in told
    after = "\n".join(m["content"] for m in llm.calls[3] if m["role"] == "user")
    assert "deny: target_degraded: " in after
    with EvidenceStore.read_snapshot(summary.evidence_db_path) as store:
        actions = store.list_actions(summary.run_id)
    assert [a.outcome for a in actions if a.tool == "nmap"] == ["executed", "denied", "executed"]


def test_the_llm_run_ends_when_every_target_is_quarantined(tmp_path):
    summary, llm, _ = _llm_run(tmp_path, [_act("nmap", "dvwa.test"), _act("nuclei", "dvwa.test")],
                               ("dvwa.test",))
    assert summary.status == "targets_degraded" and summary.termination == Termination.TARGETS_DEGRADED.value
    assert len(llm.calls) == 2  # not asked again
    [end] = [e for e in read_log(summary.audit_log_path) if e.event == "loop_terminated"]
    assert end.reason == "targets_degraded"


def test_the_orchestrator_ends_on_its_own_toolbox(tmp_path):
    box, log = _box(tmp_path, [FakeNmapTool(), Nuclei(**{A: UNRESPONSIVE})], probe=Probe(), in_scope=(A,))
    eng = parse_engagement(yaml.safe_dump(_engagement_data((A,))))
    llm = ScriptLLM([_act("nmap", A), _act("nuclei", A)])
    result = Orchestrator(eng, llm, box, log).run()
    assert result.termination is Termination.TARGETS_DEGRADED


# --- op06d runs --close ------------------------------------------------------------------------

def test_closing_a_crashed_run_keeps_its_health_events(tmp_path, monkeypatch):
    real = EvidenceStore.record_action
    seen = {"n": 0}

    def record_action(self, *a, **kw):
        seen["n"] += 1
        if seen["n"] == 3:
            raise SystemExit(137)
        return real(self, *a, **kw)

    monkeypatch.setattr(EvidenceStore, "record_action", record_action)
    plan = [ToolAction("nmap", A, {}), ToolAction("nuclei", A, {}), ToolAction("nmap", B, {})]
    with pytest.raises(SystemExit):
        run_engagement(_engagement(tmp_path / "e.yaml", [A, B]), tmp_path / "out",
                       tools=[FakeNmapTool(), Nuclei(**{A: UNRESPONSIVE})], resolver=_resolver,
                       non_interactive=True, run_now=True, planner=lambda eng: plan)
    monkeypatch.setattr(EvidenceStore, "record_action", real)
    db = tmp_path / "out" / "evidence.db"
    with closing(sqlite3.connect(db)) as conn:
        [(run_id, status)] = conn.execute("SELECT run_id, status FROM runs").fetchall()
    assert status == "running"
    assert main(["runs", "--db", str(db), "--close", run_id, "--yes"]) == 0
    with EvidenceStore.read_snapshot(db) as store:
        run = store.reconstruct_run(run_id)
        assert store.get_run(run_id).status == "crashed"
    assert [e["address"] for e in run.health_events] == [A]
    [html] = list((tmp_path / "out").glob(f"*{run_id}.html"))
    assert DISRUPTION_HEADING in html.read_text(encoding="utf-8")
