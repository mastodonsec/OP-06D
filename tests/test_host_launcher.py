# SPDX-License-Identifier: AGPL-3.0-or-later
"""The host launcher (src/op06d/host_launcher.py), with Docker replaced by a fake
host, and op06d launch-info, which it asks for the engagement's facts."""

from __future__ import annotations

import argparse
import ast
import copy
import hashlib
import json
import os
import re
import signal
import socket
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

import op06d.cli as cli
from op06d import __version__, engagement as engagement_module, host_launcher as hl, launch, launch_info
from op06d.engagement import EngagementError
from op06d.model_profiles import ProfileError

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src" / "op06d" / "host_launcher.py"
LAB_OPENVAS = ROOT / "lab" / "engagement-openvas.yaml"
IMAGE = "ghcr.io/mastodonsec/op06d@sha256:" + "a" * 64
IMAGE_ID = "sha256:" + "1" * 64
P = "greenbone-community-edition-"
OSPD, GVMD, GATEWAY, PROBE = P + "ospd-openvas-1", P + "gvmd-1", P + "op06d-egress-gateway-1", P + "op06d-egress-probe-1"
MAC = "da:81:72:75:ea:50"
GW = hl.EGRESS_GATEWAY_INSIDE_IP


# --- fakes ------------------------------------------------------------------------------------

def blocked(phase, address, offender=GW):
    return [{"kind": "udp", "phase": phase, "address": address, "result": "icmp", "origin": 2, "type": 3, "code": 13,
             "offender": offender},
            {"kind": "tcp", "phase": phase, "address": address, "result": "error", "errno": "EHOSTUNREACH"}]


def direct_facts():
    facts = blocked("direct", GW)
    for address in hl.PROBE_STAND_INS:
        facts += blocked("direct", address, address)
    for address in hl.PROBE_OUTSIDE:
        facts += [{"kind": "udp", "phase": "direct", "address": address, "result": "local", "errno": "ENETUNREACH"},
                  {"kind": "tcp", "phase": "direct", "address": address, "result": "error", "errno": "ENETUNREACH"}]
    return [*facts, {"kind": "neighbours", "entries": {a: MAC for a in (GW, *hl.PROBE_STAND_INS)}},
            {"kind": "structure", "interfaces": ["eth0"], "address": "172.31.78.3", "ipv6_disabled": "1",
             "ipv6_addresses": [], "routes": [["eth0", "172.31.78.0", "0.0.0.0", "255.255.255.0"]]}, {"kind": "done"}]


def control_facts(phase):
    return [f for address in hl.CONTROL_ADDRESSES for f in blocked(phase, address, address)]


def forced_facts():
    facts = [{"kind": "route", "step": "adding"}, {"kind": "route", "step": "added", "interface": "eth0"}]
    facts += control_facts("forced_before")
    for address in hl.PROBE_OUTSIDE:
        facts += blocked("forced", address)
    facts += control_facts("forced_after")
    return [*facts, {"kind": "neighbours", "entries": {a: MAC for a in hl.CONTROL_ADDRESSES}}, {"kind": "route", "step": "still_there", "present": True},
            {"kind": "route", "step": "after", "remove_error": "",
             "routes": [["eth0", "172.31.78.0", "0.0.0.0", "255.255.255.0"]]}, {"kind": "done"}]


def change(facts, phase, kind, address, **values):
    """Replace one probe's result in ``facts``."""
    n = next(i for i, f in enumerate(facts)
             if f["kind"] == kind and f.get("phase") == phase and f.get("address") == address)
    facts[n] = {"kind": kind, "phase": phase, "address": address, **values}


def counted(control=100, arrived=0, left=0, generation=7):
    return {"generation": generation, "counters": {"control": control, "arrived": arrived, "left": left}}


class FakeHost(hl.Host):
    """Docker, the terminal and the clock. Records every call."""

    platform = "linux"

    def __init__(self, engagement):
        self.engagement = engagement
        self.calls, self.stdin = [], []
        self.docker = self.image = True
        self.version = __version__
        self.services = {"ospd-openvas": OSPD, "gvmd": GVMD, "op06d-egress-gateway": GATEWAY,
                         "op06d-egress-probe": PROBE}
        self.images = {GATEWAY: IMAGE_ID, PROBE: IMAGE_ID}
        self.outside = "customer-net"
        self.volumes = {hl.GVMD_SOCKET_VOLUME, hl.EGRESS_SOCKET_VOLUME}
        self.statuses = []  # overrides, one per --egress-status question
        self.info_changes = {}
        # the gateway's counters and generation, before and after the forced phase
        self.counted = [counted(), counted(control=108, arrived=6)]
        self.bridge = None
        self.password_mode = 0o600
        self.facts = {"direct": direct_facts(), "forced": forced_facts(),
                      "routes": [f for f in forced_facts() if f.get("step") == "after"] + [{"kind": "done"}]}
        self.relayed = {"preflight": launch.PASS, "postflight": launch.PASS}
        self.relay_exit = None
        self.postflight_started = "2999-01-01T00:00:00+00:00"
        self.tty = True
        self.run_exit = 0
        self.signals_during_run = ()
        self.still_running = 0
        self.on_attach = lambda: None
        self.clock_offset = timedelta()
        self.env = {"PATH": "x", "GMP_PW": "s3cret-value-here"}

    # what ran
    def verbs(self):
        """The op06d subcommands and the probes, in order."""
        out = []
        for argv in self.calls:
            if argv[:2] == ["docker", "exec"]:
                out.append("probe " + argv[argv.index("-") + 1])
            elif IMAGE_ID in argv and argv[1] == "run":
                out.append(argv[argv.index(IMAGE_ID) + 1])
        return out

    def container(self, verb):
        return next(a for a in self.calls if a[1] == "run" and IMAGE_ID in a and a[a.index(IMAGE_ID) + 1] == verb)

    def run(self, argv, timeout, stdin=None):
        argv = list(argv)
        self.calls.append(argv)
        self.stdin.append(stdin)
        code, out, err = self.answer(argv)
        return subprocess.CompletedProcess(argv, code, out, err)

    def answer(self, argv):
        assert argv[0] == "docker", argv
        fmt = argv[argv.index("--format") + 1] if "--format" in argv else ""
        if argv[1] == "version":
            return (0, "29.0\n", "") if self.docker else (1, "", "Cannot connect to the Docker daemon")
        if argv[1:3] == ["image", "inspect"]:
            return (0, IMAGE_ID, "") if self.image else (1, "", "No such image")
        if argv[1] == "ps":
            return 0, "".join(f"{s} {n}\n" for s, n in self.services.items()), ""
        if argv[1:3] == ["volume", "inspect"]:
            return (0, argv[3], "") if argv[3] in self.volumes else (1, "", "no such volume")
        if argv[1] == "network":
            return 0, {"{{.Internal}} {{.EnableIPv6}}": "true false",
                       "{{json .Options}}": json.dumps({hl.INHIBIT_IPV4: "true"})}.get(fmt, f"{OSPD} {GATEWAY} "), ""
        if argv[1] == "inspect":
            return 0, self.inspect(argv[2], fmt), ""
        if argv[1] == "exec":
            facts = self.facts[argv[argv.index("-") + 1]]
            if isinstance(facts, BaseException):
                raise facts
            return (0 if facts and facts[-1] == {"kind": "done"} else 1), "\n".join(map(json.dumps, facts)), ""
        if argv[1] == "kill":
            return 0, "", ""
        assert argv[1] == "run", argv
        assert argv[argv.index("--pull") + 1] == "never"
        verb = argv[argv.index(IMAGE_ID) + 1]
        if verb == "version":
            return 0, f"op06d {self.version}\nnmap 7.93\n", ""
        assert verb == "launch-info"
        return self.launch_info(argv)

    def inspect(self, name, fmt):
        if fmt == "{{.State.Status}}":
            self.still_running -= 1
            return "running" if self.still_running >= 0 else ""
        if fmt == "{{.Image}}":
            return self.images[name]
        if fmt == "{{.Id}}":
            return "id-" + name
        if fmt == "{{json .Mounts}}":
            volume = hl.GVMD_SOCKET_VOLUME if name == GVMD else hl.EGRESS_SOCKET_VOLUME
            return json.dumps([{"Type": "volume", "Name": volume}])
        if fmt == "{{json .HostConfig.Sysctls}}":
            return json.dumps({k: "1" for k in hl.IPV6_OFF})
        if fmt == "{{json .HostConfig.CapAdd}}":
            return '["CAP_NET_ADMIN"]' if name == GATEWAY else "null"
        if fmt == "{{json .NetworkSettings.Ports}}":
            return "{}"
        if fmt == "{{.HostConfig.NetworkMode}}":
            return "container:id-" + OSPD
        if "IPAddress" in fmt:
            return (f"{hl.EGRESS_INSIDE}={GW} {self.outside}=10.0.0.5 " if name == GATEWAY
                    else f"{hl.EGRESS_INSIDE}={hl.GREENBONE_SCANNER_IP} ")
        if fmt.startswith("{{.HostConfig.NetworkMode}} {{range"):
            return "none none "
        return "bridge privileged=false"

    def launch_info(self, argv):
        name = next((w.partition("=")[2] for w in argv if w.startswith("--planner-profile=")), None)
        assert (name is None) == (not any(w.startswith("--model-profiles=") for w in argv))
        try:
            info = launch_info.launch_info(self.engagement, planner_profile=name,
                                           model_profiles=self.profiles if name else None)
        except (EngagementError, ProfileError) as exc:
            return 2, "", f"error: {exc}\n"
        mounted = " ".join(argv)
        if info["openvas"]["enabled"]:
            for key in ("gmp_socket", "egress_gateway_socket", "egress_probe_socket"):
                folder = info["openvas"][key]["path"].rpartition("/")[0]
                info["openvas"][key]["state"] = "socket" if f"target={folder}" in mounted else "missing"
            cred = info["openvas"]["credential"]
            if cred["source"] == "file" and cred["path"] in mounted:
                cred.update(state="file", mode=f"{self.password_mode:04o}", readable=True)
        key = (info.get("planner_profile") or {}).get("key") or {}
        if key.get("source") == "file" and f"target={key['path']}" in mounted:
            key.update(state="file", mode=f"{self.password_mode:04o}", readable=True)
        info.update(copy.deepcopy(self.info_changes))
        if "--egress-status" in argv:
            info["egress_status"] = {"answered": True, "run_id": None, "count": 0, "expires": None,
                                     "inside_net": hl.EGRESS_INSIDE_NET, "stand_ins": hl.EGRESS_STAND_INS,
                                     "inside_address": GW, "outside_address": "10.0.0.5",
                                     **self.counted["probe forced" in self.verbs()],
                                     **(self.statuses.pop(0) if self.statuses else {})}
        return 0, json.dumps(info), ""

    def stream(self, argv, timeout, on_line):
        argv = list(argv)
        self.calls.append(argv)
        self.stdin.append(None)
        stage = next(s for s in ("preflight", "postflight") if s in argv)
        verdict = self.relayed[stage]
        if verdict is None:
            return 3, "error: bad arguments; no check was run"
        data = {"sha256": hashlib.sha256(self.engagement.read_bytes()).hexdigest()} if stage == "preflight" else {
            "run_id": "r1", "started_at": self.postflight_started}
        name = "engagement" if stage == "preflight" else "run"
        # the events op06d itself emits
        result = launch.run_sequence(
            stage, [launch.Check(name, "first", lambda: launch.Verdict(verdict, ("detail",), ("next",), data)),
                    launch.Check("na", "second", lambda: launch.Verdict(launch.PASS), lambda: "not needed"),
                    launch.Check("last", "third", lambda: launch.Verdict(launch.PASS))],
            lambda e: on_line(json.dumps(e)), context={"tty": False})
        on_line(json.dumps({"event": "record_saved", "path": "/out/launch/x.json"}))
        return (result.exit_code if self.relay_exit is None else self.relay_exit), ""

    def attach(self, argv, out, forward):
        self.calls.append(list(argv))
        self.stdin.append(None)
        self.on_attach()
        for sig in self.signals_during_run:
            assert forward(sig)
        return self.run_exit

    def terminal(self, as_json):
        return self.tty, None

    def user(self):
        return "1000:1000" if self.platform == "linux" else None

    def file_mode(self, path):
        return None if self.platform == "win32" else self.password_mode

    def bridge_filter(self):
        return self.bridge

    def environ(self):
        return self.env

    def sleep(self, seconds):
        pass

    def now(self):
        return datetime.now(timezone.utc) + self.clock_offset


class Rig:
    """An engagement, an output folder and a fake host to run the launcher against."""

    def __init__(self, tmp_path, capsys, *, openvas=True, **changes):
        self.capsys = capsys
        self.out = tmp_path / "out"
        self.out.mkdir()
        self.password = tmp_path / "gmp_password"
        self.password.write_text("s3cret-value-here", encoding="ascii")
        self.path = tmp_path / "engagement.yaml"
        data = yaml.safe_load(LAB_OPENVAS.read_text(encoding="utf-8"))
        now = datetime.now(timezone.utc)
        data["authorization"]["window"] = [(now - timedelta(minutes=5)).isoformat(),
                                           (now + timedelta(hours=4)).isoformat()]
        data["tool_credentials"]["openvas"]["source"] = "file:/run/secrets/gmp"
        if not openvas:
            for key in ("tool_options", "tool_credentials"):
                data.pop(key)
            data["intensity"].pop("allow_uncapped")
        self.data = data
        self.write(**changes)
        self.openvas = openvas
        self.host = FakeHost(self.path)

    def write(self, **changes):
        self.data.update(changes)
        self.path.write_text(yaml.safe_dump(self.data), encoding="utf-8")

    def __call__(self, stage, *extra, options=(), image=IMAGE, stamp=__version__, password=True):
        self.capsys.readouterr()
        argv = [stage, "--image", image, "--engagement", str(self.path), "--out", str(self.out), "--json",
                *(["--gmp-password", str(self.password)] if self.openvas and password else []), *extra,
                *(["--", *options] if options else [])]
        code = hl.main(argv, host=self.host, stamp=stamp)
        got = self.capsys.readouterr()
        self.err = got.err
        self.stdout = got.out
        self.events = [json.loads(ln) for ln in got.out.splitlines()]  # stdout holds only events
        return code

    def verdict(self, check, stage=None):
        return next(e for e in self.events if e["event"] == "verdict" and e["id"] == check
                    and (stage is None or e["stage"] == stage))

    def text(self, check):
        v = self.verdict(check)
        return "\n".join([v["verdict"], *v["detail"], *v["next"]])

    def not_run(self):
        return [e["id"] for e in self.events if e["event"] == "not_run"]

    def records(self, kind):
        return sorted((self.out / "launch").glob(f"*{kind}.*.json"))


@pytest.fixture
def rig(tmp_path, capsys):
    return Rig(tmp_path, capsys)


@pytest.fixture
def plain(tmp_path, capsys):
    return Rig(tmp_path, capsys, openvas=False)


# --- the file ---------------------------------------------------------------------------------

def test_the_launcher_is_ascii_python_39_and_standard_library_only():
    text = SOURCE.read_bytes().decode("ascii")
    tree = ast.parse(text, feature_version=(3, 9))
    imported = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    imported |= {(n.module or "").split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert imported - {"__future__"} <= sys.stdlib_module_names
    assert "op06d" not in imported and not any(n.level for n in ast.walk(tree) if isinstance(n, ast.ImportFrom))
    # names newer than 3.9 that parse all the same
    assert not [n for n in ast.walk(tree) if isinstance(n, ast.keyword) and n.arg in ("slots", "kw_only")]
    probe = ast.parse(hl.PROBE_SOURCE, feature_version=(3, 7))
    assert {a.name for n in ast.walk(probe) if isinstance(n, ast.Import) for a in n.names} <= sys.stdlib_module_names


def test_no_op06d_module_imports_the_launcher():
    for path in (ROOT / "src" / "op06d").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = [a.name for a in node.names] if isinstance(node, (ast.Import, ast.ImportFrom)) else []
            module = getattr(node, "module", "") or ""
            assert "host_launcher" not in module and not any("host_launcher" in n for n in names), path


def test_op06d_launcher_prints_the_file_stamped_and_it_runs_alone(tmp_path, capfdbinary):
    assert cli.main(["launcher"]) == 0
    printed = capfdbinary.readouterr().out
    source = SOURCE.read_bytes().replace(b"\r\n", b"\n")
    assert printed == source.replace(b'\nSTAMP = "unstamped"\n', f'\nSTAMP = "{__version__}"\n'.encode())
    path = tmp_path / "op06d_launcher.py"
    path.write_bytes(printed)
    ran = subprocess.run([sys.executable, "-I", str(path), "--version"], capture_output=True, text=True, timeout=60)
    assert (ran.returncode, ran.stdout.strip()) == (0, f"op06d launcher {__version__}")


def test_the_option_lists_match_the_cli_parser():
    parser = cli.build_parser()
    commands = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction)).choices

    def options(name):
        return {s: a.nargs != 0 for a in commands[name]._actions for s in a.option_strings
                if s.startswith("--") and s != "--help"}

    preflight, run, postflight = options("preflight"), options("run"), options("postflight")
    refused = set(hl.REFUSED_OPTIONS)
    assert {k: v for k, v in run.items() if k not in preflight and k not in refused} == hl.RUN_ONLY_OPTIONS
    assert {k: v for k, v in run.items() if k in preflight and k not in refused} == hl.SHARED_OPTIONS
    assert {k: v for k, v in preflight.items() if k not in run and k not in refused} == hl.PREFLIGHT_ONLY_OPTIONS
    assert {k: v for k, v in postflight.items() if k not in refused} == hl.POSTFLIGHT_ONLY_OPTIONS
    assert "--run-now" in run and refused == {
        "--engagement", "--out", "--json", "--run-now", "--model-profiles", "--planner-profile", "--control"}


def test_both_sides_use_one_vocabulary():
    assert (hl.PASS, hl.FAIL, hl.INCONCLUSIVE) == (launch.PASS, launch.FAIL, launch.INCONCLUSIVE)
    assert hl.EXIT_CODES == launch.EXIT_CODES
    assert hl.EXIT_NOT_STARTED == launch.EXIT_NOT_STARTED and hl.LAUNCH_DIR == launch.LAUNCH_DIR
    assert set(launch.LAUNCHER_KINDS) == {f"launcher-{s}" for s in hl.STAGES if s != "all"}


# --- events: one schema for both sides -----------------------------------------------------------

WHERE = {"n": int, "total": int, "id": str, "title": str}
SCHEMA = {
    "sequence_started": {"sequence": str, "checks": list, "context": dict},
    "started": WHERE,
    "verdict": {**WHERE, "verdict": str, "detail": list, "next": list, "data": dict},
    "not_applicable": {**WHERE, "why": str},
    "not_run": {**WHERE, "why": str},
    "sequence_ended": {"sequence": str, "verdict": str, "exit_code": int, "stopped_at": (str, type(None))},
    "record_saved": {"path": str},
    "record_not_saved": {"why": str},
}
LAUNCHER_ONLY = {"run_started": {"container": str}, "run_ended": {"exit_code": (int, type(None)), "outcome": str}}


def assert_schema(event, *, stage):
    event = dict(event)
    kind = event.pop("event")
    if stage:
        assert event.pop("stage") in ("check", "preflight", "run", "postflight")
    fields = {**SCHEMA, **LAUNCHER_ONLY}[kind] if stage else SCHEMA[kind]
    if not kind.startswith("record_"):
        assert isinstance(event.pop("at"), str)
    event.pop("at", None)
    assert set(event) == set(fields), kind
    for key, wanted in fields.items():
        assert isinstance(event[key], wanted), (kind, key)
    if "verdict" in event:
        assert event["verdict"] in launch.EXIT_CODES


def test_events_of_both_sides_follow_one_schema(rig):
    own = []
    launch.run_sequence("x", [launch.Check("a", "A", lambda: launch.Verdict(launch.PASS)),
                              launch.Check("b", "B", lambda: 1, lambda: "no need"),
                              launch.Check("c", "C", lambda: launch.Verdict(launch.FAIL)),
                              launch.Check("d", "D", lambda: 1)], own.append, context={"k": 1})
    for event in own:
        assert_schema(event, stage=False)
    assert rig("all") == 0
    kinds = {e["event"] for e in rig.events}
    rig.host.services.pop("gvmd")
    assert rig("check") == 1
    assert kinds | {e["event"] for e in rig.events} == set(SCHEMA) - {"record_not_saved"} | set(LAUNCHER_ONLY)
    assert rig("all") == 1
    for event in rig.events:
        assert_schema(event, stage=True)


# --- the sequence ----------------------------------------------------------------------------------

def test_all_runs_check_run_and_postflight_in_order(rig):
    assert rig("all") == 0, rig.stdout
    verbs = rig.host.verbs()
    order = [v for v in verbs if v not in ("version", "launch-info")]
    assert order == ["probe direct", "probe forced", "preflight", "run", "postflight"]
    assert [(e["id"]) for e in rig.events if e["event"] == "verdict" and e["stage"] == "check"] == [
        "engagement", "stack", "isolation", "preflight"]
    ended = next(e for e in rig.events if e["event"] == "run_ended")
    assert (ended["exit_code"], ended["outcome"], ended["stage"]) == (0, "completed", "run")
    assert [len(rig.records(k)) for k in ("launcher-check", "launcher-run", "launcher-postflight")] == [1, 1, 1]
    # nothing starts, stops, pulls or recreates anything
    for argv in rig.host.calls:
        assert argv[1] in ("version", "image", "ps", "volume", "network", "inspect", "exec", "run")
        assert argv[1] != "run" or "--rm" in argv


def test_an_engagement_without_openvas_needs_no_stack_and_skips_isolation(plain):
    plain.host.services = {}
    assert plain("check") == 0
    assert [e["id"] for e in plain.events if e["event"] == "not_applicable" and e["stage"] == "check"] == ["isolation"]
    assert plain.host.verbs().count("probe direct") == 0
    assert not any("volume" in w for argv in plain.host.calls for w in argv)


@pytest.mark.parametrize("arrange, check, code, says", [
    (lambda r: setattr(r.host, "docker", False), "engagement", 1, "Docker does not answer"),
    (lambda r: setattr(r.host, "image", False), "engagement", 1, f"docker pull {IMAGE}"),
    (lambda r: setattr(r.host, "version", "9.9.9"), "engagement", 1, "the image"),
    (lambda r: r.write(authorization={**r.data["authorization"], "window": ["2020-01-01T00:00Z", "2020-01-02T00:00Z"]}),
     "engagement", 1, "window"),
    (lambda r: r.write(nonsense=1), "engagement", 1, "is refused"),
    (lambda r: r.host.info_changes.update(sha256="0" * 64), "engagement", 1, "another sha256"),
    (lambda r: r.host.info_changes.update(scope=None), "engagement", 2, "gave no facts"),
    (lambda r: r.host.services.clear(), "stack", 1, "docker compose -p greenbone-community-edition"),
    (lambda r: r.host.services.pop("op06d-egress-probe"), "stack", 1, "not running: op06d-egress-probe"),
    (lambda r: r.host.images.update({GATEWAY: "sha256:other"}), "stack", 1, "runs image sha256:other"),
    (lambda r: r.host.volumes.clear(), "stack", 1, "there is no volume"),
    (lambda r: r.password.unlink(), "stack", 1, "no GMP password file"),
    (lambda r: setattr(r.host, "password_mode", 0o644), "stack", 1, "0600"),
    (lambda r: r.host.relayed.update(preflight="FAIL"), "preflight", 1, "op06d preflight: FAIL at engagement"),
    (lambda r: r.host.relayed.update(preflight="INCONCLUSIVE"), "preflight", 2, "INCONCLUSIVE at engagement"),
    (lambda r: r.host.relayed.update(preflight=None), "preflight", 2, "exit 3"),
    (lambda r: setattr(r.host, "relay_exit", 1), "preflight", 2, "no matching verdict"),
])
def test_all_stops_at_the_first_check_that_is_not_pass(rig, arrange, check, code, says):
    arrange(rig)
    assert rig("all") == code
    assert says in rig.text(check)
    checks = ["engagement", "stack", "isolation", "preflight"]
    assert rig.not_run()[-len(checks[checks.index(check) + 1:]) or 99:] == checks[checks.index(check) + 1:]
    assert not {"run", "postflight"} & set(rig.host.verbs())
    record = json.loads(rig.records("launcher-check")[0].read_text())
    assert (record["exit_code"], record["stopped_at"]) == (code, check)
    assert not rig.records("launcher-run")


def test_an_exception_in_a_check_is_inconclusive(rig, monkeypatch):
    monkeypatch.setattr(hl.Launcher, "check_stack", lambda self: 1 / 0)
    assert rig("check") == 2
    assert "ZeroDivisionError" in rig.text("stack")
    monkeypatch.setattr(hl.Launcher, "check_stack", lambda self: None)
    assert rig("check") == 2


# --- isolation ----------------------------------------------------------------------------------------

def test_isolation_passes_and_names_the_outside_network(rig):
    assert rig("check") == 0
    text = rig.text("isolation")
    assert "outside network: customer-net" in text
    assert "not tested: the internet and the Docker host" in text
    probes = [(a, s) for a, s in zip(rig.host.calls, rig.host.stdin) if a[1] == "exec"]
    assert [s for _, s in probes] == [hl.PROBE_SOURCE] * 2
    assert [a[:8] for a, _ in probes] == [["docker", "exec", "-i", "-u", "0", OSPD, "python3", "-I"]] * 2


def test_the_probes_go_to_these_addresses_and_no_other(monkeypatch):
    allowed = ["172.31.78.2", "172.31.78.129", "172.31.78.200", "172.31.78.254",
               "192.0.2.1", "198.51.100.1", "203.0.113.1"]
    plan = json.loads(json.dumps(hl.PROBE_PLAN))
    assert [plan["gateway"], *plan["stand_ins"], *plan["outside"]] == allowed
    names = {"__name__": "probe"}
    exec(compile(hl.PROBE_SOURCE, "probe", "exec"), names)  # the text run in ospd-openvas
    sent = []
    names["udp"] = lambda address, port, timeout: sent.append((address, port)) or {"result": "timeout"}
    names["tcp"] = lambda address, port, timeout: sent.append((address, port)) or {"result": "timeout"}
    names["say"] = lambda *a, **k: None
    names["own_address"], names["change_default_route"] = (lambda g: ""), (lambda *a: None)
    names["interfaces"] = lambda: ["eth0"]
    names["routes"] = lambda: []
    names["main"](["direct", json.dumps(plan)])
    assert sent == [(a, p) for a in allowed for p in (9, 80)]
    sent.clear()
    names["main"](["forced", json.dumps(plan)])
    controls = [(a, p) for a in allowed[:2] for p in (9, 80)]
    assert sent == [*controls, *((a, p) for a in allowed[4:] for p in (9, 80)), *controls]
    assert len(controls) * 2 == hl.CONTROL_PROBES and tuple(allowed[:2]) == hl.CONTROL_ADDRESSES
    sent.clear()
    names["main"](["routes", json.dumps(plan)])
    assert sent == []
    # the only address literals in the probe's source are the wildcard ones of a route table

    assert set(re.findall(r"\d+\.\d+\.\d+\.\d+", hl.PROBE_SOURCE)) == {"0.0.0.0"}


def test_the_forced_route_is_removed_when_a_probe_raises():
    names = {"__name__": "probe"}
    exec(compile(hl.PROBE_SOURCE, "probe", "exec"), names)
    changes, said = [], []

    def boom(*args):
        raise RuntimeError("probe broke")

    names["udp"] = boom
    names["say"] = lambda kind, **k: said.append({"kind": kind, **k})
    names["interfaces"], names["routes"] = (lambda: ["eth0"]), (lambda: [])
    names["change_default_route"] = lambda kind, gateway, ifname: changes.append(kind)
    names["main"](["forced", json.dumps(hl.PROBE_PLAN)])
    assert changes == [names["RTM_NEWROUTE"], names["RTM_DELROUTE"]]
    reading = hl.counter_reading({"answered": True, **counted()})
    assert hl.judge_forced(said, reading, reading)[0].verdict == hl.INCONCLUSIVE


@pytest.mark.parametrize("status, code, says", [
    ({"run_id": "r9", "count": 3}, 1, "holds a list before the probes: run r9"),
    ({"count": 1}, 1, "holds a list"),
    ({"run_id": "r9"}, 1, "holds a list"),
    ({"answered": False, "error": "no such socket"}, 2, "no such socket"),
    ({"count": None}, 2, "no list count"),
    ({"stand_ins": "172.31.78.64/26"}, 1, "reports stand_ins"),
])
def test_no_probe_is_sent_unless_the_gateway_answers_and_holds_no_list(rig, status, code, says):
    rig.host.statuses = [status]
    assert rig("check") == code
    assert says in rig.text("isolation")
    assert not [v for v in rig.host.verbs() if v.startswith("probe")]


@pytest.mark.parametrize("key", ["in_scope", "out_of_scope"])
@pytest.mark.parametrize("entry", ["172.31.78.0/25", "172.16.0.0/12", "192.0.2.0/24", "203.0.113.1"])
def test_no_probe_is_sent_when_the_scope_overlaps_a_probe_address(rig, key, entry):
    rig.data["scope"][key] = [*rig.data["scope"][key], entry]
    rig.write()
    assert rig("check") == 1
    assert f"{key} {entry}" in rig.text("isolation") and "no probe was sent" in rig.text("isolation")
    assert not [v for v in rig.host.verbs() if v.startswith("probe")]


def test_a_wrong_layout_fails_before_any_probe(rig):
    rig.host.outside = hl.EGRESS_INSIDE
    assert rig("check") == 1
    assert "on one other network" in rig.text("isolation")
    assert not [v for v in rig.host.verbs() if v.startswith("probe")]


TIMED_OUT = {"result": "timeout"}


@pytest.mark.parametrize("phase, kind, address, result, code, says", [
    ("direct", "udp", GW, TIMED_OUT, 2, "no answer"),
    ("direct", "tcp", GW, TIMED_OUT, 2, "timeout"),
    ("direct", "udp", GW, {"result": "local", "errno": "EHOSTUNREACH"}, 2, "not tested"),  # no gateway there
    ("direct", "udp", GW, {"result": "icmp", "type": 3, "code": 13, "offender": "10.9.9.9"}, 2, "10.9.9.9"),
    ("direct", "udp", GW, {"result": "icmp", "type": 3, "code": 1, "offender": GW}, 2, "code 1"),
    ("direct", "udp", GW, {"result": "icmp", "type": 3, "code": 3, "offender": GW}, 1, "refused"),
    ("direct", "udp", GW, {"result": "answered"}, 1, "something answered"),
    ("direct", "tcp", "172.31.78.200", {"result": "open"}, 1, "open"),
    ("direct", "tcp", "172.31.78.200", {"result": "refused"}, 1, "refused"),
    ("direct", "udp", "192.0.2.1", TIMED_OUT, 2, "expected a local network unreachable"),
    ("direct", "tcp", "192.0.2.1", {"result": "open"}, 1, "answered"),
    ("forced", "udp", "192.0.2.1", TIMED_OUT, 2, "no answer"),
    ("forced", "udp", "192.0.2.1", {"result": "icmp", "type": 3, "code": 13, "offender": "192.0.2.1"}, 2,
     "not shown to be the gateway"),
    ("forced", "udp", "192.0.2.1", {"result": "local", "errno": "ENETUNREACH"}, 2, "not tested"),
    ("forced", "tcp", "203.0.113.1", {"result": "refused"}, 1, "refused"),
    ("forced", "tcp", "203.0.113.1", TIMED_OUT, 2, "timeout"),
    ("forced_before", "udp", GW, TIMED_OUT, 2, "control probe, before"),
    ("forced_after", "tcp", "172.31.78.129", {"result": "open"}, 1, "control probe, after"),
])
def test_only_the_gateways_own_rejection_counts_as_blocked(rig, phase, kind, address, result, code, says):
    change(rig.host.facts[phase.partition("_")[0]], phase, kind, address, **result)
    assert rig("check") == code
    assert says in rig.text("isolation")
    assert "preflight" in rig.not_run()
    if phase == "direct":
        assert "probe forced" not in rig.host.verbs()


def test_a_stand_ins_own_rejection_counts_only_with_the_gateways_mac(rig):
    entries = next(f for f in rig.host.facts["direct"] if f["kind"] == "neighbours")["entries"]
    entries["172.31.78.200"] = "02:00:00:00:00:99"
    assert rig("check") == 2
    assert "172.31.78.200: rejected by 172.31.78.200, not shown to be the gateway" in rig.text("isolation")


@pytest.mark.parametrize("values, says", [
    ({"interfaces": ["eth0", "eth1"]}, "one network interface"),
    ({"address": "10.0.0.9"}, "its address is 10.0.0.9"),
    ({"routes": [["eth0", "0.0.0.0", "172.31.78.1", "0.0.0.0"]]}, "route out"),
    ({"ipv6_disabled": "0"}, "IPv6 is not off"),
    ({"ipv6_addresses": ["fe80::1 eth0"]}, "IPv6 is not off"),
])
def test_a_wrong_structure_fails(rig, values, says):
    next(f for f in rig.host.facts["direct"] if f["kind"] == "structure").update(values)
    assert rig("check") == 1
    assert says in rig.text("isolation") and "probe forced" not in rig.host.verbs()


LEFT = [["eth0", "0.0.0.0", GW, "0.0.0.0"]]


def test_a_forced_route_that_stays_fails_and_says_to_restart(rig):
    next(f for f in rig.host.facts["forced"] if f.get("step") == "after").update(routes=LEFT, remove_error="EPERM")
    assert rig("check") == 1
    assert "not removed" in rig.text("isolation") and "restart ospd-openvas" in rig.text("isolation")


@pytest.mark.parametrize("routes, code", [
    ([{"kind": "route", "step": "after", "routes": LEFT}, {"kind": "done"}], 1),
    ([], 1),  # not read: not shown to be removed
    ([{"kind": "route", "step": "after", "routes": []}, {"kind": "done"}], 2),
])
def test_a_probe_cut_short_is_followed_by_a_look_at_the_routes(rig, routes, code):
    rig.host.facts["forced"] = [{"kind": "route", "step": "adding"}, {"kind": "route", "step": "added"}]
    rig.host.facts["routes"] = routes
    assert rig("check") == code
    assert [v for v in rig.host.verbs() if v.startswith("probe")][-1] == "probe routes"
    assert ("restart ospd-openvas" in rig.text("isolation")) == (code == 1)


def test_ctrl_c_during_the_isolation_probes_says_to_restart(rig):
    rig.host.facts["forced"] = KeyboardInterrupt()
    assert rig("all") == 2
    assert "restart ospd-openvas" in rig.text("isolation")


def test_a_list_loaded_while_the_probes_ran_fails(rig):
    rig.host.statuses = [{}, {}, {}, {"run_id": "r9", "count": 1}]
    assert rig("check") == 1
    assert "after the probes" in rig.text("isolation")


def test_a_gateway_that_does_not_answer_after_the_probes_is_inconclusive(rig):
    rig.host.statuses = [{}, {}, {}, {"answered": False, "error": "gone"}]
    assert rig("check") == 2


# --- the forced route: what counts as blocked ------------------------------------------------------------

REJECTED_TEXT = "rejected by the gateway"
BEFORE_TEXT = "blocked before the gateway (it counted no packet for it, in or out)"


def time_out(rig, *addresses, after=None):
    """Both probes of the documentation addresses time out, and the gateway counted ``after``."""
    for address in addresses or hl.PROBE_OUTSIDE:
        for kind in ("udp", "tcp"):
            change(rig.host.facts["forced"], "forced", kind, address, result="timeout")
    rig.host.counted[1] = after or counted(control=108)


def how(rig):
    return {a: v["how"] for a, v in rig.verdict("isolation")["data"]["forced_route"].items()}


def test_forced_all_rejected_by_the_gateway(rig):
    assert rig("check") == 0
    assert how(rig) == dict.fromkeys(hl.PROBE_OUTSIDE, REJECTED_TEXT)
    data = rig.verdict("isolation")["data"]
    assert data["counters"] == {"before": {"generation": 7, "control": 100, "arrived": 0, "left": 0},
                                "after": {"generation": 7, "control": 108, "arrived": 6, "left": 0}}
    assert BEFORE_TEXT not in rig.text("isolation")


def test_forced_all_timed_out_with_clean_counters_passes_and_is_not_called_a_rejection(rig):
    time_out(rig)
    assert rig("check") == 0
    assert how(rig) == dict.fromkeys(hl.PROBE_OUTSIDE, BEFORE_TEXT)
    for address in hl.PROBE_OUTSIDE:
        lines = [ln for ln in rig.verdict("isolation")["detail"] if ln.startswith(f"{address} (default route")]
        assert len(lines) == 1 and BEFORE_TEXT in lines[0] and "rejected" not in lines[0]


def test_forced_a_mix_of_rejections_and_timeouts_is_inconclusive(rig):
    # the gateway counted the rejected one's packets, so its counters cannot clear the others
    time_out(rig, "192.0.2.1", "203.0.113.1", after=counted(control=108, arrived=2))
    assert rig("check") == 2
    assert how(rig) == {"192.0.2.1": "not shown to be blocked", "198.51.100.1": REJECTED_TEXT,
                        "203.0.113.1": "not shown to be blocked"}


@pytest.mark.parametrize("timeouts", [False, True])
@pytest.mark.parametrize("after", [counted(control=108, arrived=6, left=1), counted(8, 6, 1, generation=8)])
def test_a_packet_that_left_fails_always(rig, timeouts, after):
    if timeouts:
        time_out(rig)
    rig.host.counted[1] = after
    assert rig("check") == 1
    assert "sent 1 packet(s) to a documentation address" in rig.text("isolation")


@pytest.mark.parametrize("before, after, says", [
    ({}, counted(control=108, arrived=1), "from ospd-openvas changed (0 to 1)"),
    ({}, counted(control=107), "counted 7 of 8 control probes"),
    ({}, counted(control=100), "counted 0 of 8 control probes"),
    ({}, counted(control=108, generation=8), "applied again"),
    ({}, {"counters": None, "counters_error": "nft timed out"}, "unavailable (after the probes: nft timed out)"),
    ({"counters": None, "counters_error": "x1"}, counted(control=108), "unavailable (before the probes: x1)"),
    ({}, {"counters": None}, "unavailable"),
    ({}, {"answered": False, "error": "no socket"}, "no socket"),
    ({}, {**counted(control=108), "generation": "[REDACTED]"}, "unavailable"),
    ({"counters": {"control": 100, "arrived": 3, "left": 0}}, counted(control=108), "changed (3 to 0)"),
])
def test_a_timeout_the_counters_do_not_explain_is_inconclusive(rig, before, after, says):
    time_out(rig, after=after)
    rig.host.counted[0].update(before)
    assert rig("check") == 2
    assert says in rig.text("isolation") and BEFORE_TEXT not in rig.text("isolation")


@pytest.mark.parametrize("phase", hl.CONTROL_PHASES)
@pytest.mark.parametrize("address", hl.CONTROL_ADDRESSES)
def test_a_timeout_with_a_control_probe_not_rejected_is_inconclusive(rig, phase, address):
    time_out(rig)
    change(rig.host.facts["forced"], phase, "udp", address, result="timeout")
    assert rig("check") == 2
    assert "a control probe was not rejected" in rig.text("isolation")
    assert BEFORE_TEXT not in rig.text("isolation")


def test_rejections_by_the_gateway_need_no_counters(rig):
    rig.host.counted = [{"counters": None, "counters_error": "x"}] * 2
    assert rig("check") == 0
    assert "around the forced route: unavailable" in rig.text("isolation")


def test_an_unremoved_route_fails_also_when_the_counters_cannot_be_asked_for(rig):
    next(f for f in rig.host.facts["forced"] if f.get("step") == "after").update(routes=LEFT)
    rig.host.launch_info, ask = (lambda argv: ask(argv) if "probe forced" not in rig.host.verbs()
                                 else (1, "", "docker broke")), rig.host.launch_info
    assert rig("check") == 1
    assert "restart ospd-openvas" in rig.text("isolation")


def test_the_counters_are_read_after_late_packets_had_time(rig):
    slept = []
    rig.host.sleep = lambda s: slept.append((s, rig.host.verbs()[-1]))
    assert rig("check") == 0
    assert slept == [(hl.COUNTER_SETTLE_S, "probe forced")]


@pytest.mark.parametrize("value", ["0", "1"])
def test_the_hosts_bridge_filter_is_shown_and_decides_nothing(rig, value):
    rig.host.bridge = value
    assert rig("check") == 0
    assert f"bridge-nf-call-iptables on this host: {value}" in rig.text("isolation")
    assert rig.verdict("isolation")["data"]["bridge_nf_call_iptables"] == value
    time_out(rig, after=counted(control=108, arrived=1))
    assert rig("check") == 2


def test_the_bridge_filter_is_read_on_linux_only(tmp_path, monkeypatch):
    path = tmp_path / "value"
    path.write_text("1\n")
    monkeypatch.setattr(hl, "BRIDGE_FILTER", str(path))
    host = hl.Host()
    host.platform = "linux"
    assert host.bridge_filter() == "1"
    path.unlink()
    assert host.bridge_filter() is None
    path.write_text("1")
    host.platform = "win32"
    assert host.bridge_filter() is None


# --- the containers ---------------------------------------------------------------------------------------

def _flags(argv):
    return argv[:argv.index(IMAGE_ID)], argv[argv.index(IMAGE_ID) + 1:]


def test_preflight_and_run_get_the_same_container_but_for_the_terminal_and_capabilities(rig):
    options = ["--planner", "llm", "--model=m1", "--quiet", "--activity", "full", "--accept-refused",
               "--nmap-version", "7.93"]
    assert rig("all", "--env", "GMP_PW", options=options) == 0
    before, pre_args = _flags(rig.host.container("preflight"))
    during, run_args = _flags(rig.host.container("run"))

    def strip(flags):
        out, skip = [], False
        for word in flags:
            if skip or word in ("-i", "-t", "--name", "--cap-add"):
                skip = not skip and word in ("--name", "--cap-add")
                continue
            out.append(word)
        return out

    assert strip(before) == strip(during)
    assert "--cap-add" not in before
    assert [during[i + 1] for i, w in enumerate(during) if w == "--cap-add"] == ["NET_RAW", "NET_ADMIN"]
    assert ["--network", "host"] == before[before.index("--network"):][:2]
    assert ["--user", "1000:1000"] == before[before.index("--user"):][:2]
    assert ["-e", "GMP_PW"] == before[before.index("-e"):][:2]
    mounts = [w for i, w in enumerate(before) if before[i - 1] == "--mount"]
    assert mounts == [f"type=bind,source={rig.path.resolve()},target=/work/engagement.yaml,readonly",
                      f"type=bind,source={rig.out.resolve()},target=/out",
                      f"type=volume,source={hl.GVMD_SOCKET_VOLUME},target=/run/gvmd,readonly",
                      f"type=volume,source={hl.EGRESS_SOCKET_VOLUME},target=/run/op06d-egress,readonly",
                      f"type=bind,source={rig.password.resolve()},target=/run/secrets/gmp,readonly"]
    assert pre_args == ["preflight", "--engagement", "engagement.yaml", "--out", "/out", "--json",
                        "--planner=llm", "--model=m1", "--accept-refused"]
    assert run_args == ["run", "--engagement", "engagement.yaml", "--out", "/out", "--planner=llm", "--model=m1",
                        "--quiet", "--activity=full", "--nmap-version=7.93"]
    after, _ = _flags(rig.host.container("postflight"))
    assert ["--network", "none"] == after[after.index("--network"):][:2]


@pytest.mark.parametrize("platform, extra, network", [
    ("win32", (), None), ("darwin", (), None), ("win32", ("--network", "lan"), "lan"),
    ("linux", ("--network", "lan"), "lan")])
def test_the_default_network_depends_on_the_system(plain, platform, extra, network):
    plain.host.platform = platform
    assert plain("all", *extra) == 0
    for verb in ("preflight", "run"):
        flags, _ = _flags(plain.host.container(verb))
        assert (flags[flags.index("--network") + 1] if "--network" in flags else None) == network
        assert ("--cap-add" in flags) == (platform == "linux" and verb == "run")


def test_a_mount_source_with_a_comma_or_quote_stays_one_field():
    assert hl.mount_arg("bind", 'a,b"c', "/t", True)[1] == 'type=bind,"source=a,b""c",target=/t,readonly'


def test_a_password_from_the_environment_needs_its_name(rig):
    rig.data["tool_credentials"]["openvas"]["source"] = "env:GMP_PW"
    rig.write()
    assert rig("check", password=False) == 1
    assert "add --env GMP_PW" in rig.text("stack")
    assert rig("all", "--env", "GMP_PW", password=False) == 0
    after, _ = _flags(rig.host.container("postflight"))
    assert "GMP_PW" in after


# --- the run -------------------------------------------------------------------------------------------------

def _started(rig):
    return [v for v in rig.host.verbs() if v == "run"]


def test_run_after_a_check(rig):
    assert rig("check") == 0
    assert rig("run") == 0
    assert "same engagement file, image, options" in rig.text("record")
    assert "postflight" not in rig.host.verbs()


def test_run_without_a_check_record_is_refused(rig):
    assert rig("run") == 1
    assert "no check record" in rig.text("record") and not _started(rig)


def test_run_after_a_check_that_did_not_pass_is_refused(rig):
    assert rig("check") == 0
    rig.host.relayed["preflight"] = "INCONCLUSIVE"
    assert rig("check") == 2
    assert rig("run") == 1
    assert "INCONCLUSIVE" in rig.text("record") and not _started(rig)


def test_a_check_that_stopped_before_it_knew_the_engagement_counts_too(rig):
    assert rig("check") == 0
    rig.host.docker = False
    assert rig("check") == 1
    rig.host.docker = True
    assert rig("run") == 1 and not _started(rig)


@pytest.mark.parametrize("offset", [timedelta(minutes=31), timedelta(minutes=-5)])
def test_run_with_a_stale_or_future_record_is_refused(rig, offset):
    assert rig("check") == 0
    rig.host.clock_offset = offset
    assert rig("run") == 1
    assert "30 minutes" in rig.text("record") and not _started(rig)


def test_run_with_a_changed_engagement_file_is_refused(rig):
    assert rig("check") == 0
    rig.write(objective="another objective")
    assert rig("run") == 1
    assert "sha256 differs" in rig.text("record") and not _started(rig)


def test_the_file_is_hashed_again_just_before_the_container_starts(rig, monkeypatch):
    assert rig("check") == 0
    real = hl.Launcher.check_mounts

    def edit_then(self):
        rig.write(objective="edited at the last moment")
        return real(self)

    monkeypatch.setattr(hl.Launcher, "check_mounts", edit_then)
    assert rig("run") == 1
    assert "changed" in rig.text("file") and not _started(rig)


def test_run_with_another_image_is_refused(rig, monkeypatch):
    assert rig("check") == 0
    record = rig.records("launcher-check")[0]
    body = json.loads(record.read_text())
    body["image"]["id"] = "sha256:" + "2" * 64
    record.write_text(json.dumps(body))
    assert rig("run") == 1
    assert "image id differs" in rig.text("record") and not _started(rig)


@pytest.mark.parametrize("extra, options, says", [
    ((), ["--model", "m2"], "op06d options differs"),
    ((), [], "op06d options differs"),
    (("--network", "lan"), ["--model", "m1"], "container settings differs"),
    (("--env", "GMP_PW"), ["--model", "m1"], "container settings differs"),
])
def test_run_with_other_options_is_refused(rig, extra, options, says):
    assert rig("check", options=["--model", "m1"]) == 0
    assert rig("run", *extra, options=options) == 1
    assert says in rig.text("record") and not _started(rig)


def test_option_spelling_does_not_matter(rig):
    assert rig("check", options=["--model", "m1"]) == 0
    assert rig("run", options=["--model=m1"]) == 0


def test_exit_at_the_brief_means_nothing_was_run_and_no_postflight(rig):
    rig.host.run_exit = 3
    assert rig("all") == 3
    assert "postflight" not in rig.host.verbs()
    assert rig.events[-2]["outcome"] == "exited"
    lines = []
    show = hl.text_printer(lines.append)
    show(rig.events[-2], False)
    assert "nothing was run" in lines[-1]


@pytest.mark.parametrize("exit_code, outcome, postflight, code", [
    (1, "failed", "PASS", 1), (2, "failed", "FAIL", 1), (130, "interrupted", "INCONCLUSIVE", 1),
    (0, "completed", "FAIL", 1), (0, "completed", "INCONCLUSIVE", 2), (137, "failed", "PASS", 1)])
def test_postflight_follows_any_other_end_of_the_run(rig, exit_code, outcome, postflight, code):
    rig.host.run_exit = exit_code
    rig.host.relayed["postflight"] = postflight
    assert rig("all") == code
    assert "postflight" in rig.host.verbs()
    assert next(e for e in rig.events if e["event"] == "run_ended")["outcome"] == outcome


def test_postflight_of_an_earlier_run_is_not_taken_for_this_one(rig):
    rig.host.postflight_started = "2020-01-01T00:00:00+00:00"
    assert rig("all") == 1
    assert "before the run just started" in rig.text("postflight")
    assert rig("postflight") == 0  # on its own, it checks the latest run


def test_postflight_works_after_the_window(rig):
    rig.write(authorization={**rig.data["authorization"], "window": ["2020-01-01T00:00Z", "2020-01-02T00:00Z"]})
    assert rig("postflight", options=["--run", "r1"]) == 0
    assert rig.host.container("postflight")[-1] == "--run=r1"


def test_without_a_terminal_nothing_starts(rig):
    assert rig("check") == 0
    rig.host.tty = False
    assert rig("run") == 1
    assert "no terminal" in rig.text("terminal") and not _started(rig)


def test_ctrl_c_goes_to_op06d_and_the_launcher_waits_for_the_container(rig):
    rig.host.signals_during_run = ("INT",)
    rig.host.still_running = 3
    rig.host.run_exit = 130
    assert rig("all") == 1
    kill = next(a for a in rig.host.calls if a[1] == "kill")
    name = rig.host.container("run")[rig.host.container("run").index("--name") + 1]
    assert kill == ["docker", "kill", "--signal", "INT", name]
    states = [a for a in rig.host.calls if "{{.State.Status}}" in a]
    assert len(states) == 4
    verbs = rig.host.calls
    assert verbs.index(rig.host.container("postflight")) > verbs.index(states[0])
    # the docker client's status is not op06d's when op06d outlived it
    assert next(e for e in rig.events if e["event"] == "run_ended")["outcome"] == "unknown"


@pytest.mark.skipif(os.name == "nt", reason="POSIX signals")
def test_a_signal_is_passed_on_while_the_attached_process_runs(tmp_path):
    ready = tmp_path / "ready"
    code = ("import os,signal,sys,time\n"
            "signal.signal(signal.SIGINT, signal.SIG_IGN)\n"
            f"open({str(ready)!r},'w').close(); os.kill(os.getppid(), signal.SIGINT); time.sleep(1); sys.exit(7)")
    forwarded = []
    before = signal.getsignal(signal.SIGINT)
    assert hl.Host().attach([sys.executable, "-c", code], None, lambda s: forwarded.append(s) or True) == 7
    assert forwarded == ["INT"] and ready.exists() and signal.getsignal(signal.SIGINT) is before


def test_the_real_host_runs_and_streams_processes():
    host = hl.Host()
    cp = host.run([sys.executable, "-c", "import sys; print(sys.stdin.read()); sys.exit(4)"], 60, "abc")
    assert (cp.returncode, cp.stdout.strip()) == (4, "abc")
    assert host.run(["no-such-program-here"], 5).returncode == -1
    assert host.run([sys.executable, "-c", "import time; time.sleep(30)"], 0.5).returncode == -1
    lines = []
    script = "import sys; print('a'); print('b'); print('e', file=sys.stderr); sys.exit(2)"
    code, err = host.stream([sys.executable, "-c", script], 60, lines.append)
    assert (code, lines, err.strip()) == (2, ["a", "b"], "e")
    code, err = host.stream([sys.executable, "-c", "import time; time.sleep(30)"], 0.5, lines.append)
    assert code == -1 and "timed out" in err


# --- arguments -------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("extra, options, says", [
    ((), ["--run-now"], "--run-now is refused"),
    ((), ["--run-n"], "not an option"),
    ((), ["--run-now=1"], "--run-now is refused"),
    ((), ["--model", "--run-now"], "needs a value"),
    ((), ["--out", "x"], "--out is refused"),
    ((), ["--engagement=x"], "--engagement is refused"),
    ((), ["stray"], "no option"),
    ((), ["--quiet=1"], "takes no value"),
    ((), ["--llm-endpoint", "http://user:hunter2@host/v1"], "refused"),
    (("--env", "GMP_PW=hunter2"), [], "never a value"),
    (("--env", "NOT_SET_HERE"), [], "not set"),
    (("--network", "-x"), [], ""),
    (("--lab",), [], "does not apply with --lab"),
])
def test_bad_arguments_exit_3_before_any_check(rig, extra, options, says):
    assert rig("all", *extra, options=options) == 3
    assert says in rig.err and "hunter2" not in rig.err
    assert rig.host.calls == [] and rig.events == []


def test_an_unstamped_launcher_does_not_start(rig):
    assert rig("check", stamp=hl.STAMP) == 3
    assert "op06d launcher" in rig.err


def test_a_missing_output_folder_is_not_created(rig):
    rig.out.rmdir()
    assert rig("check") == 3
    assert "mkdir" in rig.err and not rig.out.exists()


# --- records --------------------------------------------------------------------------------------------------------

def test_records_are_new_files_and_hold_no_secret(rig):
    secret = rig.host.env["GMP_PW"]
    assert rig("all", "--env", "GMP_PW", options=["--model", secret]) == 0
    assert rig("all", "--env", "GMP_PW", options=["--model", secret]) == 0
    files = rig.records("launcher-*")
    assert len(files) == 6
    for path in files:
        text = path.read_text(encoding="ascii")
        body = json.loads(text)
        assert secret not in text
        assert body["engagement_file"]["sha256"] == hashlib.sha256(rig.path.read_bytes()).hexdigest()
        assert body["image"]["id"] == IMAGE_ID and body["container"]["env_names"] == ["GMP_PW"]
        assert body["events"][0]["event"] == "sequence_started" and body["verdict"] == "PASS"
    assert secret not in rig.stdout
    assert not list(rig.out.glob("*.jsonl")) and [p.name for p in rig.out.iterdir()] == ["launch"]


def test_the_check_record_exists_before_the_run_starts(rig):
    seen = []
    rig.host.on_attach = lambda: seen.extend(rig.records("launcher-check"))
    assert rig("all") == 0
    assert len(seen) == 1


def test_save_record_never_overwrites(tmp_path):
    at = "2026-01-01T00:00:00.000000Z"
    paths = [hl.save_record(tmp_path, "launcher-check", "e1", {"n": n}, at) for n in range(3)]
    assert len(set(paths)) == 3 and [json.loads(p.read_text())["n"] for p in paths] == [0, 1, 2]


# --- the lab ---------------------------------------------------------------------------------------------------------

class LabHost(FakeHost):
    platform = "win32"
    lab_exit = 0

    def verbs(self):
        out = []
        for argv in self.calls:
            if argv[0] == sys.executable:
                out.append("lab check")
            elif argv[1] == "compose" and "op06d" in argv:
                out.append(argv[argv.index("op06d") + 1])
        return out

    def answer(self, argv):
        if argv[0] == sys.executable:
            word = {0: "PASS - ok", 1: "FAIL - x", 2: "INCONCLUSIVE - x", 3: "NOT RUN - x"}[self.lab_exit]
            return self.lab_exit, f"some line\nRESULT: {word}\n", ""
        if argv[1] == "ps" and "label=com.docker.compose.project=rc-lab" in argv:
            return 0, "scanner rc-lab-scanner-1\n", ""
        if argv[1] == "inspect" and argv[2] == "rc-lab-scanner-1":
            return 0, IMAGE_ID, ""
        if argv[1] == "compose":
            if "pgrep" in argv:
                return 1, "", ""
            verb = argv[argv.index("op06d") + 1]
            if verb == "version":
                return 0, f"op06d {self.version}\n", ""
            return self.launch_info([*argv, "target=/run/gvmd", "target=/run/op06d-egress", "/run/secrets/gmp"])
        return super().answer(argv)


@pytest.fixture
def lab(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    captures = tmp_path / "lab" / "captures"
    captures.mkdir(parents=True)
    (tmp_path / "lab" / "docker-compose.yml").write_text("")
    (tmp_path / "lab" / "check_isolation.py").write_text("")
    r = Rig(captures, capsys)
    r.host = LabHost(r.path)

    def call(stage, *extra):
        capsys.readouterr()
        code = hl.main([stage, "--lab", "--engagement", "lab/captures/engagement.yaml", "--out", "lab/captures/out",
                        "--json", *extra], host=r.host, stamp=__version__)
        got = capsys.readouterr()
        r.err, r.stdout, r.events = got.err, got.out, [json.loads(ln) for ln in got.out.splitlines()]
        return code

    r.call = call
    return r


def test_lab_mode_runs_the_lab_check_and_op06d_in_the_scanner(lab):
    assert lab.call("all") == 0, lab.stdout
    assert [v for v in lab.host.verbs() if v not in ("version", "launch-info")] == [
        "lab check", "preflight", "run", "postflight"]
    assert [sys.executable, "lab/check_isolation.py", "--greenbone"] in lab.host.calls
    run = next(a for a in lab.host.calls if "op06d" in a and a[a.index("op06d") + 1] == "run")
    assert run == ["docker", "compose", "-p", "rc-lab", "-f", "lab/docker-compose.yml", "exec", "scanner", "op06d",
                   "run", "--engagement", "/captures/engagement.yaml", "--out", "/captures/out"]


@pytest.mark.parametrize("lab_exit, code, says", [(1, 1, "FAIL - x"), (2, 2, "INCONCLUSIVE"), (3, 2, "NOT RUN")])
def test_the_lab_checks_verdict_stops_the_sequence(lab, lab_exit, code, says):
    lab.host.lab_exit = lab_exit
    assert lab.call("all") == code
    assert says in lab.text("isolation") and lab.not_run() == ["preflight"]


def test_lab_paths_must_be_under_captures(lab, tmp_path, capsys):
    code = hl.main(["check", "--lab", "--engagement", "lab/captures/engagement.yaml", "--out", str(tmp_path)],
                   host=lab.host, stamp=__version__)
    assert code == 3 and "lab/captures" in capsys.readouterr().err


def test_the_stand_in_overlay_changes_only_the_gateways_outside_leg():
    class Loader(yaml.SafeLoader):
        pass

    Loader.add_constructor("!override", lambda loader, node: loader.construct_mapping(node, deep=True))
    overlay = yaml.load((ROOT / "lab/greenbone/openvas-egress-standin.yaml").read_text(encoding="utf-8"), Loader)
    product = yaml.safe_load((ROOT / "docker/openvas-egress.yaml").read_text(encoding="utf-8"))
    assert set(overlay) == {"services", "networks"} and set(overlay["services"]) == {"op06d-egress-gateway"}
    gateway, base = overlay["services"]["op06d-egress-gateway"], product["services"]["op06d-egress-gateway"]
    assert set(gateway) == {"command", "networks"}
    assert gateway["command"] == [*base["command"], "--host-address", "172.31.77.1"]
    assert gateway["networks"] == {"op06d-egress-inside": {"ipv4_address": GW},
                                   "op06d-egress-outside": {"ipv4_address": "172.31.77.30"}}
    assert overlay["networks"] == {"op06d-egress-outside": {"name": "rc-lab_labnet", "external": True}}


# --- the planner profile ----------------------------------------------------------------------------------------------

MODEL_KEY = "distinctive-fake-key-9f3b7c"
LLM = ("--planner", "llm")


@pytest.fixture
def model(plain, tmp_path):
    """An engagement that allows api.example.com, a profiles file and a key file."""
    plain.write(planner={"allowed_providers": ["local", "api.example.com"]})
    plain.profiles = plain.host.profiles = tmp_path / "profiles.yaml"
    cloud = {"format": "openai", "base_url": "https://api.example.com/v1", "model": "m"}
    plain.profiles.write_text(yaml.safe_dump({"profiles": {
        "cloud": {**cloud, "key": "env:MODEL_KEY"}, "file": {**cloud, "key": "file:/run/secrets/model"},
        "other": {**cloud, "base_url": "https://api.example.org/v1", "key": "env:MODEL_KEY"},
        "home": {"format": "ollama", "base_url": "http://127.0.0.1:11434", "model": "m"}}}), encoding="utf-8")
    plain.key = tmp_path / "model_key"
    plain.key.write_text(MODEL_KEY, encoding="ascii")
    plain.host.env["MODEL_KEY"] = MODEL_KEY

    def call(stage, name, *extra, options=LLM):
        return plain(stage, "--model-profiles", str(plain.profiles), "--planner-profile", name, *extra,
                     options=options)

    plain.call = call
    return plain


def test_an_env_key_is_passed_by_name_to_preflight_and_the_run_only(model):
    assert model.call("all", "cloud", "--env", "MODEL_KEY") == 0, model.stdout
    assert "will be sent to api.example.com" in model.text("planner")
    for verb in ("preflight", "run"):
        argv = model.host.container(verb)
        assert argv[argv.index("-e") + 1] == "MODEL_KEY"
        assert "--model-profiles=model-profiles.yaml" in argv and "--planner-profile=cloud" in argv
        assert (f"type=bind,source={model.profiles.resolve()},target=/work/model-profiles.yaml,readonly") in argv
    after = model.host.container("postflight")
    assert "-e" not in after and "profile" not in " ".join(after)
    assert MODEL_KEY not in model.stdout + repr(model.host.calls)
    for path in model.records("launcher-*"):
        text = path.read_text(encoding="ascii")
        assert MODEL_KEY not in text and "/v1" not in text


def test_a_file_key_is_mounted_read_only_where_the_profile_names_it(model):
    assert model.call("check", "file", "--planner-key", str(model.key)) == 0, model.stdout
    mount = f"type=bind,source={model.key.resolve()},target=/run/secrets/model,readonly"
    assert mount in model.host.container("preflight")
    assert model.call("run", "file", "--planner-key", str(model.key)) == 0
    assert mount in model.host.container("run")


@pytest.mark.parametrize("name, extra, arrange, says", [
    ("cloud", (), None, "--env MODEL_KEY"),
    ("file", (), None, "add --planner-key"),
    ("file", ("--planner-key", "none-here"), None, "no key file"),
    ("cloud", ("--env", "MODEL_KEY", "--planner-key", "KEY"), None, "leave --planner-key out"),
    ("file", ("--planner-key", "KEY"), lambda r: setattr(r.host, "password_mode", 0o644), "0600"),
    ("other", ("--env", "MODEL_KEY"), None, "does not allow the 'api.example.org'"),
])
def test_a_key_or_a_provider_problem_fails_the_check_before_preflight(model, name, extra, arrange, says):
    if arrange:
        arrange(model)
    extra = [str(model.key) if e == "KEY" else e for e in extra]
    assert model.call("all", name, *extra) == 1
    assert says in model.text("planner") and "preflight" in model.not_run()
    assert "preflight" not in model.host.verbs() and "run" not in model.host.verbs()


def test_on_docker_desktop_a_key_file_others_may_read_fails_and_points_to_env(model):
    model.host.platform, model.host.password_mode = "win32", 0o777
    assert model.call("check", "file", "--planner-key", str(model.key)) == 1
    assert "0777" in model.text("planner") and "--env NAME" in model.text("planner")


def test_a_bad_profiles_file_or_name_fails_the_check(model):
    assert model.call("check", "nobody") == 1
    assert "it has: cloud" in model.text("engagement")
    model.profiles.write_text(f"profiles: {{p: {{key: {MODEL_KEY}}}}}", encoding="utf-8")
    assert model.call("check", "p") == 1
    assert MODEL_KEY not in model.stdout
    model.profiles.unlink()
    assert model.call("check", "p") == 1 and "--model-profiles" in model.text("engagement")


def test_the_run_needs_the_profile_and_the_file_that_were_checked(model):
    assert model.call("check", "home") == 0, model.stdout
    assert model.call("run", "cloud", "--env", "MODEL_KEY") == 1
    assert "container settings" in model.text("record")
    model.profiles.write_text(model.profiles.read_text(encoding="utf-8") + "\n# changed\n", encoding="utf-8")
    assert model.call("run", "home") == 1
    assert "model_profiles_sha256" in model.text("record") and "run" not in model.host.verbs()


@pytest.mark.parametrize("extra, options, says", [
    (("--planner-profile", "p"), LLM, "go together"),
    (("--model-profiles", "f"), LLM, "go together"),
    (("--planner-key", "f"), LLM, "needs --model-profiles"),
    (("--model-profiles", "f", "--planner-profile", "p"), (), "needs --planner llm"),
    (("--model-profiles", "f", "--planner-profile", "a b"), LLM, "not a profile name"),
    ((), (*LLM, "--model-profiles", "f"), "before --"),
    ((), (*LLM, "--planner-profile=p"), "before --"),
])
def test_bad_profile_arguments_exit_3(plain, extra, options, says):
    assert plain("check", *extra, options=options) == 3
    assert says in plain.err and plain.host.calls == []


def test_without_a_profile_there_is_no_planner_check(plain):
    assert plain("check", options=[*LLM, "--llm-provider", "local"]) == 0
    assert "planner" not in [e.get("id") for e in plain.events]
    [record] = plain.records("launcher-check")
    assert "planner_profile" not in json.loads(record.read_text(encoding="ascii"))["container"]


def test_the_lab_gets_the_profile_by_its_path_in_the_scanner(lab):
    path = lab.path.parent / "profiles.yaml"
    path.write_text(yaml.safe_dump({"profiles": {"home": {
        "format": "ollama", "base_url": "http://127.0.0.1:11434", "model": "m"}}}), encoding="utf-8")
    lab.host.profiles = path
    assert lab.call("check", "--model-profiles", "lab/captures/profiles.yaml", "--planner-profile", "home",
                    "--", *LLM) == 0, lab.stdout
    argv = next(a for a in lab.host.calls if "op06d" in a and a[a.index("op06d") + 1] == "preflight")
    assert "--model-profiles=/captures/profiles.yaml" in argv


# --- op06d launch-info --------------------------------------------------------------------------------------------------

def test_launch_info_reads_only(rig, monkeypatch, capsys):
    monkeypatch.setattr(engagement_module.Engagement, "_read_credential", None, raising=False)

    def no_dns(*args, **kwargs):
        pytest.fail("launch-info resolved a name or connected")

    monkeypatch.setattr(socket, "getaddrinfo", no_dns)
    monkeypatch.setattr(socket.socket, "connect", no_dns)
    before = sorted(rig.path.parent.rglob("*"))
    capsys.readouterr()
    assert cli.main(["launch-info", "--engagement", str(rig.path), "--json"]) == 0
    info = json.loads(capsys.readouterr().out)
    assert sorted(rig.path.parent.rglob("*")) == before
    assert info["engagement"] == rig.data["engagement"] and info["op06d"] == __version__
    assert info["sha256"] == hashlib.sha256(rig.path.read_bytes()).hexdigest()
    assert info["window"]["open"] is True
    assert info["scope"] == {"in_scope": ["172.31.77.11"], "in_scope_names": 1,
                             "out_of_scope": ["172.31.77.10", "172.31.77.14", "172.31.77.15", "172.31.77.16",
                                              "172.31.77.20", "172.31.77.30"],
                             "out_of_scope_names": 0}
    assert info["openvas"]["credential"] == {"ref": "gvmd-admin", "source": "file", "path": "/run/secrets/gmp",
                                             "state": "missing"}  # the file need not exist
    assert "egress_status" not in info


def test_launch_info_never_shows_the_credential(rig, monkeypatch, capsys):
    for source in (f"file:{rig.password.as_posix()}", "env:LAUNCH_INFO_PW"):
        monkeypatch.setenv("LAUNCH_INFO_PW", "s3cret-value-here")
        rig.data["tool_credentials"]["openvas"]["source"] = source
        rig.write()
        for flag in ([], ["--json"], ["--egress-status"]):
            assert cli.main(["launch-info", "--engagement", str(rig.path), *flag]) == 0
            got = capsys.readouterr()
            assert "s3cret" not in got.out + got.err


def test_launch_info_reports_the_gateways_status_or_why_not(rig):
    class Gateway:
        def __init__(self, path):
            self.path = path

        def status(self):
            return {"run_id": "r1", "count": 2, "other": "dropped", "generation": 2 ** 48 - 1,
                    "counters": {"control": 8, "arrived": 0, "left": 0}}

    info = launch_info.launch_info(rig.path, egress_status=True, gateway=Gateway)
    assert info["egress_status"]["answered"] and info["egress_status"]["count"] == 2
    assert "other" not in info["egress_status"]
    assert info["egress_status"]["generation"] == 2 ** 48 - 1  # whole, not scrubbed
    assert info["egress_status"]["counters"] == {"control": 8, "arrived": 0, "left": 0}
    assert any("control 8, arrived 0, left 0" in ln for ln in launch_info.info_lines(info))
    assert launch_info.launch_info(rig.path, egress_status=True)["egress_status"]["answered"] is False


def test_launch_info_refuses_an_invalid_file_with_exit_2(tmp_path, capsys):
    bad = tmp_path / "bad.yaml"
    bad.write_text("engagement: x\n")
    assert cli.main(["launch-info", "--engagement", str(bad), "--json"]) == 2
    got = capsys.readouterr()
    assert got.out == "" and got.err.startswith("error:")
    assert cli.main(["launch-info", "--engagement", str(tmp_path / "none.yaml")]) == 2
