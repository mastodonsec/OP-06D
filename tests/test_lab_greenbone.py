# SPDX-License-Identifier: AGPL-3.0-or-later
"""The Greenbone (OpenVAS) lab: lab/check_isolation.py --greenbone with docker
mocked, the Python-only probe that runs inside ospd-openvas, the compose
overlays, the pinned compose download, the per-host feed freeze and the
OpenVAS lab engagement."""

from __future__ import annotations

import copy
import hashlib
import json
import pathlib
import subprocess
import sys
from datetime import datetime, timezone

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
GREENBONE = ROOT / "lab" / "greenbone"
sys.path.insert(0, str(ROOT / "lab"))
sys.path.insert(0, str(GREENBONE))

import check_isolation as ci  # noqa: E402
import fetch_compose  # noqa: E402
import freeze_feed  # noqa: E402
import isolation_probe as probe  # noqa: E402
from test_lab_check_isolation import FakeDocker, _healthy  # noqa: E402

NET = "rc-lab_labnet"
OSPD = "greenbone-community-edition-ospd-openvas-1"
GVMD = "greenbone-community-edition-gvmd-1"


# --- check_isolation.py --greenbone ---------------------------------------------------------

def _with_greenbone() -> dict:
    state = _healthy()
    state["network"]["members"].append(OSPD)
    state["greenbone"] = {
        OSPD: {"service": "ospd-openvas", "networks": [NET], "ports": {}, "mode": NET, "privileged": False,
               "ip": "172.31.77.30", "sysctls": {"net.ipv6.conf.all.disable_ipv6": "1",
                                                  "net.ipv6.conf.default.disable_ipv6": "1"}},
        GVMD: {"service": "gvmd", "networks": ["none"], "ports": {}, "mode": "none", "privileged": False},
    }
    state["probe_rc"] = 0
    return state


class GreenboneDocker(FakeDocker):
    def __call__(self, argv, **kwargs):
        argv = list(argv)
        args = argv[1:]
        s = self.state
        gb = s.get("greenbone", {})

        def cp(code, out="", err=""):
            self.calls.append(args)
            return subprocess.CompletedProcess(argv, code, out, err)

        if args[0] == "ps" and any("greenbone-community-edition" in a for a in args):
            return cp(0, "".join(f"{c['service']} {name}\n" for name, c in gb.items() if c.get("running", True)))
        if args[0] == "inspect" and args[1] in gb:
            c = gb[args[1]]
            fmt = args[args.index("--format") + 1]
            if "IPAddress" in fmt:
                return cp(0, "".join(f"{n}={c.get('ip', '')} " for n in c["networks"]) + "\n")
            if "Sysctls" in fmt:
                return cp(0, json.dumps(c.get("sysctls")) + "\n")
            if fmt.startswith("{{.HostConfig.NetworkMode}} {{range"):
                return cp(0, f"{c['mode']} " + "".join(f"{n} " for n in c["networks"]) + "\n")
            if "Networks" in fmt:
                return cp(0, "".join(f"{n} " for n in c["networks"]) + "\n")
            if "Ports" in fmt:
                return cp(0, json.dumps(c["ports"]) + "\n")
            return cp(0, f"{c['mode']} privileged={str(c['privileged']).lower()}\n")
        if args[0] == "exec":
            assert args[1] == OSPD and args[2:4] == ["python3", "-c"] and args[-1] == "172.31.77.30"
            assert "class Probe" in args[4]  # the probe's source, not a path inside the container
            return cp(s["probe_rc"], "probe says RESULT\n")
        return super().__call__(argv, **kwargs)


def _check(monkeypatch, state: dict, **kw):
    fake = GreenboneDocker(state)
    monkeypatch.setattr(ci.shutil, "which", lambda name: f"/fake/bin/{name}")
    monkeypatch.setattr(ci.subprocess, "run", fake)
    return ci.run_checks("lab/docker-compose.yml", "rc-lab", greenbone=True, **kw), fake


def _mutated(mutate) -> dict:
    state = copy.deepcopy(_with_greenbone())
    mutate(state)
    return state


def _fails(report) -> list[str]:
    return [ln for ln in report.lines if ln.startswith("FAIL  ")]


def test_greenbone_mode_passes_with_ospd_openvas_as_the_one_known_extra_member(monkeypatch):
    report, fake = _check(monkeypatch, _with_greenbone())
    assert report.exit_code == ci.EXIT_PASS, report.text
    assert report.lines[-1] == ("RESULT: PASS - lab isolation confirmed (host-side, from inside the scanner and "
                                "from inside ospd-openvas). You may proceed.")
    assert f"PASS  5 containers on {NET}" in report.text and f"{OSPD} is the known ospd-openvas" in report.text
    assert f"PASS  {OSPD} is attached only to {NET}" in report.text
    assert f"PASS  {OSPD} is at 172.31.77.30 on {NET}" in report.text
    assert f"PASS  {GVMD} is on no network" in report.text
    assert any(c[0] == "exec" for c in fake.calls)


def test_without_greenbone_mode_ospd_openvas_on_the_lab_network_fails(monkeypatch):
    state = _with_greenbone()
    fake = GreenboneDocker(state)
    monkeypatch.setattr(ci.shutil, "which", lambda name: f"/fake/bin/{name}")
    monkeypatch.setattr(ci.subprocess, "run", fake)
    report = ci.run_checks("lab/docker-compose.yml", "rc-lab")
    assert report.exit_code == ci.EXIT_FAIL
    assert any("expected 4 containers" in ln for ln in _fails(report))


@pytest.mark.parametrize("mutate, expected", [
    (lambda s: s["network"]["members"].append("greenbone-community-edition-gsad-1"), "expected 5 containers"),
    (lambda s: s["greenbone"][OSPD].update(networks=[NET, "greenbone-community-edition_default"]),
     f"{OSPD} is attached to"),
    (lambda s: s["greenbone"][OSPD].update(ip="172.31.77.99"), "must be at 172.31.77.30"),
    (lambda s: s["greenbone"][OSPD].update(sysctls={}), "does not disable IPv6"),
    (lambda s: s["greenbone"][OSPD].update(ports={"9390/tcp": [{"HostPort": "9390"}]}), "publishes ports"),
    (lambda s: s["greenbone"][OSPD].update(privileged=True), "uses unsafe settings"),
    (lambda s: s["greenbone"][GVMD].update(mode="greenbone-community-edition_default",
                                           networks=["greenbone-community-edition_default"]),
     "must have network mode none"),
    (lambda s: s.update(probe_rc=1), "ospd-openvas probe failed (exit 1)"),
])
def test_greenbone_mode_fails(monkeypatch, mutate, expected):
    report, _ = _check(monkeypatch, _mutated(mutate))
    assert report.exit_code == ci.EXIT_FAIL, report.text
    assert any(expected in ln for ln in _fails(report)), _fails(report)
    assert "Tear down Greenbone first:  docker compose -p greenbone-community-edition down" in report.text


def test_an_inconclusive_probe_is_not_a_pass(monkeypatch):
    report, _ = _check(monkeypatch, _mutated(lambda s: s.update(probe_rc=2)))
    assert report.exit_code == ci.EXIT_INCONCLUSIVE


@pytest.mark.parametrize("service", ["ospd-openvas", "gvmd"])
def test_greenbone_not_up_is_not_run(monkeypatch, service):
    def stop(s):
        for c in s["greenbone"].values():
            if c["service"] == service:
                c["running"] = False
    report, fake = _check(monkeypatch, _mutated(stop))
    assert report.exit_code == ci.EXIT_NOT_RUN
    assert f"the Greenbone stack is not up (not running: {service})" in report.text
    assert not any(c[0] == "exec" for c in fake.calls)


def test_the_powershell_wrapper_passes_greenbone_through():
    text = (ROOT / "lab" / "check_isolation.ps1").read_text(encoding="utf-8")
    assert "[switch]$Greenbone" in text and 'if ($Greenbone) { $checkArgs += "--greenbone" }' in text


# --- the probe inside ospd-openvas ------------------------------------------------------------

PROC_DEV = ("Inter-|   Receive\n face |bytes\n    lo: 0 0\n  eth0: 1 2\n")
PROC_ROUTE = "Iface\tDestination\tGateway\neth0\t004D1FAC\t00000000\n"


def _files(**over):
    files = {"/proc/net/dev": PROC_DEV, "/proc/net/route": PROC_ROUTE,
             "/proc/sys/net/ipv6/conf/all/disable_ipv6": "1\n", "/proc/net/if_inet6": ""}
    files.update(over)
    return files


def _probe(*, tcp=None, resolves=lambda n: False, udp=lambda: False, own="172.31.77.30", files=None):
    lines: list[str] = []
    files = _files() if files is None else files
    p = probe.Probe("172.31.77.30", tcp=tcp or (lambda h, port: "open" if h.startswith("172.31.77.1") and
                                                h != "172.31.77.1" else "blocked"),
                    resolves=resolves, udp_dns_answered=udp, own_address=lambda: own, read=files.get,
                    say=lines.append)
    return p.run(), lines


def test_the_probe_passes_when_only_the_lab_answers():
    code, lines = _probe()
    assert code == 0, lines
    assert lines[-1].startswith("RESULT: PASS - no egress from ospd-openvas")
    assert sum(ln.startswith("PASS  blocked") for ln in lines) == len(probe.BLOCKED_TCP) + len(probe.BLOCKED_NAMES) + 1


def test_a_failed_control_is_inconclusive_before_any_blocked_test():
    code, lines = _probe(tcp=lambda h, p: "blocked")
    assert code == 2 and lines[-1].startswith("RESULT: INCONCLUSIVE")
    assert not any("blocked, as expected" in ln for ln in lines)


@pytest.mark.parametrize("kw, expected", [
    ({"tcp": lambda h, p: "open" if h != "1.1.1.1" else "open"}, "REACHABLE (this must be blocked): TCP 1.1.1.1:443"),
    ({"tcp": lambda h, p: "refused" if h == "172.31.77.1" else ("open" if h.startswith("172.31.77.1") else "blocked")},
     "TCP 172.31.77.1:22"),
    ({"resolves": lambda n: n == "example.com"}, "name lookup example.com"),
    ({"udp": lambda: True}, "UDP DNS query to 8.8.8.8:53"),
    ({"own": "172.31.77.20"}, "expected 172.31.77.30"),
    ({"files": _files(**{"/proc/net/dev": PROC_DEV + "  eth1: 3 4\n"})}, "exactly one network interface"),
    ({"files": _files(**{"/proc/net/route": PROC_ROUTE + "eth0\t00000000\t01011FAC\n"})}, "default route"),
    ({"files": _files(**{"/proc/sys/net/ipv6/conf/all/disable_ipv6": "0\n"})}, "IPv6 is not off"),
    ({"files": _files(**{"/proc/net/if_inet6": "fe80000000000000 02 40 20 80 eth0\n"})}, "IPv6 is not off"),
])
def test_the_probe_fails(kw, expected):
    code, lines = _probe(**kw)
    assert code == 1, lines
    assert any(ln.startswith("FAIL  ") and expected in ln for ln in lines), lines
    assert lines[-1].startswith("RESULT: FAIL")


def test_the_probe_uses_the_standard_library_only():
    import ast
    tree = ast.parse((GREENBONE / "isolation_probe.py").read_text(encoding="utf-8"))
    imported = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    imported |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
    assert imported <= {"errno", "socket", "sys"}


def test_the_probe_refuses_an_address_off_the_lab():
    assert probe.main(["10.0.0.5"]) == 2


# --- the overlays -----------------------------------------------------------------------------

def _yaml(name: str) -> dict:
    return yaml.safe_load((GREENBONE / name).read_text(encoding="utf-8"))


def test_lab_attach_puts_ospd_openvas_on_labnet_only_and_gvmd_on_no_network():
    data = _yaml("lab-attach.yaml")
    ospd = data["services"]["ospd-openvas"]
    assert ospd["networks"] == {NET: {"ipv4_address": "172.31.77.30"}}
    assert ospd["sysctls"] == {"net.ipv6.conf.all.disable_ipv6": 1, "net.ipv6.conf.default.disable_ipv6": 1}
    assert "ports" not in ospd and "network_mode" not in ospd
    assert data["services"]["gvmd"] == {"network_mode": "none"}
    assert data["networks"] == {NET: {"external": True}}
    assert set(data["services"]) == {"ospd-openvas", "gvmd"}


def test_vt_metadata_enables_it_on_gvmd():
    assert _yaml("vt-metadata.yaml") == {"services": {"gvmd": {"environment": {"GVMD_ENABLE_VT_METADATA": "true"}}}}


FEED_IMAGES = {"vulnerability-tests", "notus-data", "scap-data", "cert-bund-data", "dfn-cert-data", "data-objects",
               "report-formats", "gpg-data"}


class FeedDocker:
    """The docker commands the feed freeze uses, with no docker: images (id ->
    repo digests), tags (feed name -> image id), compose containers (service
    -> container ids) and the image each container runs."""

    def __init__(self, *, tagged: dict[str, str] | None = None, running: dict[str, str] | None = None,
                 upstream: dict[str, str] | None = None) -> None:
        # each value is a digest; its image id is derived from it
        self.images: dict[str, list[str]] = {}
        self.tags: dict[str, str] = {}
        self.containers: dict[str, list[str]] = {}
        self.container_image: dict[str, str] = {}
        self.upstream = dict(upstream or {})
        self.calls: list[list[str]] = []
        for name, digest in (tagged or {}).items():
            self.tags[name] = self._image(name, digest)
        for name, digest in (running or {}).items():
            container = f"c-{name}"
            self.containers[name] = [container]
            self.container_image[container] = self._image(name, digest)

    def _image(self, name: str, digest: str) -> str:
        image_id = "sha256:" + hashlib.sha256(digest.encode()).hexdigest()
        self.images[image_id] = [f"{freeze_feed.repo(name)}@{digest}", f"mirror.example/{name}@sha256:{'0' * 64}"]
        return image_id

    def __call__(self, args):
        args = list(args)
        self.calls.append(args)
        ok = lambda out="": subprocess.CompletedProcess(args, 0, out, "")  # noqa: E731
        fail = lambda err: subprocess.CompletedProcess(args, 1, "", err)  # noqa: E731
        if args[0] == "pull":
            name = args[1].rsplit("/", 1)[1]
            if name not in self.upstream:
                return fail("manifest unknown")
            self.tags[name] = self._image(name, self.upstream[name])
            return ok()
        if args[0] == "compose":
            assert args[1] == "-f" and args[3:7] == ["ps", "--all", "--quiet", args[6]]
            return ok("\n".join(self.containers.get(args[6], [])) + "\n")
        if args[:2] == ["container", "inspect"]:
            return ok(self.container_image[args[-1]] + "\n")
        if args[:2] == ["image", "inspect"]:
            ref = args[-1]
            image_id = self.tags.get(ref.rsplit("/", 1)[1]) if ref.startswith(freeze_feed.REGISTRY) else ref
            if image_id not in self.images:
                return fail(f"Error: No such image: {ref}")
            return ok(f"{image_id} {json.dumps(self.images[image_id])}\n")
        raise AssertionError(f"unexpected docker call {args}")


def _digest(name: str, salt: str = "") -> str:
    return "sha256:" + hashlib.sha256((name + salt).encode()).hexdigest()


def _freeze(tmp_path, docker, argv=()):
    compose = tmp_path / "compose.yaml"
    compose.write_text("services: {}\n", encoding="utf-8")
    out = tmp_path / "feed-pin.local.yaml"
    code = freeze_feed.main(list(argv), run=docker, out=out, compose=compose)
    pinned = ({n: s["image"].rsplit("@", 1)[1] for n, s in yaml.safe_load(out.read_text(encoding="utf-8"))
               ["services"].items()} if out.exists() else None)
    return code, pinned


def test_freeze_pins_the_images_the_running_feed_containers_use(tmp_path, capsys):
    running = {n: _digest(n) for n in FEED_IMAGES}
    docker = FeedDocker(tagged=running, running=running)
    code, pinned = _freeze(tmp_path, docker)
    assert code == 0 and pinned == running and set(pinned) == set(freeze_feed.FEED_IMAGES)
    compose_calls = [c for c in docker.calls if c[0] == "compose"]
    assert [c[-1] for c in compose_calls] == list(freeze_feed.FEED_IMAGES)
    assert all(c[2].endswith("compose.yaml") for c in compose_calls)
    assert "(running container)" in capsys.readouterr().out
    assert not [c for c in docker.calls if c[0] == "pull"]


def test_freeze_with_no_containers_pins_the_tagged_images(tmp_path, capsys):
    tagged = {n: _digest(n) for n in FEED_IMAGES}
    code, pinned = _freeze(tmp_path, FeedDocker(tagged=tagged))
    assert code == 0 and pinned == tagged
    assert capsys.readouterr().out.count("(tagged image (no container yet))") == len(FEED_IMAGES)


def test_freeze_pins_the_running_image_when_the_tag_has_moved_and_says_so(tmp_path, capsys):
    running = {n: _digest(n) for n in FEED_IMAGES}
    tagged = {**running, "dfn-cert-data": _digest("dfn-cert-data", "newer")}
    code, pinned = _freeze(tmp_path, FeedDocker(tagged=tagged, running=running))
    assert code == 0 and pinned == running
    lines = [ln for ln in capsys.readouterr().out.splitlines() if "NOTE" in ln]
    assert len(lines) == 1 and lines[0].strip().startswith("dfn-cert-data ")
    assert "the tagged image differs from the one the container runs; the running one is pinned" in lines[0]


def test_freeze_mixes_running_and_tagged_per_service(tmp_path):
    running = {n: _digest(n) for n in FEED_IMAGES if n != "gpg-data"}
    tagged = {n: _digest(n, "tag") for n in FEED_IMAGES}
    code, pinned = _freeze(tmp_path, FeedDocker(tagged=tagged, running=running))
    assert code == 0 and pinned == {**running, "gpg-data": tagged["gpg-data"]}


def test_freeze_with_pull_pins_the_current_upstream_images_and_says_up_recreates(tmp_path, capsys):
    running = {n: _digest(n) for n in FEED_IMAGES}
    upstream = {n: _digest(n, "new") for n in FEED_IMAGES}
    docker = FeedDocker(tagged=running, running=running, upstream=upstream)
    code, pinned = _freeze(tmp_path, docker, ["--pull"])
    assert code == 0 and pinned == upstream
    assert [c for c in docker.calls if c[0] == "pull"] == [["pull", freeze_feed.repo(n)] for n in freeze_feed.FEED_IMAGES]
    assert "recreates the feed containers and gvmd reloads the feed" in capsys.readouterr().out


def test_freeze_writes_nothing_when_an_image_is_missing_or_a_pull_fails(tmp_path, capsys):
    tagged = {n: _digest(n) for n in FEED_IMAGES if n != "gpg-data"}
    code, pinned = _freeze(tmp_path, FeedDocker(tagged=tagged))
    assert code == 1 and pinned is None and "gpg-data" in capsys.readouterr().out
    code, pinned = _freeze(tmp_path, FeedDocker(tagged=tagged, upstream={}), ["--pull"])
    assert code == 1 and pinned is None


def test_freeze_needs_the_compose_file(tmp_path, capsys):
    out = tmp_path / "feed-pin.local.yaml"
    assert freeze_feed.main([], run=FeedDocker(), out=out, compose=tmp_path / "missing.yaml") == 1
    assert not out.exists() and "fetch_compose.py" in capsys.readouterr().out


def test_the_repository_carries_no_feed_image_digests():
    assert not (GREENBONE / "feed-pin.yaml").exists()
    tracked = subprocess.run(["git", "ls-files", "lab", "docs", "README.md", "examples"], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout.split()
    for rel in tracked:
        text = (ROOT / rel).read_text(encoding="utf-8", errors="replace")
        for name in FEED_IMAGES:
            assert f"community/{name}@sha256:" not in text, rel


def test_the_local_feed_pin_is_git_ignored():
    lines = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "lab/greenbone/feed-pin.local.yaml" in lines
    assert freeze_feed.OUT == GREENBONE / "feed-pin.local.yaml"


def test_the_scanner_overlay_mounts_gvmds_socket_read_only_and_adds_no_network():
    data = _yaml("scanner-gvmd-socket.yaml")
    assert data["services"] == {"scanner": {"volumes": ["gvmd_socket:/run/gvmd:ro"]}}
    assert data["volumes"] == {"gvmd_socket": {"external": True,
                                               "name": "greenbone-community-edition_gvmd_socket_vol"}}


def test_the_fetched_compose_file_is_git_ignored():
    assert "lab/greenbone/compose.yaml" in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()


# --- the pinned compose download --------------------------------------------------------------

def test_fetch_writes_only_a_file_with_the_pinned_hash(tmp_path, monkeypatch):
    out = tmp_path / "compose.yaml"
    good = b"services: {}\n"
    monkeypatch.setattr(fetch_compose, "SHA256", hashlib.sha256(good).hexdigest())
    assert fetch_compose.main([], fetch=lambda: b"tampered\n", out=out) == 1 and not out.exists()
    assert fetch_compose.main([], fetch=lambda: good, out=out) == 0 and out.read_bytes() == good
    assert fetch_compose.main(["--check"], out=out) == 0
    out.write_bytes(b"edited\n")
    assert fetch_compose.main(["--check"], out=out) == 1


def test_fetch_pins_a_commit_not_a_branch():
    assert len(fetch_compose.COMMIT) == 40 and fetch_compose.COMMIT in fetch_compose.URL
    assert fetch_compose.URL.startswith("https://raw.githubusercontent.com/greenbone/docs/")
    assert len(fetch_compose.SHA256) == 64


# --- the OpenVAS lab engagement ---------------------------------------------------------------

def test_the_openvas_lab_engagement_scans_dvwa_only_with_openvas_enabled(monkeypatch, tmp_path):
    from make_lab_engagement import make_engagement
    from op06d.engagement import parse_engagement
    from op06d.targets import plan_targets

    template = yaml.safe_load((ROOT / "lab" / "engagement-openvas.yaml").read_text(encoding="utf-8"))
    assert template["scope"]["in_scope"] == ["dvwa.lab", "172.31.77.11"]
    assert {"172.31.77.10", "172.31.77.20", "172.31.77.30"} <= set(template["scope"]["out_of_scope"])
    assert template["tool_options"] == {"openvas": {"gmp_socket": "/run/gvmd/gvmd.sock", "credential": "openvas"}}
    assert template["tool_credentials"]["openvas"]["source"] == "file:/captures/gmp-password"
    password = tmp_path / "gmp-password"
    password.write_text("a-long-enough-lab-password\n", encoding="utf-8")
    password.chmod(0o600)
    template["tool_credentials"]["openvas"]["source"] = f"file:{password}"
    assert template["intensity"]["allow_uncapped"] == ["openvas"]  # OpenVAS has no packets-per-second cap
    data = make_engagement(template, datetime.now(timezone.utc), hours=4)
    eng = parse_engagement(yaml.safe_dump(data))
    assert eng.intensity.allow_uncapped == ["openvas"]
    plan = plan_targets(eng, preview=lambda t: ["172.31.77.11"])
    assert plan.plan_line() == "plan: 1 nmap + 1 httpx + 1 ffuf + 1 nuclei + 1 openvas"
    assert [a.tool for a in plan.actions] == ["nmap", "httpx", "ffuf", "nuclei", "openvas"]



# --- lab/steps/openvas_scope.py ---------------------------------------------------------------

def test_the_scope_step_refuses_every_out_of_scope_target_before_gvmd(tmp_path, monkeypatch):
    sys.path.insert(0, str(ROOT / "lab" / "steps"))
    import openvas_scope
    from make_lab_engagement import make_engagement
    from op06d.plugins import openvas

    monkeypatch.setattr(openvas.OpenvasHandle, "_gvm_connect", openvas.OpenvasHandle._gvm_connect)
    monkeypatch.setattr(openvas_scope.NoGmp, "opened", 0)
    monkeypatch.setattr(openvas_scope.Refuse, "asked", 0)
    password = tmp_path / "gmp-password"
    password.write_text("a-long-enough-lab-password\n", encoding="utf-8")
    password.chmod(0o600)
    template = yaml.safe_load((ROOT / "lab" / "engagement-openvas.yaml").read_text(encoding="utf-8"))
    template["tool_credentials"]["openvas"]["source"] = f"file:{password}"
    path = tmp_path / "engagement.yaml"
    path.write_text(yaml.safe_dump(make_engagement(template, datetime.now(timezone.utc), hours=4)), encoding="utf-8")
    facts = openvas_scope.check(str(path), str(tmp_path / "audit"))
    assert facts["ok"], facts
    assert [r["target"] for r in facts["targets"]] == list(openvas_scope.OUT_OF_SCOPE)
    assert all(r["stage"] == "scope" and not r["executed"] for r in facts["targets"])
    # DVWA is in scope: refused only because the engagement copy leaves out allow_uncapped
    assert facts["not_listed"]["target"] == "172.31.77.11" and not facts["not_listed"]["executed"]
    assert facts["not_listed"]["reason"] == ("deny: uncapped_not_authorized: openvas has no packets-per-second cap "
                                             "and the engagement does not list it in intensity.allow_uncapped")
    assert facts["gmp_sessions"] == 0 and facts["approvals_asked"] == 0 and facts["denied_at_gate"] == 5


def test_the_openvas_lab_secrets_and_output_are_git_ignored():
    ignored = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    for line in ("lab/captures/gmp-password", "lab/captures/engagement-openvas.now.yaml", "lab/captures/openvas/",
                 "lab/captures/openvas-scope/"):
        assert line in ignored


# --- lab/steps/openvas_ready.py ---------------------------------------------------------------

def _ready_engagement(tmp_path):
    from make_lab_engagement import make_engagement

    password = tmp_path / "gmp-password"
    import fake_gmp
    password.write_text(fake_gmp.SECRET + "\n", encoding="utf-8")
    password.chmod(0o600)
    template = yaml.safe_load((ROOT / "lab" / "engagement-openvas.yaml").read_text(encoding="utf-8"))
    template["tool_credentials"]["openvas"]["source"] = f"file:{password}"
    path = tmp_path / "engagement.yaml"
    path.write_text(yaml.safe_dump(make_engagement(template, datetime.now(timezone.utc), hours=4)), encoding="utf-8")
    return path


def test_the_ready_step_says_ready_and_creates_nothing(tmp_path, monkeypatch, capsys):
    sys.path.insert(0, str(ROOT / "lab" / "steps"))
    import fake_gmp
    import openvas_ready
    from op06d.plugins import openvas

    gvmd = fake_gmp.FakeGvmd()
    monkeypatch.setattr(openvas.OpenvasHandle, "_gvm_connect", staticmethod(gvmd.connect))
    assert openvas_ready.main(["--engagement", str(_ready_engagement(tmp_path))]) == 0
    out = capsys.readouterr().out
    assert "READY - OpenVAS can scan" in out and "feeds: NVT 202612130605" in out
    assert not [n for n in gvmd.names() if n.startswith(("create_", "start_", "modify_", "delete_"))]
    assert fake_gmp.SECRET not in out


def test_the_ready_step_waits_while_a_feed_loads(tmp_path, monkeypatch, capsys):
    sys.path.insert(0, str(ROOT / "lab" / "steps"))
    import fake_gmp
    import openvas_ready
    from op06d.plugins import openvas

    gvmd = fake_gmp.FakeGvmd(syncing="NVT")
    monkeypatch.setattr(openvas.OpenvasHandle, "_gvm_connect", staticmethod(gvmd.connect))
    t = [0.0]

    def sleep(s):
        t[0] += s
        gvmd.syncing = None  # the load finishes

    code = openvas_ready.main(["--engagement", str(_ready_engagement(tmp_path)), "--wait", "300"],
                              sleep=sleep, clock=lambda: t[0])
    out = capsys.readouterr().out
    assert code == 0 and "NOT READY - OpenVAS not ready: the NVT feed is still loading" in out
    assert out.rstrip().endswith("READY - OpenVAS can scan")
    gvmd.syncing = "SCAP"
    assert openvas_ready.main(["--engagement", str(_ready_engagement(tmp_path))]) == 2
