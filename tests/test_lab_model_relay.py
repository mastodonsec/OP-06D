# SPDX-License-Identifier: AGPL-3.0-or-later
"""Docker-free checks of the opt-in model-relay overlays and their launcher
(lab/model_relay.py): overlay structure and the one-upstream rule, the
engagement-policy refusal, drift guards against the base lab, and a scan of
lab/ for API-key material. The live overlay is exercised by
tests/integration/test_lab_relay_planner_run.py (-m lab).
"""

from __future__ import annotations

import os
import pathlib
import re
import stat
import subprocess
import sys
import tomllib

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
LAB = ROOT / "lab"
sys.path.insert(0, str(LAB))

import model_relay as relay  # noqa: E402

MODES = ("local", "anthropic")
FAKE_KEY = "sk-ant-" + "api03-" + "R" * 48  # built in pieces: never a key-shaped literal in the tree


def _yaml(path: pathlib.Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _overlay(mode: str) -> dict:
    return _yaml(LAB / f"model-relay.{mode}.yml")


# --- the base lab is untouched ------------------------------------------------------

def test_base_compose_has_no_relay_and_scanner_stays_on_labnet_only():
    base = _yaml(LAB / "docker-compose.yml")
    assert set(base["services"]) == {"juice-shop", "dvwa", "redirect", "vhost", "vampi", "mutillidae",
                                     "mutillidae-db", "scanner"}
    assert set(base["networks"]) == {"labnet"} and base["networks"]["labnet"]["internal"] is True
    for svc in base["services"].values():
        assert set(svc["networks"]) == {"labnet"}
        assert "extra_hosts" not in svc and "ports" not in svc


def test_dvwa_clears_the_stale_apache_pid_file_and_execs_the_images_entrypoint():
    dvwa = _yaml(LAB / "docker-compose.yml")["services"]["dvwa"]
    assert dvwa["entrypoint"] == ["/bin/bash", "-c", "rm -f /var/run/apache2/apache2.pid && exec /main.sh"]
    assert "command" not in dvwa
    assert dvwa["image"].startswith("vulnerables/web-dvwa@sha256:") and dvwa["platform"] == "linux/amd64"
    assert "ports" not in dvwa and list(dvwa["networks"]) == ["labnet"]
    for mode in MODES:
        assert "dvwa" not in (_overlay(mode).get("services") or {}), f"model-relay.{mode}.yml overrides dvwa"


def test_base_isolation_script_still_requires_exactly_one_interface():
    text = (LAB / "check_isolation.sh").read_text(encoding="utf-8")
    assert 'if [ "$iface_count" -eq 1 ]' in text and "relay" not in text.lower()


# --- overlay structure -----------------------------------------------------------------

@pytest.mark.parametrize("mode", MODES)
def test_overlay_networks_and_membership(mode):
    o = _overlay(mode)
    assert o["name"] == "rc-lab"
    assert set(o["services"]) == {"scanner", "model-relay"}  # targets are not in the overlay
    nets = o["networks"]
    assert nets["relaynet"]["internal"] is True
    assert nets["relaynet"]["ipam"]["config"] == [{"subnet": "172.31.78.0/24"}]
    assert nets["relay_egress"]["internal"] is False
    assert set(o["services"]["scanner"]["networks"]) == {"relaynet"}
    assert set(o["services"]["model-relay"]["networks"]) == {"relaynet", "relay_egress"}
    on_egress = [s for s, v in o["services"].items() if "relay_egress" in v.get("networks", {})]
    assert on_egress == ["model-relay"]


@pytest.mark.parametrize("mode", MODES)
def test_overlay_relay_is_locked_down_and_has_one_upstream(mode):
    r = _overlay(mode)["services"]["model-relay"]
    assert r["command"] == [mode]
    assert r["cap_drop"] == ["ALL"]
    assert set(r["cap_add"]) == {c.removeprefix("CAP_") for c in relay.RELAY_ALLOWED_CAPS}
    assert r["security_opt"] == ["no-new-privileges:true"] and r["read_only"] is True
    assert r["networks"]["relaynet"]["ipv4_address"] == relay.RELAY_IP
    assert r["environment"] == {"RELAY_NET": "172.31.78.0/24", "RELAY_BIND": relay.RELAY_IP}
    assert r.get("extra_hosts", []) == relay.EXPECTED_RELAY_EXTRA_HOSTS[mode]
    for key in ("ports", "privileged", "network_mode", "volumes", "env_file"):
        assert key not in r, key


@pytest.mark.parametrize("mode", MODES)
def test_overlay_scanner_gets_no_secret_and_only_the_expected_name_override(mode):
    s = _overlay(mode)["services"]["scanner"]
    assert "environment" not in s and "env_file" not in s and "ports" not in s
    expected = [h.replace(":", ":", 1) for h in relay.EXPECTED_EXTRA_HOSTS[mode]]
    assert s.get("extra_hosts", []) == expected
    assert s["networks"]["relaynet"]["ipv4_address"] == "172.31.78.20"


def test_both_overlays_use_the_same_relay_identity_so_combining_them_cannot_add_a_second_upstream():
    a, b = (_overlay(m)["services"]["model-relay"] for m in MODES)
    assert a["image"] == b["image"] and a["networks"] == b["networks"] and a["environment"] == b["environment"]


def test_relay_entrypoint_takes_exactly_one_mode_and_pins_each_upstream():
    text = (LAB / "relay" / "relay-entrypoint.sh").read_text(encoding="utf-8")
    assert '[ "$#" -eq 1 ] || die' in text
    assert 'local)     UP_HOST="host.docker.internal"; UP_PORT=11434' in text
    assert 'anthropic) UP_HOST="api.anthropic.com";    UP_PORT=443' in text
    assert "req.ssl_sni -m str api.anthropic.com" in text and "tcp-request content reject" in text
    assert text.index("iptables -P OUTPUT DROP") < text.index("exec setpriv")
    assert "--bounding-set=-all" in text and "--no-new-privs" in text and "--reuid=relay" in text
    assert "ssl" not in text.split("exec setpriv")[1].replace("ssl_sni", "")  # no TLS termination options


def test_relay_image_is_pinned_by_digest():
    text = (LAB / "relay" / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(r"^FROM alpine:[0-9.]+@sha256:[0-9a-f]{64}$", text, re.M)


# --- drift guards ------------------------------------------------------------------------

def _blocked_lines(path: pathlib.Path) -> list[str]:
    return [line.strip() for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip().startswith("expect_blocked ")]


def test_relay_isolation_check_keeps_every_base_egress_attempt():
    base = _blocked_lines(LAB / "check_isolation.sh")
    relay_check = set(_blocked_lines(LAB / "check_relay_isolation.sh"))
    assert len(base) == 30
    assert [b for b in base if b not in relay_check] == []


def test_hosted_engagement_template_differs_from_the_juice_shop_one_only_by_its_id_and_the_planner_block():
    base = _yaml(LAB / "engagement-juice-shop.yaml")
    hosted = _yaml(LAB / "engagement-llm-hosted.yaml")
    assert hosted.pop("planner") == {"allowed_providers": ["local", "anthropic"]}
    assert hosted.pop("engagement") != base.pop("engagement")
    assert hosted == base
    assert "planner" not in base


@pytest.mark.parametrize("mode", MODES)
def test_overlay_scanner_is_the_base_lab_scanner_image(mode):
    # The OP-06D image already has the anthropic SDK, so no overlay-only image.
    base = _yaml(LAB / "docker-compose.yml")["services"]["scanner"]
    s = _overlay(mode)["services"]["scanner"]
    assert s["image"] == base["image"]
    assert "build" not in s and "platform" not in s


# --- launcher policy ---------------------------------------------------------------------

class NoDocker:
    def __init__(self):
        self.calls: list[list[str]] = []

    def __call__(self, argv, timeout):
        self.calls.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, "", "")


def test_anthropic_without_an_explicit_engagement_is_refused_before_docker():
    d = NoDocker()
    with pytest.raises(relay.PolicyRefused, match="explicitly allows"):
        relay.up("anthropic", None, run=d)
    assert d.calls == []


def test_anthropic_with_the_default_lab_engagement_is_refused_before_docker():
    d = NoDocker()
    with pytest.raises(relay.PolicyRefused, match="does not allow the 'anthropic' provider"):
        relay.up("anthropic", "lab/engagement.yaml", run=d)
    assert d.calls == []


def test_anthropic_with_the_hosted_template_is_allowed_and_uses_only_its_overlay():
    d = NoDocker()
    path = relay.up("anthropic", "lab/engagement-llm-hosted.yaml", run=d, environ={relay.KEY_ENV: FAKE_KEY})
    assert path.name == "engagement-llm-hosted.yaml"
    up_call = next(c for c in d.calls if "up" in c)
    assert up_call[-3:] == ["up", "-d", "--remove-orphans"]
    files = [up_call[i + 1] for i, a in enumerate(up_call) if a == "-f"]
    assert [pathlib.Path(f).name for f in files] == ["docker-compose.yml", "model-relay.anthropic.yml"]


def test_local_uses_the_juice_shop_engagement_by_default():
    d = NoDocker()
    assert relay.up("local", None, run=d).name == "engagement-juice-shop.yaml"


def test_engagement_outside_lab_is_refused(tmp_path):
    other = tmp_path / "e.yaml"
    other.write_text((LAB / "engagement-llm-hosted.yaml").read_text(encoding="utf-8"), encoding="utf-8")
    with pytest.raises(relay.RelayError, match="under lab/"):
        relay.check_policy("anthropic", other)


class LabRunning(NoDocker):
    """Docker reports ``services`` of the lab's compose project as running."""

    def __init__(self, services, relay_cmd=("local",), ps_code=0):
        super().__init__()
        self.services, self.relay_cmd, self.ps_code = list(services), list(relay_cmd), ps_code

    def __call__(self, argv, timeout):
        self.calls.append(list(argv))
        if argv[:2] == ["docker", "ps"]:
            out = "".join(f"{s}\n" for s in self.services)
            return subprocess.CompletedProcess(argv, self.ps_code, out, "" if self.ps_code == 0 else "daemon down")
        if argv[-3:] == ["ps", "-q", "model-relay"]:
            return subprocess.CompletedProcess(argv, 0, "abc123\n" if "model-relay" in self.services else "", "")
        if argv[:3] == ["docker", "container", "inspect"]:
            return subprocess.CompletedProcess(
                argv, 0, json.dumps([{"State": {"Running": True}, "Config": {"Cmd": self.relay_cmd}}]), "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    def started(self) -> bool:
        return any(c[-3:] == ["up", "-d", "--remove-orphans"] for c in self.calls)


BASE_LAB = ["dvwa", "juice-shop", "redirect", "scanner", "vampi", "vhost"]


def test_up_refuses_while_the_base_lab_is_running():
    d = LabRunning(BASE_LAB)
    with pytest.raises(relay.RelayError) as exc:
        relay.up("local", None, run=d)
    assert str(exc.value) == (
        "the base lab is already running (dvwa, juice-shop, redirect, scanner, vampi, vhost). The relay starts its own "
        "copy of the lab: tear the base lab down first with "
        "`docker compose -f lab/docker-compose.yml --profile mutillidae down`, then run `up` again"
    )
    assert not d.started()
    ps = next(c for c in d.calls if c[:2] == ["docker", "ps"])
    assert "label=com.docker.compose.project=rc-lab" in ps


@pytest.mark.parametrize("running_mode", MODES)
@pytest.mark.parametrize("mode", MODES)
def test_up_refuses_while_a_relay_stack_is_running(mode, running_mode):
    d = LabRunning([*BASE_LAB, "model-relay"], relay_cmd=[running_mode])
    env = {relay.KEY_ENV: FAKE_KEY}
    engagement = "lab/engagement-llm-hosted.yaml" if mode == "anthropic" else None
    with pytest.raises(relay.RelayError) as exc:
        relay.up(mode, engagement, run=d, environ=env)
    assert str(exc.value) == (
        f"the {running_mode} relay stack is already running. Tear it down first with "
        "`uv run python lab/model_relay.py down`, then run `up` again"
    )
    assert not d.started()


@pytest.mark.parametrize("cmd, wording", [
    (["anthropic"], "the anthropic relay stack is already running"),
    (["local"], "the local relay stack is already running"),
    ([], "the relay stack is already running"),
])
def test_the_relay_refusal_names_the_running_mode(cmd, wording):
    d = LabRunning([*BASE_LAB, "model-relay"], relay_cmd=cmd)
    with pytest.raises(relay.RelayError) as exc:
        relay.up("local", None, run=d)
    assert str(exc.value).startswith(wording + ". Tear it down first")


def test_up_proceeds_when_nothing_of_the_lab_is_running():
    d = LabRunning([])
    relay.up("local", None, run=d)
    assert d.started()


def test_up_refuses_when_docker_cannot_say_what_is_running():
    d = LabRunning([], ps_code=1)
    with pytest.raises(relay.RelayError, match="could not list the running lab containers"):
        relay.up("local", None, run=d)
    assert not d.started()


def test_cli_up_over_a_running_lab_is_refused_with_exit_2_and_starts_nothing(monkeypatch, capsys):
    d = LabRunning(BASE_LAB)
    real_up = relay.up
    monkeypatch.setattr(relay, "up", lambda mode, engagement: real_up(mode, engagement, run=d))
    assert relay.main(["up", "local"]) == 2
    err = capsys.readouterr().err
    assert err.startswith("refused: the base lab is already running")
    assert "docker compose -f lab/docker-compose.yml --profile mutillidae down" in err
    assert not d.started()


@pytest.mark.parametrize("mode", MODES)
def test_down_check_and_status_work_over_a_running_stack_as_before(mode):
    topo = _topology(mode)
    d = FakeDocker(topo)
    assert relay.check(mode, run=d).exit_code == 0
    relay.down(d)
    assert relay.running_relay_mode(d) is not None
    assert not any(c[:2] == ["docker", "ps"] for c in d.calls)
    assert any(c[-4:] == ["--profile", "mutillidae", "down", "--remove-orphans"] for c in d.calls)


# --- up waits for the lab targets ----------------------------------------------------------

class SlowTargets(NoDocker):
    """Each target's probe fails ``not_ready[svc]`` times, then succeeds."""

    def __init__(self, not_ready: dict[str, int], running: bool = True):
        super().__init__()
        self.not_ready, self.running, self.slept = dict(not_ready), running, []

    def __call__(self, argv, timeout):
        self.calls.append(list(argv))
        if "curl" in argv:
            svc = next(s for s, url in relay.TARGET_READY.items() if url == argv[-1])
            if self.not_ready.get(svc, 0) > 0:
                self.not_ready[svc] -= 1
                return subprocess.CompletedProcess(argv, 7, "", "curl: (7) Failed to connect")
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[-3:-1] == ["ps", "-q"]:
            return subprocess.CompletedProcess(argv, 0, f"id-{argv[-1]}\n", "")
        if argv[:3] == ["docker", "container", "inspect"]:
            state = ('{"Running": true, "Status": "running", "ExitCode": 0}' if self.running
                     else '{"Running": false, "Status": "exited", "ExitCode": 137}')
            return subprocess.CompletedProcess(argv, 0, f'[{{"State": {state}}}]', "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    def probes(self) -> list[str]:
        return [c[-1] for c in self.calls if "curl" in c]


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


def test_wait_probes_each_target_from_the_scanner_until_it_answers():
    d, clock = SlowTargets({"juice-shop": 3}), FakeClock()
    relay.wait_for_targets("local", d, timeout=60, interval=2, clock=clock, sleep=clock.sleep)
    juice, dvwa, vampi = (relay.TARGET_READY[s] for s in ("juice-shop", "dvwa", "vampi"))
    assert d.probes() == [juice, dvwa, vampi, juice, juice, juice]  # a ready target is not probed again
    assert clock.now == 6
    probe = next(c for c in d.calls if "curl" in c)
    assert probe[probe.index("exec"):probe.index("curl")] == ["exec", "-T", "scanner"]


def test_wait_fails_clearly_when_a_target_never_answers():
    d, clock = SlowTargets({"juice-shop": 10**6}), FakeClock()
    with pytest.raises(relay.NotReady) as exc:
        relay.wait_for_targets("local", d, timeout=30, interval=5, clock=clock, sleep=clock.sleep)
    msg = str(exc.value)
    assert "not ready after 30s" in msg and "juice-shop" in msg and "Failed to connect" in msg
    assert "dvwa" not in msg.split("left up")[0]  # only the target that is still down is named
    assert "model_relay.py down" in msg
    assert clock.now == 30


def test_wait_fails_at_once_when_a_target_container_has_exited():
    d, clock = SlowTargets({"dvwa": 10**6}, running=False), FakeClock()
    with pytest.raises(relay.NotReady, match=r"dvwa is not running \(status: exited, exit code: 137\)"):
        relay.wait_for_targets("local", d, timeout=30, interval=5, clock=clock, sleep=clock.sleep)
    assert clock.now == 0


def test_a_hung_probe_counts_as_not_ready():
    class Hung(SlowTargets):
        def __call__(self, argv, timeout):
            if "curl" in argv:
                self.calls.append(list(argv))
                raise subprocess.TimeoutExpired(argv, timeout)
            return super().__call__(argv, timeout)

    clock = FakeClock()
    with pytest.raises(relay.NotReady, match="the probe timed out"):
        relay.wait_for_targets("local", Hung({}), timeout=4, interval=2, clock=clock, sleep=clock.sleep)


def test_up_waits_for_the_targets_after_compose_up_and_fails_when_they_never_come(monkeypatch):
    d = NoDocker()
    relay.up("local", None, run=d)
    verbs = ["up" if "up" in c else "probe" for c in d.calls if "up" in c or "curl" in c]
    assert verbs == ["up", "probe", "probe", "probe"]

    monkeypatch.setattr(relay, "wait_for_targets",
                        lambda mode, run: (_ for _ in ()).throw(relay.NotReady("lab target(s) not ready")))
    with pytest.raises(relay.NotReady):
        relay.up("local", None, run=NoDocker())


def test_cli_up_reports_a_target_that_never_came_up_as_a_failure(monkeypatch, capsys):
    def never(mode, engagement):
        raise relay.NotReady("lab target(s) not ready after 180s")

    monkeypatch.setattr(relay, "up", never)
    assert relay.main(["up", "local"]) == 1
    assert "failed: lab target(s) not ready after 180s" in capsys.readouterr().err


def test_unknown_mode_is_refused():
    with pytest.raises(relay.RelayError):
        relay.compose_argv("openai")


def test_acceptance_command_points_local_at_the_relay_and_never_carries_the_key():
    local = relay.op06d_run_argv("local", "/x/e.yaml", "/x/run", model=None, limits=relay.ACCEPTANCE_LIMITS)
    assert local[local.index("--llm-endpoint") + 1] == f"http://{relay.RELAY_IP}:11434"
    assert local[local.index("--llm-allow-private") + 1] == relay.RELAY_IP
    for name, format in (("relay-ollama", "ollama"), ("relay-openai", "openai")):
        profile = relay.lab_profile("local", name)
        assert (profile.provider, profile.format, profile.endpoint) == ("local", format, f"{relay.RELAY_IP}:11434")
        argv = relay.op06d_run_argv("local", "/x/e.yaml", "/x/run", model="m", limits=relay.ACCEPTANCE_LIMITS,
                                    profile=name)
        i = argv.index("--model-profiles")
        assert argv[i:i + 4] == ["--model-profiles", "/lab/model-profiles.yaml", "--planner-profile", name]
        assert not {"--llm-provider", "--llm-endpoint", "--model"} & set(argv)
    with pytest.raises(relay.PolicyRefused, match="goes to local"):
        relay.lab_profile("anthropic", "relay-ollama")
    hosted = relay.op06d_run_argv("anthropic", "/x/e.yaml", "/x/run", model="m", limits=relay.ACCEPTANCE_LIMITS)
    assert "--llm-endpoint" not in hosted and "--llm-allow-private" not in hosted
    assert "--non-interactive" in hosted and "--run-now" in hosted and hosted[hosted.index("--planner") + 1] == "llm"


def test_anthropic_acceptance_without_key_is_refused_before_docker():
    d = NoDocker()
    with pytest.raises(relay.RelayError, match="ANTHROPIC_API_KEY"):
        relay.run_acceptance("anthropic", "lab/engagement-llm-hosted.yaml", run=d, environ={})
    assert d.calls == []


BAD_KEYS = ["", "x", "sk-ant-" + "short", "plain-" + "a" * 60, FAKE_KEY + "\n"]


# Key-free ids: pytest would otherwise print the fake keys in its output.
BAD_KEY_IDS = ["empty", "one-char", "too-short", "wrong-prefix", "trailing-newline"]


@pytest.mark.parametrize("bad", BAD_KEYS, ids=BAD_KEY_IDS)
def test_an_implausible_key_is_refused_by_up_and_run_before_docker(bad):
    env = {relay.KEY_ENV: bad}
    for call in (
        lambda d: relay.up("anthropic", "lab/engagement-llm-hosted.yaml", run=d, environ=env),
        lambda d: relay.run_acceptance("anthropic", "lab/engagement-llm-hosted.yaml", run=d, environ=env),
    ):
        d = NoDocker()
        with pytest.raises(relay.RelayError, match="ANTHROPIC_API_KEY") as exc:
            call(d)
        assert d.calls == []
        assert len(bad) < 2 or bad.strip() not in str(exc.value)


def test_the_key_is_not_needed_for_a_local_stack():
    relay.up("local", None, run=NoDocker(), environ={})


def test_cli_reports_an_implausible_key_with_its_length(monkeypatch, capsys):
    monkeypatch.setenv(relay.KEY_ENV, "x")
    monkeypatch.setattr(relay, "default_runner", NoDocker())
    assert relay.main(["up", "anthropic", "--engagement", "lab/engagement-llm-hosted.yaml"]) == 2
    err = capsys.readouterr().err
    assert "does not look like an Anthropic API key" in err and "1 character(s) long" in err


# --- the leak scan refuses a secret too short to search for ---------------------------------------

@pytest.mark.parametrize("secret", ["", "v", "x" * (relay.LEAK_SCAN_MIN_SECRET_CHARS - 1)])
def test_leak_scan_refuses_a_too_short_secret_instead_of_passing_or_failing(tmp_path, secret):
    (tmp_path / "run").mkdir()
    (tmp_path / "run" / "report.html").write_text("<h2>Planner</h2> every vowel is in here", encoding="utf-8")
    with pytest.raises(relay.RelayError, match="refusing to scan") as exc:
        relay.verify_run("anthropic", tmp_path / "run", tmp_path / "run" / "report.html", secret=secret)
    assert f"{len(secret)} character(s) long" in str(exc.value) and "NOT verified" in str(exc.value)


def test_leak_scan_still_runs_without_a_secret_or_with_a_real_one(tmp_path):
    for secret in (None, FAKE_KEY):
        assert relay.verify_run("local", tmp_path / "run", None, secret=secret) == [
            f"no HTML report was produced under {tmp_path / 'run'}"]


# --- the acceptance check reads a store the scanner wrote ------------------------------------

def _tree(directory: pathlib.Path) -> dict[str, bytes]:
    return {str(p.relative_to(directory)): p.read_bytes() for p in sorted(directory.rglob("*")) if p.is_file()}


def test_verify_run_accepts_a_run_whose_store_it_cannot_write(tmp_path):
    from test_llm_planner_run import DONE, _run, act

    (tmp_path / "w").mkdir()
    summary, _, _ = _run(tmp_path / "w", [act(profile="service"), DONE])
    run_dir = summary.evidence_db_path.parent
    db = summary.evidence_db_path
    before = _tree(run_dir)
    os.chmod(db, stat.S_IREAD)
    posix = os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() != 0
    if posix:  # Windows cannot make a directory unwritable with chmod; root ignores it
        os.chmod(run_dir, 0o555)
    try:
        assert relay.verify_run("local", run_dir, summary.report_html_path, secret=None) == []
    finally:
        if posix:
            os.chmod(run_dir, 0o755)
        os.chmod(db, stat.S_IREAD | stat.S_IWRITE)
    assert _tree(run_dir) == before


# --- captured subprocess output is decoded as UTF-8 ----------------------------------------------

def test_default_runner_survives_bytes_that_are_not_cp1252():
    # 0x81, 0x8d, 0x8f, 0x90 and 0x9d are undefined in cp1252: decoding docker's
    # UTF-8 build output with the Windows default raised UnicodeDecodeError.
    code = ("import sys; sys.stdout.buffer.write(b'\\x81\\x8d\\x8f\\x90\\x9d caf\\xc3\\xa9 \\xe2\\x9c\\x94'); "
            "sys.stderr.buffer.write(b'\\xe2\\x94\\x81\\xe2\\x94\\x81 \\xff'); sys.exit(3)")
    cp = relay.default_runner([sys.executable, "-c", code], 60)
    assert cp.returncode == 3
    assert "café ✔" in cp.stdout and "�" in cp.stdout
    assert cp.stderr.startswith("━━") and cp.stderr.endswith("�")


def test_every_text_mode_subprocess_call_in_the_lab_and_its_integration_tests_decodes_utf8():
    import ast

    seen = 0
    integration = ROOT / "tests" / "integration"
    assert len(list(integration.glob("test_lab_*.py"))) >= 5
    for path in sorted([*LAB.glob("*.py"), *integration.glob("*.py")]):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess"
                    and node.func.attr in ("run", "Popen", "check_output", "check_call")):
                continue
            kw = {k.arg: k.value for k in node.keywords}
            text_mode = any(isinstance(kw.get(n), ast.Constant) and kw[n].value is True
                            for n in ("text", "universal_newlines"))
            if not text_mode:
                continue
            seen += 1
            where = f"{path.name}:{node.lineno}"
            assert isinstance(kw.get("encoding"), ast.Constant) and kw["encoding"].value == "utf-8", where
            assert isinstance(kw.get("errors"), ast.Constant) and kw["errors"].value == "replace", where
    # model_relay.default_runner, both branches of validation_harness._run, and the
    # compose runners of the four older integration tests (the repeatability test has two calls)
    assert seen >= 8


# --- no key material in lab/ -----------------------------------------------------------------

KEY_PATTERNS = [
    re.compile(rb"sk-ant-[A-Za-z0-9_\-]{8,}"),
    re.compile(rb"(?i)anthropic_api_key\s*[:=]\s*[\"']?[A-Za-z0-9_\-]{16,}"),
    re.compile(rb"(?i)x-api-key\s*[:=]\s*[\"']?[A-Za-z0-9_\-]{16,}"),
    re.compile(rb"(?i)(?:api[_-]?key|secret|token)\s*[:=]\s*[\"'][A-Za-z0-9_\-]{20,}[\"']"),
]


def test_no_api_key_material_anywhere_under_lab():
    hits = []
    for path in sorted(LAB.rglob("*")):
        if not path.is_file() or "__pycache__" in path.parts:
            continue
        if path.name == ".env" or path.name.startswith(".env."):
            hits.append(f"{path.relative_to(ROOT)}: env file")
            continue
        data = path.read_bytes()
        for rx in KEY_PATTERNS:
            m = rx.search(data)
            if m:
                hits.append(f"{path.relative_to(ROOT)}: {m.group(0)[:24]!r}...")
    assert hits == []


def test_no_test_id_carries_key_material():
    """The suite's fake keys are built in pieces so the tree never holds a
    key-shaped literal; a parametrized test id would reassemble one in
    pytest's output (a CI log, or the lab harness's Step 6 evidence under
    lab/captures/), which the scan above would then flag. Every test id,
    lab-gated ones included, must stay key-free."""
    cp = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider",
                         "-m", "lab or not lab", str(ROOT / "tests")],
                        cwd=ROOT, capture_output=True, timeout=300)
    assert cp.returncode == 0, cp.stdout[-2000:] + cp.stderr[-2000:]
    ids = cp.stdout.splitlines()
    assert len(ids) > 1000  # the whole suite was collected
    hits = sorted({line.split(b"[")[0].decode() for line in ids for rx in KEY_PATTERNS if rx.search(line)})
    assert hits == [], "give these parametrizations key-free ids="  # names only: never echo the id


def test_the_key_scan_is_not_vacuous(tmp_path):
    sample = b"ANTHROPIC_API_KEY=" + b"sk-ant-" + b"api03-" + b"x" * 30
    assert any(rx.search(sample) for rx in KEY_PATTERNS)
    benign = (b"environment: [ANTHROPIC_API_KEY]\n-e ANTHROPIC_API_KEY scanner\n"
              b"$env:ANTHROPIC_API_KEY = Read-Host -MaskInput")
    assert not any(rx.search(benign) for rx in KEY_PATTERNS)
    assert any(rx.search(b"ANTHROPIC_API_KEY=abcdefghijklmnop1234") for rx in KEY_PATTERNS)


# --- launcher host-side checks against fake `docker inspect` output -----------------------

import copy  # noqa: E402
import json  # noqa: E402

INHIBIT = "com.docker.network.bridge.inhibit_ipv4"
NAMES = {"juice-shop": "rc-lab-juice-shop-1", "dvwa": "rc-lab-dvwa-1", "redirect": "rc-lab-redirect-1",
         "vhost": "rc-lab-vhost-1", "vampi": "rc-lab-vampi-1",
         "mutillidae": "rc-lab-mutillidae-1", "mutillidae-db": "rc-lab-mutillidae-db-1",
         "scanner": "rc-lab-scanner-1", "model-relay": "rc-lab-model-relay-1"}


def _topology(mode: str, mutillidae: bool = False) -> dict:
    lab, rel, egr = relay.NET_LAB, relay.NET_RELAY, relay.NET_EGRESS

    def container(svc, nets, **extra):
        info = {
            "Name": "/" + NAMES[svc],
            "State": {"Running": True},
            "Config": {"Cmd": extra.pop("cmd", None), "Env": extra.pop("env", ["PATH=/usr/bin"])},
            "HostConfig": {"NetworkMode": "rc-lab_default", "Privileged": False,
                           "CapAdd": extra.pop("caps", None), "ExtraHosts": extra.pop("extra_hosts", None)},
            "NetworkSettings": {"Ports": {}, "Networks": {n: {"IPAddress": ip} for n, ip in nets.items()}},
        }
        return info

    containers = {
        "juice-shop": container("juice-shop", {lab: "172.31.77.10"}),
        "dvwa": container("dvwa", {lab: "172.31.77.11"}),
        "redirect": container("redirect", {lab: "172.31.77.12"}),
        "vhost": container("vhost", {lab: "172.31.77.13"}),
        "vampi": container("vampi", {lab: "172.31.77.14"}),
        "scanner": container("scanner", {lab: "172.31.77.20", rel: "172.31.78.20"}, cmd=["sleep", "infinity"],
                             extra_hosts=list(relay.EXPECTED_EXTRA_HOSTS[mode]) or None),
        "model-relay": container("model-relay", {rel: "172.31.78.2", egr: "172.18.0.2"}, cmd=[mode],
                                 caps=["CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_SETUID", "CAP_SETGID", "CAP_SETPCAP"],
                                 extra_hosts=list(relay.EXPECTED_RELAY_EXTRA_HOSTS[mode]) or None),
    }
    networks = {
        lab: {"Internal": True, "Options": {INHIBIT: "true"}, "Containers": {f"id-{s}": {"Name": NAMES[s]} for s in ("juice-shop", "dvwa", "redirect", "vhost", "vampi", "scanner")}},
        rel: {"Internal": True, "Options": {INHIBIT: "true"}, "Containers": {f"id-{s}": {"Name": NAMES[s]} for s in ("scanner", "model-relay")}},
        egr: {"Internal": False, "Containers": {"id-model-relay": {"Name": NAMES["model-relay"]}}},
    }
    if mutillidae:
        for svc, ip in (("mutillidae", "172.31.77.15"), ("mutillidae-db", "172.31.77.16")):
            containers[svc] = container(svc, {lab: ip})
            networks[lab]["Containers"][f"id-{svc}"] = {"Name": NAMES[svc]}
    return {"containers": containers, "networks": networks}


class FakeDocker:
    def __init__(self, topo: dict, exec_codes: dict[str, int] | None = None):
        self.topo = topo
        self.exec_codes = exec_codes or {}
        self.calls: list[list[str]] = []

    def __call__(self, argv, timeout):
        argv = list(argv)
        self.calls.append(argv)
        cp = lambda code, out="": subprocess.CompletedProcess(argv, code, out, "")  # noqa: E731
        if argv[:3] == ["docker", "network", "inspect"]:
            net = self.topo["networks"].get(argv[3])
            return cp(0, json.dumps([net])) if net else cp(1)
        if argv[:3] == ["docker", "container", "inspect"]:
            svc = argv[3].removeprefix("cid-")
            info = self.topo["containers"].get(svc)
            return cp(0, json.dumps([info])) if info else cp(1)
        if "ps" in argv and "-q" in argv:
            svc = argv[-1]
            return cp(0, f"cid-{svc}\n" if svc in self.topo["containers"] else "")
        if "exec" in argv:
            joined = " ".join(argv)
            for key, code in self.exec_codes.items():
                if key in joined:
                    return cp(code, f"{key} output")
            if " dvwa " in f" {joined} ":
                return cp(1)  # the target cannot reach the relay network
            return cp(0, "RESULT: PASS")
        return cp(0)


@pytest.mark.parametrize("mode", MODES)
def test_check_passes_on_the_expected_topology(mode):
    report = relay.check(mode, run=FakeDocker(_topology(mode)))
    assert report.exit_code == 0, "\n".join(report.lines)
    joined = "\n".join(report.lines)
    assert "scanner-side isolation" in joined and "relay-side egress" in joined
    assert "target dvwa cannot reach the relay network" in joined


@pytest.mark.parametrize("mode", MODES)
def test_check_passes_with_mutillidae_running(mode):
    report = relay.check(mode, run=FakeDocker(_topology(mode, mutillidae=True)))
    assert report.exit_code == 0, "\n".join(report.lines)


def test_check_holds_a_running_mutillidae_to_the_same_rules():
    topo = _topology("local", mutillidae=True)
    topo["containers"]["mutillidae"]["NetworkSettings"]["Networks"][relay.NET_RELAY] = {"IPAddress": "172.31.78.15"}
    topo["networks"][relay.NET_RELAY]["Containers"]["id-mutillidae"] = {"Name": NAMES["mutillidae"]}
    report = relay.check("local", run=FakeDocker(topo))
    assert report.exit_code == 1
    assert any("mutillidae is attached to" in line for line in report.lines)


@pytest.mark.parametrize("mutillidae", [False, True])
def test_check_fails_on_an_unknown_container(mutillidae):
    topo = _topology("local", mutillidae=mutillidae)
    topo["networks"][relay.NET_LAB]["Containers"]["id-intruder"] = {"Name": "intruder"}
    assert relay.check("local", run=FakeDocker(topo)).exit_code == 1


def test_check_does_not_pass_without_vampi():
    topo = _topology("local")
    del topo["containers"]["vampi"]
    assert relay.check("local", run=FakeDocker(topo)).exit_code != 0


def _broken(mode, mutate):
    topo = copy.deepcopy(_topology(mode))
    mutate(topo)
    return relay.check(mode, run=FakeDocker(topo))


def test_check_fails_when_a_target_joins_the_relay_network():
    def mutate(t):
        t["containers"]["dvwa"]["NetworkSettings"]["Networks"][relay.NET_RELAY] = {"IPAddress": "172.31.78.11"}
        t["networks"][relay.NET_RELAY]["Containers"]["id-dvwa"] = {"Name": NAMES["dvwa"]}
    report = _broken("local", mutate)
    assert report.exit_code == 1
    assert any("dvwa is attached to" in line for line in report.lines)


def test_check_fails_when_the_relay_network_is_routable():
    report = _broken("local", lambda t: t["networks"][relay.NET_RELAY].update(Internal=False))
    assert report.exit_code == 1


def test_check_fails_when_the_relay_runs_the_other_upstream():
    report = _broken("local", lambda t: t["containers"]["model-relay"]["Config"].update(Cmd=["anthropic"]))
    assert report.exit_code == 1 and any("relay command is" in line for line in report.lines)


def test_check_fails_when_the_key_is_in_the_scanner_configuration():
    leak = "ANTHROPIC_API_KEY=" + "x" * 20
    report = _broken("anthropic", lambda t: t["containers"]["scanner"]["Config"]["Env"].append(leak))
    assert report.exit_code == 1 and any("API key material" in line for line in report.lines)


def test_check_fails_on_a_published_port_or_extra_name_override():
    def mutate(t):
        t["containers"]["model-relay"]["NetworkSettings"]["Ports"] = {"443/tcp": [{"HostPort": "443"}]}
        t["containers"]["scanner"]["HostConfig"]["ExtraHosts"] = ["api.anthropic.com:172.31.78.2"]
    report = _broken("local", mutate)
    assert report.exit_code == 1
    assert any("publishes ports" in line for line in report.lines)
    assert any("extra hosts" in line for line in report.lines)


def test_check_fails_when_a_target_reaches_the_relay():
    fake = FakeDocker(_topology("local"))
    original = fake.__call__

    def reach(argv, timeout):
        cp = original(argv, timeout)
        if "dvwa" in argv and "exec" in argv:
            return subprocess.CompletedProcess(argv, 0, "", "")
        return cp

    report = relay.check("local", run=reach)
    assert report.exit_code == 1 and any("REACHED" in line for line in report.lines)


@pytest.mark.parametrize("code,expected", [(1, 1), (2, 2)])
def test_inner_check_failures_propagate(code, expected):
    fake = FakeDocker(_topology("anthropic"), exec_codes={"check_relay_egress.sh": code})
    assert relay.check("anthropic", run=fake).exit_code == expected


def test_check_is_inconclusive_when_the_overlay_is_not_up():
    topo = _topology("local")
    del topo["networks"][relay.NET_RELAY]
    report = relay.check("local", run=FakeDocker(topo))
    assert report.exit_code == 2


def test_check_fails_when_the_redirector_joins_the_relay_network():
    """The redirect target must stay on labnet only."""
    def mutate(t):
        t["containers"]["redirect"]["NetworkSettings"]["Networks"][relay.NET_RELAY] = {"IPAddress": "172.31.78.12"}
        t["networks"][relay.NET_RELAY]["Containers"]["id-redirect"] = {"Name": NAMES["redirect"]}
    report = _broken("local", mutate)
    assert report.exit_code == 1
    assert any("redirect is attached to" in line for line in report.lines)


def test_check_fails_when_the_redirector_is_missing_from_labnet():
    """The redirect target must be on labnet."""
    report = _broken("local", lambda t: t["networks"][relay.NET_LAB]["Containers"].pop("id-redirect"))
    assert report.exit_code == 1


# --- Linux and macOS hosts -----------------------------------------------------------------

HOST_GATEWAY = "host.docker.internal:host-gateway"


def _services_with_host_gateway(compose: dict) -> list[str]:
    return sorted(name for name, svc in compose["services"].items()
                  if any("host-gateway" in str(h) for h in svc.get("extra_hosts", []) or []))


def test_only_the_local_relay_is_given_host_gateway():
    assert _services_with_host_gateway(_yaml(LAB / "docker-compose.yml")) == []
    assert _services_with_host_gateway(_overlay("local")) == ["model-relay"]
    assert _overlay("local")["services"]["model-relay"]["extra_hosts"] == [HOST_GATEWAY]
    assert _services_with_host_gateway(_overlay("anthropic")) == []


def test_internal_networks_hold_no_gateway_address_and_the_egress_network_keeps_one():
    base = _yaml(LAB / "docker-compose.yml")
    assert base["networks"]["labnet"]["driver_opts"] == {INHIBIT: "true"}
    for mode in MODES:
        nets = _overlay(mode)["networks"]
        assert nets["relaynet"]["driver_opts"] == {INHIBIT: "true"}
        assert "driver_opts" not in nets["relay_egress"]


def test_amd64_only_images_are_pinned_and_multi_arch_ones_are_not():
    base = _yaml(LAB / "docker-compose.yml")["services"]
    for name in ("dvwa", "mutillidae", "mutillidae-db"):
        assert base[name]["platform"] == "linux/amd64", name
    for name in ("juice-shop", "redirect", "vhost", "vampi", "scanner"):
        assert "platform" not in base[name], name
    for mode in MODES:
        svcs = _overlay(mode)["services"]
        assert "platform" not in svcs["scanner"] and "platform" not in svcs["model-relay"]


def test_check_fails_when_the_local_relay_loses_host_gateway_or_the_scanner_gets_it():
    report = _broken("local", lambda t: t["containers"]["model-relay"]["HostConfig"].update(ExtraHosts=None))
    assert report.exit_code == 1 and any("relay extra hosts are []" in line for line in report.lines)
    report = _broken("local", lambda t: t["containers"]["scanner"]["HostConfig"].update(ExtraHosts=[HOST_GATEWAY]))
    assert report.exit_code == 1 and any("scanner extra hosts are" in line for line in report.lines)
    report = _broken("anthropic",
                     lambda t: t["containers"]["model-relay"]["HostConfig"].update(ExtraHosts=[HOST_GATEWAY]))
    assert report.exit_code == 1


@pytest.mark.parametrize("value,expected", [
    (None, "http://127.0.0.1:11434"),
    ("", "http://127.0.0.1:11434"),
    ("172.17.0.1:11434", "http://172.17.0.1:11434"),
    ("172.17.0.1", "http://172.17.0.1:11434"),
    ("http://172.17.0.1:11500", "http://172.17.0.1:11500"),
    ("0.0.0.0", "http://127.0.0.1:11434"),
    ("0.0.0.0:11434", "http://127.0.0.1:11434"),
    (":11434", "http://127.0.0.1:11434"),
    ("[::]:11434", "http://127.0.0.1:11434"),
    ("[fd00::1]:11434", "http://[fd00::1]:11434"),
])
def test_host_ollama_url_honours_ollama_host(value, expected):
    env = {} if value is None else {"OLLAMA_HOST": value}
    assert relay.host_ollama_url(env) == expected


def test_host_ollama_url_refuses_a_malformed_value():
    with pytest.raises(relay.RelayError):
        relay.host_ollama_url({"OLLAMA_HOST": "172.17.0.1:notaport"})


def test_relaynet_gateway_is_probed_from_the_scanner():
    lines = _blocked_lines(LAB / "check_relay_isolation.sh")
    gw = [ln for ln in lines if "172.31.78.1 " in ln or "172.31.78.1/" in ln]
    assert any(ln.startswith('expect_blocked "ping 172.31.78.1') for ln in gw)
    for port in (22, 80, 443, 11434):
        assert any(f"/dev/tcp/172.31.78.1/{port}'" in ln for ln in gw), port


@pytest.mark.parametrize("net", [relay.NET_LAB, relay.NET_RELAY])
@pytest.mark.parametrize("options", [{}, {INHIBIT: "false"}, None])
def test_check_fails_when_an_internal_network_lets_the_bridge_hold_an_address(net, options):
    report = _broken("local", lambda t: t["networks"][net].update(Options=options))
    assert report.exit_code == 1
    assert any(f"{net} does not set {INHIBIT}=true" in line for line in report.lines)


def test_both_check_scripts_probe_ipv6_link_local_and_arp_identically():
    base = _blocked_lines(LAB / "check_isolation.sh")
    for needle in ("bash -c v6_foreign_responders", "nc -6 -z -w3", "ARP reply from the labnet gateway",
                   "an IPv4 route via a gateway", "an IPv6 route via a gateway"):
        assert any(needle in line for line in base), needle
    relay_lines = _blocked_lines(LAB / "check_relay_isolation.sh")
    assert any("ARP reply from the relaynet gateway 172.31.78.1" in line for line in relay_lines)
    for path in (LAB / "check_isolation.sh", LAB / "check_relay_isolation.sh"):
        assert "export -f v6_foreign_responders" in path.read_text(encoding="utf-8")


def test_every_lab_service_and_the_relay_disable_ipv6():
    want = {"net.ipv6.conf.all.disable_ipv6": 1, "net.ipv6.conf.default.disable_ipv6": 1}
    for name, svc in _yaml(LAB / "docker-compose.yml")["services"].items():
        assert svc.get("sysctls") == want, name
    for mode in MODES:
        assert _overlay(mode)["services"]["model-relay"].get("sysctls") == want
        assert "sysctls" not in _overlay(mode)["services"]["scanner"]  # inherited from the base file
