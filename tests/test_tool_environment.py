# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tool environments: nmap and nuclei get only the tool allowlist, their own
HOME (and nuclei its XDG_CONFIG_HOME, nmap NMAP_PRIVILEGED when expected),
never an API key, token, proxy setting or registered secret from OP-06D's
own environment. Mocked runners capture the environment; one POSIX test
starts a real child."""

from __future__ import annotations

import os
import sys

import pytest

from op06d.nmap_tool import NmapTool
from op06d.nuclei_tool import NucleiTool
from op06d.redaction import clear_registered_secrets, register_secret
from op06d.tools import TOOL_ENV_ALLOWLIST, ProcessResult, run_subprocess, tool_environment

IP = "203.0.113.5"
NMAP_XML = ('<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun scanner="nmap" version="7.94">'
            '<runstats><finished elapsed="1.0"/><hosts up="0" down="1" total="1"/></runstats></nmaprun>')

PLANTED = {
    "ANTHROPIC_API_KEY": "sk-ant-" + "planted-anthropic-key-0001",
    "OPENAI_API_KEY": "sk-planted-openai-key-0002",
    "GITHUB_TOKEN": "ghp_planted_github_token_0003",
    "AWS_SECRET_ACCESS_KEY": "planted/aws/secret/access/key/0004",
    "OP06D_UNRELATED_SETTING": "registered-secret-value-0005",  # registered as a secret below
    "HTTP_PROXY": "http://planted-proxy.invalid:3128",
    "https_proxy": "http://planted-proxy-lower.invalid:3128",
}


@pytest.fixture
def planted(monkeypatch):
    for name, value in PLANTED.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("NMAP_PRIVILEGED", raising=False)
    register_secret(PLANTED["OP06D_UNRELATED_SETTING"])
    yield
    clear_registered_secrets()


class Capture:
    def __init__(self, stdout: str = ""):
        self.envs: list[dict] = []
        self.homes_existed: list[bool] = []
        self.homes_empty: list[bool] = []
        self.stdout = stdout

    def __call__(self, argv, timeout, *, env):
        self.envs.append(dict(env))
        home = env["HOME"]
        self.homes_existed.append(os.path.isdir(home))
        self.homes_empty.append(os.path.isdir(home) and not os.listdir(home))
        return ProcessResult(0, self.stdout.encode(), b"")


def _assert_clean(env: dict, allowed_extra: set[str]) -> None:
    for name, value in PLANTED.items():
        assert name not in env and name.upper() not in env
        assert all(value not in v for v in env.values())
    assert not {k for k in env if "proxy" in k.lower()}
    assert set(env) <= set(TOOL_ENV_ALLOWLIST) | {"HOME"} | allowed_extra


def _nmap(runner, privilege=lambda: (None, True)):
    return NmapTool(20, runner=runner, which=lambda n: "/usr/bin/nmap", privilege=privilege)


def _nuclei(runner):
    return NucleiTool(20, runner=runner, which=lambda n: "/usr/bin/nuclei", isdir=lambda p: True,
                      template_dir="/opt/nuclei-templates")


def test_the_builder_copies_only_the_allowlist(planted, monkeypatch):
    monkeypatch.setenv("LANG", "C.UTF-8")
    env = tool_environment(home="/h", extra={"X_EXTRA": "1"})
    _assert_clean(env, {"X_EXTRA"})
    assert env["HOME"] == "/h" and env["X_EXTRA"] == "1" and env["LANG"] == "C.UTF-8"
    assert env["PATH"] == os.environ["PATH"]


def test_nmap_plain_path(planted):
    r = Capture(NMAP_XML)
    _nmap(r).run(IP, {"profile": "quick"})
    [env] = r.envs
    _assert_clean(env, set())
    assert "NMAP_PRIVILEGED" not in env


def test_nmap_capable_copy_path(planted):
    r = Capture(NMAP_XML)
    _nmap(r, privilege=lambda: ("/usr/lib/op06d/nmap-raw", True)).run(IP, {"profile": "quick"})
    [env] = r.envs
    _assert_clean(env, {"NMAP_PRIVILEGED"})
    assert env["NMAP_PRIVILEGED"] == "1"


def test_nmap_privileged_set_by_the_operator_reaches_nmap(planted, monkeypatch):
    monkeypatch.setenv("NMAP_PRIVILEGED", "1")
    r = Capture(NMAP_XML)
    _nmap(r).run(IP, {"profile": "quick"})
    [env] = r.envs
    _assert_clean(env, {"NMAP_PRIVILEGED"})
    assert env["NMAP_PRIVILEGED"] == "1"


def test_nmap_home_is_an_empty_directory_removed_after_the_run(planted):
    r = Capture(NMAP_XML)
    _nmap(r).run(IP, {"profile": "quick"})
    [env] = r.envs
    assert r.homes_existed == [True] and r.homes_empty == [True]
    assert "op06d-nmap-home-" in env["HOME"] and env["HOME"] != os.path.expanduser("~")
    assert not os.path.exists(env["HOME"])


def test_nuclei(planted):
    r = Capture()
    _nuclei(r).run("app.acme.com", {})
    [env] = r.envs
    _assert_clean(env, {"XDG_CONFIG_HOME"})
    assert env["XDG_CONFIG_HOME"] == env["HOME"] and "op06d-nuclei-home-" in env["HOME"]
    assert not os.path.exists(env["HOME"])


def test_run_subprocess_requires_env():
    with pytest.raises(TypeError):
        run_subprocess([sys.executable, "-c", "pass"], 10)


@pytest.mark.skipif(os.name != "posix", reason="POSIX child process")
def test_a_real_child_does_not_see_a_planted_secret(planted, tmp_path):
    code = "import os, json; print(json.dumps(dict(os.environ)))"
    result = run_subprocess([sys.executable, "-c", code], 30, env=tool_environment(home=str(tmp_path)))
    import json

    seen = json.loads(result.stdout)
    for name, value in PLANTED.items():
        assert name not in seen and value not in result.stdout.decode()
    assert seen["HOME"] == str(tmp_path)
    # Only what was passed (and the variable macOS itself sets for every process).
    assert set(seen) <= set(TOOL_ENV_ALLOWLIST) | {"HOME", "__CF_USER_TEXT_ENCODING"}
