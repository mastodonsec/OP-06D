# SPDX-License-Identifier: AGPL-3.0-or-later
"""The one rule that tells ProjectDiscovery's httpx from the Python library's
``httpx`` command, from ``httpx -version``: shared by the plugin, the image build
and the lab harness."""

from __future__ import annotations

from pathlib import Path

import pytest

from op06d.plugins.httpx_identity import projectdiscovery_httpx_version

FIXTURES = Path(__file__).parent / "fixtures"
# Captured from the image: /usr/local/bin/httpx -version -disable-update-check -no-color.
PD_OUT = (FIXTURES / "httpx_version_projectdiscovery.txt").read_text(encoding="utf-8")
# The Python httpx CLI (httpx[cli] 0.28.1) given the same argv.
PY_CLI_OUT = (FIXTURES / "httpx_version_python_cli.txt").read_text(encoding="utf-8")


def test_real_projectdiscovery_output_passes_with_and_without_the_pin():
    assert projectdiscovery_httpx_version(PD_OUT) == "1.13.1"
    assert projectdiscovery_httpx_version(PD_OUT, "1.13.1") == "1.13.1"
    assert projectdiscovery_httpx_version(PD_OUT, "v1.13.1") == "1.13.1"


def test_real_output_passes_with_crlf_and_colour():
    assert projectdiscovery_httpx_version(PD_OUT.replace("\n", "\r\n"), "1.13.1") == "1.13.1"
    coloured = PD_OUT.replace("[INF]", "\x1b[34m[INF]\x1b[0m").replace(
        "projectdiscovery.io", "\x1b[1mprojectdiscovery.io\x1b[0m")
    assert projectdiscovery_httpx_version(coloured, "1.13.1") == "1.13.1"


def test_another_version_fails_the_pin():
    assert projectdiscovery_httpx_version(PD_OUT, "1.13.2") is None
    assert projectdiscovery_httpx_version(PD_OUT.replace("v1.13.1", "v1.12.0"), "1.13.1") is None


@pytest.mark.parametrize("out", [
    PY_CLI_OUT,
    "Usage: httpx [OPTIONS] URL\n\nError: No such option '--version'. "
    "(Did you mean one of: '--json', '--no-verify', '--verbose'?)\n",
    "HTTPX 0.28.1\n",
    "",
])
def test_the_python_httpx_cli_fails(out):
    assert projectdiscovery_httpx_version(out) is None
    assert projectdiscovery_httpx_version(out, "1.13.1") is None


@pytest.mark.parametrize("banner", [
    "https://evil.example/projectdiscovery.io",
    "see projectdiscovery.io for details",
    "projectdiscovery.io.evil.example",
    "evil-projectdiscovery.io",
    "projectdiscoveryXio",
    "[INF] projectdiscovery.io",
])
def test_projectdiscovery_io_inside_another_line_or_url_fails(banner):
    out = PD_OUT.replace("\t\tprojectdiscovery.io", banner)
    assert "\t\tprojectdiscovery.io" in PD_OUT and banner in out
    assert projectdiscovery_httpx_version(out) is None
    assert projectdiscovery_httpx_version(f"{banner}\n[INF] Current Version: v1.13.1\n", "1.13.1") is None


@pytest.mark.parametrize("version_line", [
    "Current Version: v1.13.1",
    "[INF] Current Version: 1.13.1",
    "[INF] Current Version: v1.13.1-evil",
    "[WRN] Current Version: v1.13.1",
    "x [INF] Current Version: v1.13.1",
])
def test_the_version_line_must_be_projectdiscoverys_format(version_line):
    out = PD_OUT.replace("[INF] Current Version: v1.13.1", version_line)
    assert projectdiscovery_httpx_version(out) is None


def test_two_version_lines_fail():
    assert projectdiscovery_httpx_version(PD_OUT + "[INF] Current Version: v9.9.9\n") is None


def test_the_rule_is_one_helper_used_by_the_plugin_the_lab_and_the_image():
    root = Path(__file__).resolve().parent.parent
    users = {
        "src/op06d/plugins/httpx.py": "httpx_identity.projectdiscovery_httpx_version(",
        "lab/validation_harness.py": "from op06d.plugins.httpx_identity import projectdiscovery_httpx_version",
        "Dockerfile": "from op06d.plugins.httpx_identity import projectdiscovery_httpx_version",
    }
    for name, use in users.items():
        text = (root / name).read_text(encoding="utf-8")
        assert use in text, name
        assert '"projectdiscovery.io" in' not in text and '"projectdiscovery" not in' not in text, name
        assert 'grep -q "projectdiscovery' not in text, name
