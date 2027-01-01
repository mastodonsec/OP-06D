"""The lab's targets and engagements: the compose file's services, and what each engagement plans."""

from __future__ import annotations

import pathlib
import sys
from datetime import timedelta

import pytest
import yaml

from op06d.cli import preflight_engagement
from op06d.engagement import load_engagement

ROOT = pathlib.Path(__file__).resolve().parent.parent
LAB = ROOT / "lab"
sys.path.insert(0, str(LAB))

import benchmark  # noqa: E402
import lab_stack  # noqa: E402
import model_relay  # noqa: E402

COMPOSE = yaml.safe_load((LAB / "docker-compose.yml").read_text(encoding="utf-8"))
SERVICES = COMPOSE["services"]
ENGAGEMENTS = sorted(p.name for p in LAB.glob("engagement*.yaml"))
ADDRESSES = {name: svc["networks"]["labnet"]["ipv4_address"] for name, svc in SERVICES.items()}
PINS = {alias: [ADDRESSES[name]] for name, svc in SERVICES.items()
        for alias in svc["networks"]["labnet"].get("aliases", ())}


def _scope(name: str) -> dict:
    return yaml.safe_load((LAB / name).read_text(encoding="utf-8"))["scope"]


# --- compose file ------------------------------------------------------------------------

@pytest.mark.parametrize("name,ip,alias,memory", [
    ("vampi", "172.31.77.14", "vampi.lab", "256m"),
    ("mutillidae", "172.31.77.15", "mutillidae.lab", "512m"),
    ("mutillidae-db", "172.31.77.16", "database", "512m"),
])
def test_the_new_targets_follow_the_labs_rules(name, ip, alias, memory):
    svc = SERVICES[name]
    assert set(svc["networks"]) == {"labnet"}
    assert ADDRESSES[name] == ip and alias in svc["networks"]["labnet"]["aliases"]
    assert svc["mem_limit"] == memory
    assert svc["restart"] == "no"
    assert svc["security_opt"] == ["no-new-privileges:true"]
    assert "@sha256:" in svc["image"]
    assert not {"ports", "privileged", "cap_add", "network_mode", "extra_hosts"} & set(svc)


def test_only_mutillidae_is_behind_a_profile():
    assert {n: s["profiles"] for n, s in SERVICES.items() if "profiles" in s} == {
        "mutillidae": ["mutillidae"], "mutillidae-db": ["mutillidae"]}


def test_no_default_service_depends_on_a_profiled_one():
    for name, svc in SERVICES.items():
        if "profiles" not in svc:
            assert not {"mutillidae", "mutillidae-db"} & set(svc.get("depends_on", ())), name


def test_every_target_has_its_own_address():
    assert len(set(ADDRESSES.values())) == len(ADDRESSES)


# --- engagements -------------------------------------------------------------------------

@pytest.mark.parametrize("name", ENGAGEMENTS)
def test_every_lab_engagement_loads(name, tmp_path):
    data = yaml.safe_load((LAB / name).read_text(encoding="utf-8"))
    for credential in (data.get("tool_credentials") or {}).values():
        secret = tmp_path / "secret"  # the template names a file that exists only in the scanner
        secret.write_text("not-a-real-password", encoding="utf-8")
        secret.chmod(0o600)
        credential["source"] = f"file:{secret}"
    path = tmp_path / name
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    load_engagement(path)


def test_no_two_lab_engagements_that_scan_different_targets_share_an_id():
    ids = {n: yaml.safe_load((LAB / n).read_text(encoding="utf-8"))["engagement"] for n in
           ("engagement.yaml", "engagement-juice-shop.yaml", "engagement-mutillidae.yaml")}
    assert len(set(ids.values())) == 3


def _plan(name: str, tmp_path: pathlib.Path) -> list[tuple[str, str]]:
    templates = tmp_path / "templates"
    (templates / "http").mkdir(parents=True)
    (templates / "http" / "x.yaml").write_text("id: x\n", encoding="utf-8")
    start = load_engagement(LAB / name).authorization.window[0]  # names are resolved only inside the window
    pre = preflight_engagement(LAB / name, template_dir=str(templates), templates_pin="v10.5.1",
                               resolver=PINS.__getitem__, clock=lambda: start + timedelta(hours=1))
    return [(a.tool, a.target) for a in pre.actions]


@pytest.mark.parametrize("name,hosts", [
    ("engagement.yaml", ["dvwa.lab", "vampi.lab"]),
    ("engagement-juice-shop.yaml", ["juice-shop.lab", "dvwa.lab"]),
    ("engagement-mutillidae.yaml", ["mutillidae.lab"]),
])
def test_the_plan_is_four_actions_per_target(name, hosts, tmp_path):
    assert _plan(name, tmp_path) == [(t, h) for h in hosts for t in ("nmap", "httpx", "ffuf", "nuclei")]


def test_scopes():
    assert _scope("engagement.yaml")["in_scope"] == ["dvwa.lab", "vampi.lab", "172.31.77.11", "172.31.77.14"]
    assert _scope("engagement-juice-shop.yaml")["in_scope"] == [
        "juice-shop.lab", "dvwa.lab", "172.31.77.10", "172.31.77.11"]
    mutillidae = _scope("engagement-mutillidae.yaml")
    assert mutillidae["in_scope"] == ["mutillidae.lab", "172.31.77.15"]
    assert set(mutillidae["out_of_scope"]) == {"172.31.77.16", "172.31.77.20"}


# --- what is measured against Juice Shop keeps its scope ------------------------------------

def test_the_juice_shop_baselines_use_the_juice_shop_engagement():
    assert lab_stack.ENGAGEMENT_TEMPLATE == "/lab/engagement-juice-shop.yaml"  # harness, repeatability test
    assert pathlib.Path(model_relay.DEFAULT_ENGAGEMENT["local"]).name == "engagement-juice-shop.yaml"
    assert benchmark.DEFAULT_ENGAGEMENTS["local"] == "lab/engagement-juice-shop.yaml"
    config = yaml.safe_load((LAB / "benchmark.default.yaml").read_text(encoding="utf-8"))
    assert config["engagements"]["local"] == "lab/engagement-juice-shop.yaml"
    repeatability = (ROOT / "tests" / "integration" / "test_lab_repeatability.py").read_text(encoding="utf-8")
    assert "generate_engagement(" in repeatability and "--template" not in repeatability


@pytest.mark.parametrize("name", ["engagement-degraded.yaml", "engagement-llm-hosted.yaml"])
def test_the_juice_shop_variants_keep_its_scope(name):
    want, got = _scope("engagement-juice-shop.yaml"), _scope(name)
    assert set(got["in_scope"]) == set(want["in_scope"]) and got["out_of_scope"] == want["out_of_scope"]
