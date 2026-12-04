# SPDX-License-Identifier: AGPL-3.0-or-later
"""nmap service fingerprints: a finding's title states only what nmap
confirmed (a probed match at confidence 10); a guess is labelled as one in
the detail, with its confidence, and so are the CPEs it carries; the
fingerprint description (extrainfo) is never in the title. The port
finding's ID keys on the asset, port and protocol only."""

from __future__ import annotations

from pathlib import Path

from op06d.engagement import load_engagement
from op06d.evidence import EvidenceStore
from op06d.gate import ALLOWED, GateDecision
from op06d.nmap_tool import parse_nmap_xml
from op06d.normalize import Category, NormalizedResult, Provenance, normalize_nmap, nmap_service_view
from op06d.report import build_report, render_markdown
from op06d.report_render import render_html
from op06d.tools import ExecutionResult, Outcome, Risk, ToolAction

REPO = Path(__file__).parent.parent
ENG = load_engagement(REPO / "examples" / "engagement.yaml")
PROV = Provenance(engagement=ENG.engagement, scanner="nmap")
GO_IPFS = ('<service name="http" product="Golang net/http server" extrainfo="Go-IPFS json-rpc or InfluxDB API" '
           'method="probed" conf="10"><cpe>cpe:/a:golang:go</cpe><cpe>cpe:/a:influxdata:influxdb</cpe>'
           '<cpe>cpe:/a:protocol_labs:go-ipfs</cpe></service>')


def _xml(service: str, port: int = 80, ip: str = "203.0.113.20") -> str:
    return (
        '<?xml version="1.0"?><nmaprun scanner="nmap" version="7.93">'
        '<scaninfo type="syn" protocol="tcp" numservices="1000" services="1-1000"/>'
        f'<host><status state="up" reason="echo-reply"/><address addr="{ip}" addrtype="ipv4"/>'
        f'<ports><port protocol="tcp" portid="{port}"><state state="open" reason="syn-ack"/>{service}'
        '</port></ports></host></nmaprun>'
    )


def _port_finding(xml: str):
    findings, _ = normalize_nmap(parse_nmap_xml(xml), provenance=PROV)
    [f] = [f for f in findings if f.title.startswith("Open ")]
    return f


def _view(f):
    return nmap_service_view(f.asset.port, f.asset.protocol, f.evidence.get("service"))


def _report(tmp_path, findings):
    with EvidenceStore.open(tmp_path / "evidence.db") as store:
        run_id = store.start_run(ENG, tool_versions={"nmap": "7.93"})
        result = ExecutionResult(ToolAction("nmap", "203.0.113.20", {"profile": "service"}), Outcome.EXECUTED,
                                 GateDecision("203.0.113.20", True, "ok", ALLOWED), True, "<xml/>", None, "ok",
                                 True, None, Risk.ACTIVE_RECON)
        action_id = store.record_action(run_id, result, iteration=1)
        store.record_findings(run_id, action_id, NormalizedResult(findings=findings, issues=[], provenance=PROV))
        store.finish_run(run_id, status="completed")
        return build_report(store.reconstruct_run(run_id))


# --- the parser keeps method and conf -------------------------------------------------

def test_the_parser_keeps_method_and_conf():
    raw = parse_nmap_xml((REPO / "tests" / "fixtures" / "nmap_service_scan.xml").read_text(encoding="utf-8"))
    services = [p["service"] for h in raw["hosts"] for p in h["ports"] if "service" in p]
    assert services and all(s["method"] == "probed" and s["conf"] == 10 for s in services)
    table = parse_nmap_xml((REPO / "lab" / "captures" / "nmap_dvwa_default.xml").read_text(encoding="utf-8"))
    [svc] = [p["service"] for h in table["hosts"] for p in h["ports"]]
    assert (svc["method"], svc["conf"]) == ("table", 3)


def test_conf_is_clipped_to_0_10_and_method_to_20_chars():
    svc = parse_nmap_xml(_xml(f'<service name="http" method="{"x" * 50}" conf="99"/>'))["hosts"][0]["ports"][0]["service"]
    assert svc["conf"] == 10 and len(svc["method"]) <= 20 + len("...[truncated]")
    svc = parse_nmap_xml(_xml('<service name="http" method="probed" conf="-4"/>'))["hosts"][0]["ports"][0]["service"]
    assert svc["conf"] == 0


# --- confirmed --------------------------------------------------------------------------

def test_a_confirmed_match_with_product_and_version_is_stated_plainly():
    f = _port_finding(_xml('<service name="http" product="nginx" version="1.18.0" method="probed" conf="10">'
                           '<cpe>cpe:/a:igor_sysoev:nginx:1.18.0</cpe></service>'))
    assert f.title == "Open 80/tcp - HTTP (nginx 1.18.0)"
    assert f.category == Category.SERVICE
    assert _view(f)[1] == [("Product", "nginx 1.18.0"),
                           ("nmap CPE (from fingerprint)", "cpe:/a:igor_sysoev:nginx:1.18.0")]


def test_a_hedged_description_on_a_confirmed_match_is_only_in_the_detail():
    f = _port_finding(_xml(GO_IPFS))
    assert f.title == "Open 80/tcp - HTTP (Golang net/http server)"
    assert "IPFS" not in f.title and "cpe:" not in f.title
    assert _view(f)[1] == [
        ("Product", "Golang net/http server"),
        ("nmap fingerprint description", "Go-IPFS json-rpc or InfluxDB API"),
        ("nmap CPE (from fingerprint)", "cpe:/a:golang:go, cpe:/a:influxdata:influxdb, cpe:/a:protocol_labs:go-ipfs"),
    ]
    assert f.evidence["service"]["extrainfo"] == "Go-IPFS json-rpc or InfluxDB API"  # raw value kept


def test_an_ssl_tunnel_is_named():
    f = _port_finding(_xml('<service name="http" product="nginx" tunnel="ssl" method="probed" conf="10"/>', port=443))
    assert f.title == "Open 443/tcp - SSL/HTTP (nginx)"


# --- guesses --------------------------------------------------------------------------------

def test_a_low_confidence_probe_is_a_possible_with_its_confidence():
    f = _port_finding(_xml('<service name="http" product="Acme httpd" version="2.0" extrainfo="maybe Acme" '
                           'method="probed" conf="3"><cpe>cpe:/a:acme:httpd:2.0</cpe></service>', port=8080))
    assert f.title == "Open 8080/tcp - HTTP"
    assert f.category == Category.OPEN_PORT
    assert _view(f)[1] == [
        ("Possible", "Acme httpd 2.0, maybe Acme (nmap fingerprint guess, confidence 3/10)"),
        ("nmap CPE (nmap fingerprint guess, confidence 3/10)", "cpe:/a:acme:httpd:2.0"),
    ]


def test_a_port_number_guess_drops_the_name_from_the_title():
    raw = parse_nmap_xml((REPO / "lab" / "captures" / "nmap_juice-shop_service.xml").read_text(encoding="utf-8"))
    [f] = [f for f in normalize_nmap(raw, provenance=PROV)[0] if f.title.startswith("Open ")]
    assert f.title == "Open 3000/tcp"
    assert _view(f)[1] == [("Possible", "ppp (nmap port-number guess, confidence 3/10)")]


# --- the report --------------------------------------------------------------------------------

def test_every_format_shows_the_same_labelled_text(tmp_path):
    hedged = _port_finding(_xml(GO_IPFS))
    guess = _port_finding(_xml('<service name="http" product="Acme httpd" method="probed" conf="3"/>', port=8080))
    report = _report(tmp_path, [hedged, guess])
    markdown, html = render_markdown(report), render_html(report)
    for text in ("Open 80/tcp - HTTP (Golang net/http server)",
                 "nmap fingerprint description", "Go-IPFS json-rpc or InfluxDB API",
                 "nmap CPE (from fingerprint)", "Open 8080/tcp - HTTP",
                 "Acme httpd (nmap fingerprint guess, confidence 3/10)"):
        assert text in markdown and text in html, text
    assert "- **Possible:** Acme httpd (nmap fingerprint guess, confidence 3/10)" in markdown
    # the raw service dict is not shown unlabelled next to the labelled lines
    assert "extrainfo" not in markdown and "extrainfo" not in html


def test_an_old_store_renders_without_extrainfo_in_the_title(tmp_path):
    legacy = parse_nmap_xml((REPO / "lab" / "captures" / "nmap_dvwa_service.xml").read_text(encoding="utf-8"))
    for host in legacy["hosts"]:
        for port in host["ports"]:
            port["service"].pop("method"), port["service"].pop("conf")
    [f] = normalize_nmap(legacy, provenance=PROV)[0]
    stored = f.model_copy(update={"title": "Open 80/tcp - Apache httpd 2.4.25 (Debian)"})  # the earlier title
    report = _report(tmp_path, [stored])
    [view] = report.findings.groups[0].findings
    assert view.title == "Open 80/tcp - Apache httpd 2.4.25"
    assert view.details == [("Product", "Apache httpd 2.4.25"), ("nmap fingerprint description", "(Debian)"),
                            ("nmap CPE (from fingerprint)", "cpe:/a:apache:http_server:2.4.25")]


# --- finding IDs -----------------------------------------------------------------------------------

def test_the_port_finding_id_does_not_depend_on_the_fingerprint():
    ids = {_port_finding(_xml(svc)).finding_id for svc in (
        GO_IPFS,
        '<service name="http" product="nginx" version="1.18.0" method="probed" conf="10"/>',
        '<service name="http" method="table" conf="3"/>',
        '',
    )}
    assert len(ids) == 1
    assert _port_finding(_xml(GO_IPFS, port=81)).finding_id not in ids
    assert _port_finding(_xml(GO_IPFS, ip="203.0.113.21")).finding_id not in ids
