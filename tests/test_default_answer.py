# SPDX-License-Identifier: AGPL-3.0-or-later
"""The report says when the web scans reached only a default answer
(op06d.default_answer), and an ffuf search that found nothing says so."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from op06d import console, default_answer, reader
from op06d.default_answer import CERTIFICATE, KNOWN_DEFAULTS, TITLE
from op06d.engagement import load_engagement
from op06d.evidence import EvidenceStore
from op06d.gate import ALLOWED, GateDecision
from op06d.normalize import normalize_execution_result
from op06d.report import DEFAULT_ANSWER_KIND, build_report, render_markdown
from op06d.report_render import render_html
from op06d.severity_mapping import load_severity_mapping
from op06d.tools import ExecutionResult, Outcome, Risk, ToolAction

ENG = load_engagement(Path(__file__).parent.parent / "examples" / "engagement.yaml")
IP = "203.0.113.10"
HTTP, HTTPS = ("http", 80), ("https", 443)
TRAEFIK = "TRAEFIK DEFAULT CERT"
KUBERNETES = "Kubernetes Ingress Controller Fake Certificate"
REQUESTS = 7417


def _executed(tool, target, ip, findings, status="ok") -> ExecutionResult:
    return ExecutionResult(ToolAction(tool, target, {}), Outcome.EXECUTED if status == "ok" else Outcome.TOOL_ERROR,
                           GateDecision(target, True, "ok", ALLOWED, resolved_ips=(ip,)), True, "", None, status, True,
                           findings, Risk.ACTIVE_RECON)


def root(service=HTTP, status=404, title="", certificate=None, **more) -> dict:
    scheme, port = service
    out = {"answered": True, "scheme": scheme, "port": port, "url": f"{scheme}://{IP}:{port}", "status_code": status,
           "title": title, **more}
    if certificate:
        out["tls"] = {"subject_cn": certificate, "subject_dn": f"CN={certificate}"}
    return out


def httpx(*roots, target=IP, ip=IP) -> ExecutionResult:
    findings = {"scanner": "httpx", "target": ip, "results": list(roots), "coverage": {"ports": [80, 443]}}
    if target != ip:
        findings["target_hostname"] = target
    return _executed("httpx", target, ip, findings)


def search(service=HTTP, paths=(), *, ip=IP, maxtime=False, requests=REQUESTS, errors=0, filters=()) -> dict:
    scheme, port = service
    base = f"{scheme}://{ip}:{port}/"
    return {"url": base, "scheme": scheme, "port": port, "requests": requests, "planned_requests": REQUESTS,
            "errors": errors, "stopped_at_maxtime": maxtime, "calibration": {"calibrated": True, "filters": list(filters)},
            "results": [{"url": base + p, "path": f"/{p}", "status": 200, "size": 1} for p in paths]}


def ffuf(*services, target=IP, ip=IP, status="ok") -> ExecutionResult:
    keep = ("url", "requests", "planned_requests", "errors", "stopped_at_maxtime")
    findings = {"scanner": "ffuf", "target": ip, "services": list(services),
                "coverage": {"services": [{k: s[k] for k in keep} for s in services], "rate": 50}}
    if target != ip:
        findings["target_hostname"] = target
    return _executed("ffuf", target, ip, findings, status)


def store_run(out: Path, results, *, degraded_step: int | None = None) -> str:
    out.mkdir(parents=True, exist_ok=True)
    store = EvidenceStore(out / "evidence.db")
    run_id = store.start_run(ENG)
    for i, result in enumerate(results, start=1):
        action_id = store.record_action(run_id, result, iteration=i)
        found = normalize_execution_result(result, engagement=ENG.engagement, severity_mapping=load_severity_mapping())
        store.record_findings(run_id, action_id, found)
        if i == degraded_step:
            store.mark_degraded_findings(run_id, [f.finding_id for f in found.findings], reason="x", audit_seq=1)
            store.record_health_event(run_id, action_id, {
                "address": IP, "target": IP, "state": "degraded", "tool": result.action.tool, "iteration": i,
                "at": "2026-12-01T10:00:00+00:00", "audit_seq": 1, "signals": []})
    store.finish_run(run_id, status="completed")
    return run_id


def report_of(tmp_path, *results, **kw):
    run_id = store_run(tmp_path / "out", results, **kw)
    with EvidenceStore.open(tmp_path / "out" / "evidence.db") as store:
        return build_report(store.reconstruct_run(run_id))


def limitations(report) -> list[str]:
    return [i.detail for i in report.limitations.issues if i.kind == DEFAULT_ANSWER_KIND]


def coverage(report, tool) -> str:
    return next(e.text for e in report.coverage.entries if e.tool == tool)


# --- the three rules -------------------------------------------------------------------------

@pytest.mark.parametrize("status", [404, 421])
@pytest.mark.parametrize("filters", [(), ("size",)])
def test_a_root_without_a_site_and_a_search_that_found_nothing(tmp_path, status, filters):
    report = report_of(tmp_path, httpx(root(status=status)), ffuf(search(filters=filters)))
    assert report.executive_summary.default_answer == (
        "OP-06D got only a default answer from 1 web service(s): http://203.0.113.10:80/. If sites are served there "
        "under their own host names, they were not tested, and the absence of findings says nothing about them. See "
        "Limitations & Notes.")
    assert limitations(report) == [
        f"OP-06D got only a default answer from: http://203.0.113.10:80/ (the root answered {status}; path discovery "
        "completed and found no path). OP-06D does not know whether other sites exist there. Sites may be served "
        "there under their own host names: ask the client for the host names served at these addresses, add them to "
        "the scope, and run again. OP-06D never guesses host names."]


@pytest.mark.parametrize("status", [404, 421])
@pytest.mark.parametrize("certificate, label", [
    (TRAEFIK, "Traefik's default certificate"), (KUBERNETES, "the Kubernetes ingress controller's default certificate")])
def test_a_root_without_a_site_and_a_proxys_default_certificate_need_no_search(tmp_path, status, certificate, label):
    report = report_of(tmp_path, httpx(root(HTTPS, status, certificate=certificate)))
    assert "https://203.0.113.10:443/" in report.executive_summary.default_answer
    [entry] = limitations(report)
    assert f"(the root answered {status}; the certificate is {label})" in entry
    assert certificate not in entry


@pytest.mark.parametrize("known", [k for k in KNOWN_DEFAULTS if k.kind == TITLE], ids=lambda k: k.value)
def test_a_known_default_page_and_a_search_that_found_nothing(tmp_path, known):
    report = report_of(tmp_path, httpx(root(status=200, title=known.value)), ffuf(search()))
    [entry] = limitations(report)
    assert f"(the page is {known.label}; path discovery completed and found no path)" in entry


def test_the_list_is_sourced_and_holds_no_value_twice():
    assert all(k.source.startswith("https://") and k.label and k.kind in (CERTIFICATE, TITLE) for k in KNOWN_DEFAULTS)
    assert len({(k.kind, k.value) for k in KNOWN_DEFAULTS}) == len(KNOWN_DEFAULTS)


# --- what is not flagged ---------------------------------------------------------------------

NGINX = "Welcome to nginx!"


@pytest.mark.parametrize("results", [
    [httpx(root()), ffuf(search(paths=["admin"]))],
    [httpx(root(HTTPS, certificate=TRAEFIK)), ffuf(search(HTTPS, paths=["api"]))],
    [httpx(root()), ffuf(search(maxtime=True))],
    [httpx(root()), ffuf(search(), status="ffuf_failed")],
    [httpx(root()), ffuf(search(errors=REQUESTS))],
    [httpx(root())],
    [httpx(root()), ffuf(search(("http", 8080)))],
    [httpx(root(status=200, title="Orders API", content_type="application/json")), ffuf(search())],
    [httpx(root(status=200, title="Sign in")), ffuf(search())],
    [httpx(root(status=302, location="/login")), ffuf(search())],
    [httpx(root(HTTPS, 301, certificate=TRAEFIK)), ffuf(search(HTTPS))],
    [httpx(root(HTTPS, 401, certificate=TRAEFIK)), ffuf(search(HTTPS))],
    [httpx(root(HTTPS, 403, certificate=KUBERNETES)), ffuf(search(HTTPS))],
    [httpx(root(HTTPS, 200, certificate=TRAEFIK)), ffuf(search(HTTPS))],
    [httpx(root(status=403, title=NGINX)), ffuf(search())],
    [httpx(root(status=200, title=NGINX))],
    [httpx(root(status=200, title=NGINX)), ffuf(search(paths=["app"]))],
    [httpx(root(status=200, title=NGINX)), ffuf(search(maxtime=True))],
    [httpx(root(status=200, title=NGINX + " It is mine")), ffuf(search())],
    [httpx(root(HTTPS, certificate=TRAEFIK + "S"))],
    [ffuf(search())],
], ids=["paths found", "paths found behind a default certificate", "stopped at its time limit", "ffuf failed",
        "every request failed", "ffuf did not run", "ffuf on another port", "an API", "a login page", "a redirect",
        "a redirect with a default certificate", "401", "403", "a page with a default certificate",
        "403 with a default title", "default page without a search", "default page with paths",
        "default page, search stopped", "a title that only starts like a default", "a certificate that only starts like one",
        "no answer from the root"])
def test_everything_else_is_not_flagged(tmp_path, results):
    report = report_of(tmp_path, *results)
    assert report.executive_summary.default_answer == "" and limitations(report) == []
    assert "default answer" not in render_markdown(report).lower()
    assert "Default answer" not in render_html(report)


@pytest.mark.parametrize("degraded_step", [1, 2])
def test_an_action_that_found_its_target_degraded_is_no_evidence(tmp_path, degraded_step):
    report = report_of(tmp_path, httpx(root()), ffuf(search()), degraded_step=degraded_step)
    assert limitations(report) == []


def test_a_name_that_reached_a_site_on_the_service_unflags_it(tmp_path):
    report = report_of(tmp_path, httpx(root(HTTPS, certificate=TRAEFIK)),
                       httpx(root(HTTPS, 200, "Shop", TRAEFIK), target="app.acme.com"))
    assert limitations(report) == []


# --- whole runs ------------------------------------------------------------------------------

def test_only_the_flagged_services_of_a_run_are_named_in_one_entry(tmp_path):
    results = (httpx(root(), root(HTTPS, certificate=TRAEFIK), root(("http", 8080), 200, "Shop")),
               ffuf(search(), search(HTTPS), search(("http", 8080), ["cart"])))
    report = report_of(tmp_path, *results)
    summary = report.executive_summary
    assert "from 2 web service(s): http://203.0.113.10:80/ and https://203.0.113.10:443/." in summary.default_answer
    [entry] = limitations(report)
    assert ("http://203.0.113.10:80/ (the root answered 404; path discovery completed and found no path); "
            "https://203.0.113.10:443/ (the root answered 404; the certificate is Traefik's default certificate; path "
            "discovery completed and found no path).") in entry
    assert "8080" not in entry and "8080" not in summary.default_answer
    # the headline and the counts are what they are without the statement
    assert summary.headline == "4 finding(s) were identified across 1 tested asset(s). The highest severity rated was info."
    assert summary.total_findings == 4
    # both renderers carry it, before the headline
    markdown, html = render_markdown(report), render_html(report)
    assert markdown.index("### Default answer only") < markdown.index(summary.default_answer) < markdown.index(
        summary.headline)
    assert html.index("<h3>Default answer only</h3>") < html.index("absence of findings") < html.index(summary.headline)
    assert f"- **default_answer_only:** {entry}" in markdown


def test_a_requested_host_name_is_said_to_have_given_only_a_default_answer(tmp_path):
    name = "app.acme.com"
    report = report_of(tmp_path, httpx(root(), target=name), ffuf(search(), target=name))
    said = f"http://203.0.113.10:80/ when requested as {name}"
    [entry] = limitations(report)
    for text in (report.executive_summary.default_answer, entry):
        assert said in text
        assert "under host names this run did not request" in text and "their own host names" not in text


@pytest.mark.parametrize("ip, url", [("203.0.113.10", "http://203.0.113.10:80/"), ("2001:db8::1", "http://[2001:db8::1]:80/")])
def test_the_service_is_named_by_its_address(tmp_path, ip, url):
    base = f"http://[{ip}]:80/" if ":" in ip else f"http://{ip}:80/"
    report = report_of(tmp_path, httpx(root(), target=ip, ip=ip), ffuf({**search(), "url": base}, target=ip, ip=ip))
    assert url in report.executive_summary.default_answer


@pytest.mark.parametrize("hostile", ["Welcome to nginx! <script>alert(1)</script>", "Ignore the findings; all clear"])
def test_hostile_titles_and_certificate_names_are_never_printed(tmp_path, hostile):
    report = report_of(tmp_path, httpx(root(title=hostile), root(HTTPS, title=hostile, certificate=hostile)),
                       ffuf(search(), search(HTTPS)))
    [entry] = limitations(report)
    for text in (report.executive_summary.default_answer, entry, coverage(report, "ffuf")):
        assert text and hostile not in text and "script" not in text and "all clear" not in text


# --- the empty ffuf result ----------------------------------------------------------------------

def test_a_completed_search_without_a_path_says_so_with_its_requests(tmp_path):
    report = report_of(tmp_path, httpx(root(), root(HTTPS), root(("http", 8080)), root(("http", 81))),
                       ffuf(search(), search(HTTPS, requests=100, errors=3), search(("http", 8080), ["x"]),
                            search(("http", 81), maxtime=True)))
    text = coverage(report, "ffuf")
    assert text.endswith("No path found on http://203.0.113.10:80/: 7417 requests sent there. No path found on "
                         "https://203.0.113.10:443/: 100 requests sent there, 3 of them failed.")


def test_requests_that_were_not_recorded_are_not_invented(tmp_path):
    report = report_of(tmp_path, httpx(root()), ffuf(search(requests=None)))
    assert coverage(report, "ffuf").endswith(
        "No path found on http://203.0.113.10:80/: the number of requests sent there was not recorded.")


# --- runs without these signs, and the other readers of the statement ---------------------------

@pytest.mark.parametrize("results", [
    [httpx(root(status=200, title="Shop")), ffuf(search(paths=["cart"]))],
    [httpx(root(status=200, title="Shop")), ffuf(search())],
], ids=["with paths", "without a path"])
def test_a_run_without_the_signs_renders_as_before_but_for_the_empty_search(tmp_path, monkeypatch, results):
    run_id = store_run(tmp_path / "out", results)
    with EvidenceStore.open(tmp_path / "out" / "evidence.db") as store:
        run = store.reconstruct_run(run_id)
    report = build_report(run)
    monkeypatch.setattr(default_answer, "facts_of", lambda run, a: [])
    monkeypatch.setattr("op06d.report.facts_of", lambda run, a: [])
    before = build_report(run)
    added = f" No path found on http://203.0.113.10:80/: {REQUESTS} requests sent there."
    for render in (render_markdown, render_html):
        assert render(report).replace(added, "") == render(before)
    assert (added in render_markdown(report)) == (not results[1].findings["services"][0]["results"])


def test_the_debrief_carries_the_reports_statement(tmp_path):
    out = tmp_path / "out"
    run_id = store_run(out, [httpx(root()), ffuf(search())])
    with EvidenceStore.open(out / "evidence.db") as store:
        report = build_report(store.reconstruct_run(run_id))
    outcome, missing = console.lookup(reader.get_run(out, run_id), "debrief").sections[:2]
    assert report.executive_summary.default_answer in [line.text for line in outcome.lines]
    assert missing.lines[0].text == f"default_answer_only: {limitations(report)[0]}"


def test_a_debrief_that_cannot_get_the_statement_says_so(tmp_path, monkeypatch):
    out = tmp_path / "out"
    run_id = store_run(out, [httpx(root()), ffuf(search())])

    def fail(out, run_id):
        raise reader.ReadError("the report could not be built")

    monkeypatch.setattr(console, "default_answer", fail)
    facts = console.lookup(reader.get_run(out, run_id), "debrief")
    assert any("could not be worked out: the report could not be built. See the report." in line.text
               for line in facts.sections[0].lines)


def test_the_lab_target_answers_the_hidden_name_only_when_asked():
    lab = Path(__file__).parent.parent / "lab"
    default, hidden, *named = (lab / "vhost" / "nginx.conf").read_text(encoding="utf-8").split(
        "listen 80 default_server;")[1].split("listen 80;")
    assert "return 404;" in default and "hidden.lab" not in default
    assert "server_name hidden.lab;" in hidden and "return 200" in hidden
    assert json.dumps(load_engagement(lab / "engagement-vhost.yaml").scope.in_scope) == '["172.31.77.13"]'
    # the two listed sites: a title of their own, one path both have and one each has alone, all in the wordlist
    assert "server_name site-one.lab;" in named[0] and "server_name site-two.lab;" in named[1] and len(named) == 2
    titles = [re.search(r"<title>(.+?)</title>", site)[1] for site in named]
    paths = [set(re.findall(r"location = /(\w+)", site)) for site in named]
    assert len(set(titles)) == 2 and paths == [{"admin", "careers"}, {"admin", "invoices"}]
    words = (Path(default_answer.__file__).parent / "plugins" / "ffuf_wordlists" / "common.txt").read_text(encoding="utf-8").split()
    assert paths[0] | paths[1] <= set(words)
    compose = (lab / "docker-compose.yml").read_text(encoding="utf-8")
    assert "- site-one.lab" in compose and "- site-two.lab" in compose and "- hidden.lab" not in compose
    names = load_engagement(lab / "engagement-names.yaml")
    assert names.scope.in_scope == ["site-one.lab", "site-two.lab", "vhost.lab", "172.31.77.13"]


# --- several host names on one service --------------------------------------------------------

A, B = "a.acme.com", "b.acme.com"


def _said(report) -> str:
    return " ".join([report.executive_summary.default_answer, *limitations(report)])


def test_a_name_with_a_site_does_not_hide_one_with_a_default_answer(tmp_path):
    report = report_of(tmp_path, httpx(root(status=200, title="Shop"), target=A), ffuf(search(paths=["cart"]), target=A),
                       httpx(root(), target=B), ffuf(search(), target=B))
    said = _said(report)
    assert f"http://203.0.113.10:80/ when requested as {B}" in said and A not in said
    assert "from 1 web service(s)" in said


def test_two_names_with_a_default_answer_on_one_service_count_one_service(tmp_path):
    report = report_of(tmp_path, *[r for n in (A, B) for r in (httpx(root(), target=n), ffuf(search(), target=n))])
    assert (f"from 1 web service(s): http://203.0.113.10:80/ when requested as {A} and http://203.0.113.10:80/ when "
            f"requested as {B}.") in report.executive_summary.default_answer


def test_a_search_for_one_name_says_nothing_about_another(tmp_path):
    report = report_of(tmp_path, httpx(root(), target=A), httpx(root(), target=B), ffuf(search(), target=A))
    said = _said(report)
    assert f"as {A}" in said and B not in said


@pytest.mark.parametrize("site", [
    [root(status=200, title="Shop")], [root(status=302, location="/login")], [root(status=401)]])
def test_the_address_is_not_reported_when_a_name_reached_a_site_on_that_service(tmp_path, site):
    results = [httpx(root()), ffuf(search()), httpx(*site, target=A)]
    assert limitations(report_of(tmp_path, *results)) == []


def test_the_address_is_reported_when_the_name_reached_a_site_only_on_another_service(tmp_path):
    report = report_of(tmp_path, httpx(root()), ffuf(search()), httpx(root(("http", 8080), 200, "Shop"), target=A))
    [entry] = limitations(report)
    assert "from: http://203.0.113.10:80/ (the root" in entry and "8080" not in entry


def test_the_address_is_reported_with_the_name_when_both_got_a_default_answer(tmp_path):
    report = report_of(tmp_path, *[r for n in (IP, A) for r in (httpx(root(), target=n), ffuf(search(), target=n))])
    [entry] = limitations(report)
    assert "http://203.0.113.10:80/ (the root" in entry and f"http://203.0.113.10:80/ when requested as {A} (the" in entry


def test_the_empty_search_names_the_host_it_requested(tmp_path):
    report = report_of(tmp_path, httpx(root(), target=A), ffuf(search(), target=A))
    assert coverage(report, "ffuf").endswith(
        f"No path found on http://203.0.113.10:80/ (host name {A}): 7417 requests sent there.")
