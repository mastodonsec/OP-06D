# SPDX-License-Identifier: AGPL-3.0-or-later
"""Several host names behind one address: each listed name is scanned, stored
and reported on its own, and a run stored in the older form is read as stored."""

from __future__ import annotations

import pytest
from test_cli import FakeFfufTool, FakeHttpxTool, FakeNmapTool, FakeNucleiTool, _write_engagement
from test_finding_merge import PHP_DETECTION, _gmp_result, _openvas

from op06d.cli import run_engagement
from op06d.engagement import load_engagement
from op06d.evidence import EvidenceStore
from op06d.finding_merge import load_finding_merge, merge_findings
from op06d.normalize import Provenance, host_name_key, normalize
from op06d.report import build_report, render_markdown
from op06d.report_render import render_html
from op06d.tools import Outcome

IP = "203.0.113.5"
A, B = "a.example.test", "b.example.test"


class SitesHttpx(FakeHttpxTool):
    """httpx where only the names in ``sites`` answer."""

    def __init__(self, *sites):
        super().__init__()
        self.sites = sites

    def run(self, target, parameters, *, hostname=None, deadline=None, open_ports=()):
        out = super().run(target, parameters, hostname=hostname, deadline=deadline, open_ports=open_ports)
        if (hostname or target) not in self.sites:
            out.findings["results"] = [{"answered": False, "port": p, "url": f"http://{target}:{p}", "error": "no answer"}
                                       for p in open_ports]
        return out


def _run(tmp_path, in_scope, *, mode=None, httpx=None, name="out"):
    path = _write_engagement(tmp_path / f"{name}.yaml", in_scope=in_scope, name_and_ip=mode)
    ffuf = FakeFfufTool()
    summary = run_engagement(path, tmp_path / name, tools=[FakeNmapTool(), httpx or FakeHttpxTool(), ffuf, FakeNucleiTool()],
                             resolver=lambda host: [IP], non_interactive=True, run_now=True)
    with EvidenceStore.open(summary.evidence_db_path) as store:
        run = store.reconstruct_run(summary.run_id)
    return run, build_report(run), ffuf


def _ids(run, tool):
    return {f.hostname: f.finding_id for f in run.findings if f.source_tool == tool}


# --- the toolbox ----------------------------------------------------------------------------

def test_ffuf_is_refused_for_the_name_httpx_confirmed_nothing_for_and_runs_for_the_other(tmp_path):
    run, report, ffuf = _run(tmp_path, [A, B], httpx=SitesHttpx(B))
    assert [c[2] for c in ffuf.calls] == [B]
    [refused] = [a for a in run.actions if a.outcome == Outcome.DENIED.value]
    assert (refused.tool, refused.target) == ("ffuf", A)
    assert refused.gate_reason == (f"deny: no_http_services: httpx confirmed no HTTP(S) service on {A} ({IP}) in this "
                                   "run, so ffuf had nothing to work on there")
    [entry] = [i.detail for i in report.limitations.issues if i.kind == "ffuf_not_run"]
    assert A in entry and B not in entry


def test_what_httpx_confirmed_for_the_address_does_not_serve_a_name(tmp_path):
    run, _, ffuf = _run(tmp_path, [A, IP], mode="both", httpx=SitesHttpx(IP))
    assert [c[2] for c in ffuf.calls] == [None]


def test_names_are_compared_without_case_or_a_trailing_dot():
    assert host_name_key("App.Example.Test.") == host_name_key("app.example.test") == "app.example.test"
    assert host_name_key(None) is None and host_name_key("") is None


# --- finding IDs ------------------------------------------------------------------------------

def test_the_same_path_on_two_names_is_two_findings_in_the_store_and_the_report(tmp_path):
    run, report, _ = _run(tmp_path, [A, B])
    for tool in ("httpx", "ffuf", "nuclei"):
        ids = _ids(run, tool)
        assert set(ids) == {A, B} and ids[A] != ids[B]
    assert len([f for f in run.findings if f.source_tool == "nmap"]) == 1
    for text in (render_markdown(report), render_html(report)):
        for finding_id in _ids(run, "ffuf").values():
            assert finding_id in text
        assert f"{A}/{IP}:80" in text and f"{B}/{IP}:80" in text


def test_the_id_of_a_name_does_not_change_when_another_name_is_added(tmp_path):
    alone, _, _ = _run(tmp_path, [A], name="alone")
    more, _, _ = _run(tmp_path, [B, A, IP], mode="both", name="more")
    for tool in ("httpx", "ffuf", "nuclei"):
        assert _ids(more, tool)[A] == _ids(alone, tool)[A]
        assert len(set(_ids(more, tool).values())) == 3


def _nuclei_id(hostname, *, kind="http", matched_at=f"http://{IP}"):
    entry = {"template_id": "t", "name": "T", "severity": "info", "tags": ["tech"], "ip": IP, "matched_at": matched_at}
    if kind is not None:
        entry["type"] = kind
    findings = {"scanner": "nuclei", "findings": [entry]}
    if hostname:
        findings["target_hostname"] = hostname
    prov = Provenance(engagement="e", scanner="nuclei", scanned_ip=IP)
    [finding] = normalize("nuclei", findings, provenance=prov).findings
    return finding.finding_id


@pytest.mark.parametrize("kind, matched_at, per_name", [
    ("http", f"http://{IP}", True), ("headless", f"http://{IP}", True), (None, f"https://{IP}:8443/x", True),
    ("tcp", f"{IP}:22", False), ("ssl", f"{IP}:443", False), ("javascript", f"{IP}:22", False), (None, f"{IP}:22", False)])
def test_a_nuclei_id_has_the_name_only_for_web_results(kind, matched_at, per_name):
    ids = {n: _nuclei_id(n, kind=kind, matched_at=matched_at) for n in (A, B, None)}
    assert len(set(ids.values())) == (3 if per_name else 1)
    assert _nuclei_id(A.upper() + ".", kind=kind, matched_at=matched_at) == ids[A]


def test_a_finding_about_the_address_seen_through_two_names_lists_both(tmp_path):
    class Ssh(FakeNucleiTool):
        def run(self, target, parameters, *, hostname=None, deadline=None):
            out = super().run(target, parameters, hostname=hostname)
            out.findings["findings"][0].update(type="tcp", matched_at=f"{IP}:22")
            return out

    path = _write_engagement(tmp_path / "e.yaml", in_scope=[A, B])
    summary = run_engagement(path, tmp_path / "out", tools=[FakeNmapTool(), FakeHttpxTool(), FakeFfufTool(), Ssh()],
                             resolver=lambda host: [IP], non_interactive=True, run_now=True)
    with EvidenceStore.open(summary.evidence_db_path) as store:
        report = build_report(store.reconstruct_run(summary.run_id))
    text = render_markdown(report)
    assert f"{A}, {B}/{IP}:22" in text


# --- merging ------------------------------------------------------------------------------------

def test_one_product_on_two_names_merges_into_one_finding_that_lists_both(tmp_path):
    class Php(FakeNucleiTool):
        def run(self, target, parameters, *, hostname=None, deadline=None):
            out = super().run(target, parameters, hostname=hostname)
            out.findings["findings"][0].update(template_id="php-detect", name="PHP Detect")
            return out

    path = _write_engagement(tmp_path / "e.yaml", in_scope=[A, B])
    summary = run_engagement(path, tmp_path / "out", tools=[FakeNmapTool(), FakeHttpxTool(), FakeFfufTool(), Php()],
                             resolver=lambda host: [IP], non_interactive=True, run_now=True)
    with EvidenceStore.open(summary.evidence_db_path) as store:
        report = build_report(store.reconstruct_run(summary.run_id))
    views = [f for g in report.findings.groups for f in g.findings]
    [merged] = [f for f in views if f.members]
    assert merged.hostname == f"{A}, {B}" and {m.hostname for m in merged.members} == {A, B}
    for text in (render_markdown(report), render_html(report)):
        assert f"{A}, {B}/{IP}:80" in text


def test_two_names_with_one_product_merge_with_openvas_on_the_port():
    def php(name):
        findings = {"scanner": "nuclei", "target_hostname": name, "findings": [
            {"template_id": "php-detect", "name": "PHP Detect", "severity": "info", "tags": ["tech"], "type": "http",
             "ip": IP, "matched_at": f"http://{IP}"}]}
        return normalize("nuclei", findings, provenance=Provenance(engagement="e", scanner="nuclei", scanned_ip=IP)).findings

    found = [*php(A), *php(B), *_openvas(_gmp_result("PHP Detection Consolidation", n=1, host=IP, **PHP_DETECTION))]
    [group] = merge_findings(found, load_finding_merge())
    assert group.title == "PHP 7.0.30 detected" and set(group.member_ids) == {f.finding_id for f in found}


# --- the report -----------------------------------------------------------------------------------

def _vhost_entries(report):
    return [i.detail for i in report.limitations.issues if i.kind == "default_vhost_not_scanned"]


def test_one_limitation_per_ip_names_all_the_tools(tmp_path):
    _, report, _ = _run(tmp_path, [A, B, IP])
    [entry] = _vhost_entries(report)
    assert entry.startswith(f"{IP}: httpx, ffuf and nuclei scanned {A}, {B} on this address, ")
    [group] = report.scope.address_groups
    assert group.summary == (f"{A}, {B}, {IP} share {IP}: nmap {IP}, once (as {A}); httpx {A}, {B}; ffuf {A}, {B}; "
                             f"nuclei {A}, {B}")


def _old_group(**change):
    return {"address": IP, "entries": [A, B, IP], "nmap_target": A, "covering_range": None, "httpx_target": A,
            "ffuf_target": A, "nuclei_targets": [A, B], "skipped_ips": [IP], **change}


def _old_report(tmp_path, *groups):
    store_dir = tmp_path / "old"
    store_dir.mkdir()
    eng = load_engagement(_write_engagement(tmp_path / "old.yaml", in_scope=[A, B, IP]))
    store = EvidenceStore(store_dir / "evidence.db")
    run_id = store.start_run(eng)
    store.record_address_plan(run_id, {"name_and_ip": "once", "groups": list(groups)})
    store.finish_run(run_id, status="completed")
    return build_report(store.reconstruct_run(run_id))


def test_a_run_stored_with_one_httpx_and_ffuf_target_is_reported_as_it_ran(tmp_path):
    report = _old_report(tmp_path, _old_group())
    [group] = report.scope.address_groups
    assert group.summary == (f"{A}, {B}, {IP} share {IP}: nmap {IP}, once (as {A}); httpx {IP}, once (as {A}); "
                             f"ffuf {IP}, once (as {A}); nuclei {A}, {B}")
    assert group.entry_targets == [A, B]
    note = report.scope.address_note
    assert "once by httpx" in note and "once by ffuf" in note
    assert "With intensity.name_and_ip: once, nuclei scanned each listed hostname" in note
    [entry] = _vhost_entries(report)
    assert entry.startswith(f"{IP}: nuclei scanned {A}, {B} on this address")
    assert "httpx" not in entry and "ffuf" not in entry


def test_an_old_nested_range_is_said_to_be_scanned_by_nmap_only(tmp_path):
    nested = _old_group(address="203.0.113.0/28", entries=["203.0.113.0/28"], nmap_target=None, httpx_target=None,
                        ffuf_target=None, nuclei_targets=[], skipped_ips=[], covering_range="203.0.113.0/24")
    [group] = _old_report(tmp_path, nested).scope.address_groups
    assert group.summary == "203.0.113.0/28: nmap scanned as part of 203.0.113.0/24"


def test_a_redirect_on_one_name_is_told_apart_from_another_name(tmp_path):
    class Redirects(FakeHttpxTool):
        def run(self, target, parameters, *, hostname=None, deadline=None, open_ports=()):
            out = super().run(target, parameters, hostname=hostname, deadline=deadline, open_ports=open_ports)
            for r in out.findings["results"]:
                r.update(status_code=302, location="/login")
            return out

    _, both, _ = _run(tmp_path, [A, B], httpx=Redirects(), name="two")
    details = [i.detail for i in both.limitations.issues if i.kind == "redirect_not_followed"]
    assert any(A in d for d in details)
    _, alone, _ = _run(tmp_path, [A], httpx=Redirects(), name="one")
    assert not any(A in i.detail for i in alone.limitations.issues if i.kind == "redirect_not_followed")
