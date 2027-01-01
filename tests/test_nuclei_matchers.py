# SPDX-License-Identifier: AGPL-3.0-or-later
"""How nuclei results become findings: one per template, matcher, port and host
name, none lost, whatever the order of nuclei's output."""

from __future__ import annotations

import hashlib
import io
import itertools
import re

import pytest
from test_cli import FakeHttpxTool, FakeNmapTool, FakeNucleiTool, _write_engagement
from test_finding_merge import PHP_DETECTION, _gmp_result, _openvas

from op06d.activity import ActivityStream
from op06d.cli import run_engagement
from op06d.evidence import EvidenceStore
from op06d.finding_merge import load_finding_merge, merge_findings
from op06d.normalize import Provenance, Severity, normalize_nuclei, nuclei_key
from op06d.report import build_report, render_markdown
from op06d.report_render import render_html
from op06d.severity_mapping import load_severity_mapping

IP = "10.0.0.1"
NAME = "Wappalyzer Technology Detection"


def _hit(matcher="", url=f"http://{IP}", template="tech-detect", **kw):
    return {"template_id": template, "name": NAME, "severity": "info", "tags": ["tech"], "type": "http", "ip": IP,
            "host": IP, "matched_at": url, "matcher_name": matcher, "extracted": [], **kw}


def _found(*hits, hostname=None, mapping=None):
    raw = {"findings": list(hits), "target_hostname": hostname}
    return normalize_nuclei(raw, provenance=Provenance(engagement="e", scanner="nuclei"), severity_mapping=mapping)[0]


def _old_id(port, category="technology", key="tech-detect"):
    return hashlib.sha256("\x1f".join(("nuclei", IP, str(port), category, key)).encode()).hexdigest()[:16]


def _dump(findings):
    return sorted((f.model_dump(mode="json") for f in findings), key=lambda f: f["finding_id"])


THREE = [_hit("apache"), _hit("php"), _hit("jquery")]


def test_three_matchers_are_three_findings_named_in_their_titles():
    found = _found(*THREE)
    assert len({f.finding_id for f in found}) == 3
    assert [f.title for f in found] == [f"{NAME}: apache", f"{NAME}: php", f"{NAME}: jquery"]


def test_a_result_without_a_matcher_keeps_its_id_and_title():
    for empty in ("", None):
        [f] = _found(_hit(empty))
        assert f.finding_id == _old_id(80) and f.title == NAME
        assert set(f.evidence) == {"matched_at", "matcher_name", "extracted", "template_id"}


def test_one_matcher_on_two_paths_is_one_finding_with_both_urls():
    a = _hit("php", f"http://{IP}/b", extracted=["7.0", "x"])
    b = _hit("php", f"http://{IP}:80/a", extracted=["7.0", "8.1"], severity="low", cvss_score=3.1)
    c = _hit("php", f"http://{IP}/c", severity="info")
    [f] = _found(a, b, c)
    assert f.evidence["matched_at"] == f"http://{IP}/b"
    assert f.evidence["also_matched_at"] == [f"http://{IP}/c", f"http://{IP}:80/a"]
    assert f.evidence["extracted"] == ["7.0", "x", "8.1"]
    assert f.severity is Severity.LOW and f.cvss_score == 3.1
    for order in itertools.permutations((a, b, c)):
        assert _dump(_found(*order)) == _dump([f])


def test_http_and_https_with_several_matchers_lose_nothing():
    hits = [_hit(m, f"{s}://{IP}{p}") for s in ("http", "https") for m in ("apache", "php") for p in ("", "/x")]
    found = _found(*hits)
    assert sorted((f.asset.port, f.evidence["matcher_name"]) for f in found) == [
        (80, "apache"), (80, "php"), (443, "apache"), (443, "php")]
    assert sorted(u for f in found for u in [f.evidence["matched_at"], *f.evidence["also_matched_at"]]) == \
        sorted(h["matched_at"] for h in hits)


def test_two_host_names_and_two_ports_stay_apart():
    ids = {_found(_hit("php", f"http://{IP}:{p}"), hostname=n)[0].finding_id
           for n in ("a.example.test", "b.example.test") for p in (80, 5000)}
    assert len(ids) == 4


def test_a_suppressed_result_is_not_combined():
    hits = [_hit("php", suppressed={"reason": "r"}), _hit("php", f"http://{IP}/x")]
    [f] = _found(*hits)
    assert f.evidence["matched_at"] == f"http://{IP}/x" and "also_matched_at" not in f.evidence


def test_a_hostile_matcher_name_is_one_bounded_line_and_escaped(tmp_path):
    bad = "<script>x</script>\n\x1b[31m| " + "a" * 300
    [f] = _found(_hit(bad))
    assert f.title.startswith(f"{NAME}: <script>x</script> [31m| a") and f.title.endswith("...")
    assert f.title.isprintable() and len(f.title) <= len(NAME) + 2 + 80
    assert f.evidence["matcher_name"] == bad
    run, _ = _run(tmp_path, [_hit(bad)])
    assert "<script>x" not in render_html(build_report(run))
    assert f"{NAME}: <script>x</script> [31m\\| a" in render_markdown(build_report(run))


@pytest.mark.parametrize("matcher", ["", "password"])
def test_a_raised_finding_has_the_id_of_its_new_category(matcher):
    hit = _hit(matcher, f"{IP}:22", "ssh-auth-methods", type="javascript", extracted=['["password"]'], tags=["ssh"])
    other = {**hit, "matcher_name": "other", "extracted": []}
    for hits in ([hit, other], [other, hit]):
        [raised] = [f for f in _found(*hits, mapping=load_severity_mapping()) if f.severity is Severity.LOW]
        key = nuclei_key("ssh-auth-methods", matcher)
        assert raised.finding_id == _old_id(22, "misconfiguration", key)


def test_every_matcher_reaches_the_merge_whatever_the_order():
    rules, mapping = load_finding_merge(), load_severity_mapping()
    hits = [*THREE, _hit("nginx"), _hit("apache-http-server"), _hit("", template="php-detect"),
            _hit("php", f"http://{IP}/x")]
    scanned = _openvas(_gmp_result("PHP Detection Consolidation", n=1, host=IP, **PHP_DETECTION))
    want = None
    for shift in range(len(hits)):
        for order in (hits[shift:] + hits[:shift], (hits[shift:] + hits[:shift])[::-1]):
            found = _found(*order, mapping=mapping)
            groups = merge_findings([*found, *scanned], rules)
            assert sorted((g.product, len(g.member_ids)) for g in groups) == [("Apache HTTP Server", 2), ("PHP", 3)]
            got = (_dump(found), groups)
            want = want or got
            assert got == want


# --- a whole run --------------------------------------------------------------------------

class Hits(FakeNucleiTool):
    def __init__(self, hits):
        super().__init__()
        self.hits = hits

    def run(self, target, parameters, *, hostname=None, deadline=None):
        out = super().run(target, parameters, hostname=hostname, deadline=deadline)
        out.findings["findings"] = [{**h, "ip": target} for h in self.hits]
        out.findings["summary"]["findings"] = len(self.hits)
        return out


def _run(tmp_path, hits, name="out"):
    path = _write_engagement(tmp_path / f"{name}.yaml", in_scope=[IP])
    stream = ActivityStream(io.StringIO())
    summary = run_engagement(path, tmp_path / name, tools=[FakeNmapTool(), FakeHttpxTool(), Hits(hits)],
                             resolver=lambda host: [IP], non_interactive=True, run_now=True, activity=stream)
    stream.close()
    with EvidenceStore.open(summary.evidence_db_path) as store:
        return store.reconstruct_run(summary.run_id), stream.out.getvalue()


def _shown(run):
    return [(v.finding_id, v.title, v.severity, v.evidence) for g in build_report(run).findings.groups
            for v in g.findings]


def test_the_store_the_report_and_the_done_line_have_every_finding(tmp_path):
    hits = [*THREE, _hit("php", f"http://{IP}/x"), _hit("php", f"https://{IP}")]
    run, lines = _run(tmp_path, hits)
    stored = [f for f in run.findings if f.source_tool == "nuclei"]
    assert len(stored) == 4
    done = re.search(r"done .* nuclei ok .*findings: info=(\d+)", lines)
    assert done and int(done.group(1)) == len(stored)
    md = render_markdown(build_report(run))
    for title in ("apache", "php", "jquery"):
        assert f"{NAME}: {title}" in md
    assert f"http://{IP}/x" in md
    again, _ = _run(tmp_path, hits[::-1], "again")
    assert _shown(run) and _shown(again) == _shown(run)
