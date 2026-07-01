import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from extractors import NormalizedResult
import parse_regression_results as pr


def _nr(failures, failed=None, total=None):
    return NormalizedResult(failures=failures,
                            counts={"failed": failed, "total": total},
                            source="extractor")


def test_compare_named_failures_regression_and_improvement():
    vuln = _nr({"a", "b"}, total=10)
    patched = _nr({"b", "c"}, total=10)
    out = pr.compare_results(vuln, patched)
    assert out["method"] == "failures"
    assert out["regressions"] == ["c"]      # fails on patched, passed on vuln
    assert out["improvements"] == ["a"]     # passed on patched, failed on vuln
    assert out["regression_count"] == 1
    assert out["common_failures"] == 1      # "b"
    assert out["confidence"] == "high"


def test_compare_named_failures_count_mismatch_low_confidence():
    vuln = _nr(set(), total=10)
    patched = _nr({"c"}, total=8)           # different test total
    out = pr.compare_results(vuln, patched)
    assert out["confidence"] == "low"
    assert any("total" in n for n in out["notes"])


def test_compare_counts_only_when_failures_unavailable():
    vuln = NormalizedResult(None, {"failed": 0, "total": 100}, "extractor")
    patched = NormalizedResult(None, {"failed": 3, "total": 100}, "extractor")
    out = pr.compare_results(vuln, patched)
    assert out["method"] == "counts"
    assert out["regression_count"] == 3
    assert out["regressions"] is None       # unnamed
    assert out["confidence"] == "low"


import json as _json


def _mkrun(root, project, cve, label, stamp, code, build, patch_stem="none",
           instr="clean", status="pass"):
    d = root / project / f"{project}-{cve}" / label / stamp
    d.mkdir(parents=True)
    (d / "result.json").write_text(_json.dumps({
        "project": project, "cve": cve, "code": code, "build": build,
        "instrumentation": instr, "patch_stem": patch_stem, "status": status,
        "steps": []}))
    return d


def test_discover_groups_and_selects_latest(tmp_path):
    _mkrun(tmp_path, "njs", "2022-28049", "vuln__none__clean__native",
           "06_15-100000", "vuln", "native")
    _mkrun(tmp_path, "njs", "2022-28049", "vuln__none__clean__native",
           "06_15-120000", "vuln", "native")     # newer; should win
    recs = pr.discover_runs(tmp_path)
    njs = [r for r in recs if r.project == "njs"]
    assert len(njs) == 1
    assert njs[0].run_dir.name == "06_15-120000"
    assert njs[0].code == "vuln" and njs[0].build == "native"


def test_build_failed_patch_surfaced_as_excluded(tmp_path):
    # a patched cell that failed to build (setup_error) must be surfaced as excluded,
    # not silently dropped; a skipped cell (intended no-op) must NOT be surfaced.
    _mkrun(tmp_path, "njs", "2022-1", "vuln__none__clean__native", "t", "vuln", "native")
    _mkrun(tmp_path, "njs", "2022-1", "patched__dev__clean__native", "t", "patched",
           "native", patch_stem="dev", status="setup_error")
    _mkrun(tmp_path, "njs", "2022-1", "patched__sk__clean__fuzzer", "t", "patched",
           "fuzzer", patch_stem="sk", status="skipped")
    cmp = pr.compare_cve(pr.discover_runs(tmp_path), "njs", "2022-1")
    excl = {(e["patch"], e["status"]) for e in cmp["excluded"]}
    assert ("dev", "setup_error") in excl                       # build-failed surfaced
    assert not any(e["patch"] == "sk" for e in cmp["excluded"])  # skipped not surfaced


def test_compare_cve_ranks_patches(tmp_path, monkeypatch):
    root = tmp_path
    _mkrun(root, "njs", "2022-28049", "vuln__none__clean__fuzzer", "t1", "vuln", "fuzzer")
    _mkrun(root, "njs", "2022-28049", "patched__dev__clean__fuzzer", "t1",
           "patched", "fuzzer", patch_stem="dev")
    _mkrun(root, "njs", "2022-28049", "patched__model__clean__fuzzer", "t1",
           "patched", "fuzzer", patch_stem="model")

    # stub extraction: vuln clean; dev introduces 0; model introduces 2 regressions
    def fake_extract(project, run_dir):
        name = Path(run_dir).parent.name
        if name.startswith("vuln"):
            return NormalizedResult(set(), {"total": 100}, "extractor")
        if "dev" in name:
            return NormalizedResult(set(), {"total": 100}, "extractor")
        return NormalizedResult({"x", "y"}, {"total": 100}, "extractor")
    monkeypatch.setattr(pr, "extract", fake_extract)

    recs = pr.discover_runs(root)
    cve = pr.compare_cve(recs, "njs", "2022-28049")
    ranking = cve["ranking"][("clean", "fuzzer")]
    assert ranking[0]["patch"] == "dev" and ranking[0]["regression_count"] == 0
    assert ranking[1]["patch"] == "model" and ranking[1]["regression_count"] == 2


def test_fidelity_native_vs_fuzzer(tmp_path, monkeypatch):
    root = tmp_path
    _mkrun(root, "njs", "2022-28049", "vuln__none__clean__native", "t", "vuln", "native")
    _mkrun(root, "njs", "2022-28049", "vuln__none__clean__fuzzer", "t", "vuln", "fuzzer")

    def fake_extract(project, run_dir):
        if "fuzzer" in Path(run_dir).parent.name:
            return NormalizedResult({"asan-only"}, {"total": 10}, "extractor")
        return NormalizedResult(set(), {"total": 10}, "extractor")
    monkeypatch.setattr(pr, "extract", fake_extract)

    recs = pr.discover_runs(root)
    fid = pr.fidelity_comparisons(recs, "njs", "2022-28049")
    nf = [c for c in fid if c["axis"] == "native_vs_fuzzer"]
    assert nf and nf[0]["regression_count"] == 1   # fuzzer adds "asan-only"


def test_skipped_run_excluded_from_comparisons(tmp_path, monkeypatch):
    # a skipped fuzzer cell (unsupported build mode) carries no test data and must
    # not create a spurious native_vs_fuzzer divergence against the real native run.
    root = tmp_path
    _mkrun(root, "libredwg", "2020-6614", "vuln__none__clean__native", "t", "vuln", "native")
    _mkrun(root, "libredwg", "2020-6614", "vuln__none__clean__fuzzer", "t", "vuln",
           "fuzzer", status="skipped")
    monkeypatch.setattr(pr, "extract",
                        lambda project, run_dir: NormalizedResult(set(), {"total": 50}, "extractor"))
    recs = pr.discover_runs(root)
    fid = pr.fidelity_comparisons(recs, "libredwg", "2020-6614")
    assert [c for c in fid if c["axis"] == "native_vs_fuzzer"] == []


def test_build_report_shape(tmp_path, monkeypatch):
    root = tmp_path
    _mkrun(root, "njs", "2022-28049", "vuln__none__clean__fuzzer", "t", "vuln", "fuzzer")
    _mkrun(root, "njs", "2022-28049", "patched__dev__clean__fuzzer", "t",
           "patched", "fuzzer", patch_stem="dev")
    monkeypatch.setattr(pr, "extract",
                        lambda p, d: NormalizedResult(set(), {"total": 5}, "extractor"))
    report = pr.build_report(root)
    assert report["summary"]["total_cves"] == 1
    rec = report["cves"][0]
    assert rec["project"] == "njs" and rec["cve"] == "2022-28049"
    assert "comparisons" in rec and "ranking_table" in rec


def test_render_table_default_and_detailed():
    report = {"cves": [{"project": "njs", "cve": "2022-28049",
        "comparisons": [{"patch": "dev", "instrumentation": "clean", "build": "fuzzer",
            "regression_count": 2, "improvement_count": 1, "regressions": ["x", "y"],
            "improvements": ["z"], "confidence": "high", "method": "failures",
            "common_failures": 3, "notes": []}],
        "ranking_table": [{"instrumentation": "clean", "build": "fuzzer",
            "ranked": [{"patch": "dev", "regression_count": 2}]}],
        "fidelity": [{"axis": "native_vs_fuzzer", "patch": "none",
            "regression_count": 0, "improvement_count": 2}]}]}
    default = pr.render_table(report, detailed=False)
    assert "njs" in default and "dev" in default and "2" in default
    assert "improv" not in default.lower()       # improvements hidden by default
    assert "fidelity" not in default.lower()     # fidelity hidden by default
    detailed = pr.render_table(report, detailed=True)
    assert "z" in detailed                        # improvement listed in detailed
    assert "2 differ (+0/-2)" in detailed         # fidelity total + breakdown


def test_default_results_root_env_override(tmp_path, monkeypatch):
    monkeypatch.setenv("DFW_REGRESSION_RESULTS_ROOT", str(tmp_path))
    assert pr.default_results_root() == tmp_path


def test_cli_writes_json_and_prints(tmp_path, monkeypatch, capsys):
    root = tmp_path / "rr"
    _mkrun(root, "njs", "2022-28049", "vuln__none__clean__fuzzer", "t", "vuln", "fuzzer")
    monkeypatch.setattr(pr, "extract",
                        lambda p, d: NormalizedResult(set(), {"total": 1}, "extractor"))
    out_json = tmp_path / "report.json"
    rc = pr.main(["--input", str(root), "--output", str(out_json)])
    assert rc == 0 and out_json.is_file()
    assert "njs" in capsys.readouterr().out


def test_cli_missing_root_errors(tmp_path):
    rc = pr.main(["--input", str(tmp_path / "does-not-exist")])
    assert rc == 1
