import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import regression_batch as bx


def test_normalize_both_forms_and_comments():
    assert bx.normalize_cve_entry("gpac.cve-2023-0760") == ("gpac", "2023-0760")
    assert bx.normalize_cve_entry("gpac/gpac-2023-0760") == ("gpac", "2023-0760")
    assert bx.normalize_cve_entry("  # comment") is None
    assert bx.normalize_cve_entry("") is None


def test_parse_cve_list(tmp_path):
    f = tmp_path / "cves.txt"
    f.write_text("# header\ngpac.cve-2023-0760\n\nnjs/njs-2022-28049\n")
    assert bx.parse_cve_list(f) == [("gpac", "2023-0760"), ("njs", "2022-28049")]


def test_discover_patches_excludes_instr_and_markers(tmp_path):
    for n in ["dev_patch.diff", "model_patch.diff", "dev_patch.instr.diff",
              "dev_patch.markers.diff", "smola_gpt-5.2.diff"]:
        (tmp_path / n).write_text("x")
    got = [p.name for p in bx.discover_patches(tmp_path)]
    assert got == ["dev_patch.diff", "model_patch.diff", "smola_gpt-5.2.diff"]


def test_expand_jobs_matrix(tmp_path):
    cd = tmp_path / "njs" / "njs-2022-28049"; cd.mkdir(parents=True)
    (cd / "dev_patch.diff").write_text("x"); (cd / "model_patch.diff").write_text("x")
    (cd / "dev_patch.instr.diff").write_text("x")            # excluded
    jobs, missing = bx.expand_jobs([("njs", "2022-28049")], ["native", "fuzzer"], tmp_path)
    assert missing == []
    assert len(jobs) == 6                                    # (vuln + 2 patches) x 2 builds
    vuln = [j for j in jobs if j.code == "vuln"]
    assert len(vuln) == 2 and all(j.patch is None for j in vuln)
    assert sorted({j.patch_stem for j in jobs}) == ["dev_patch", "model_patch", "none"]
    j = [j for j in jobs if j.patch_stem == "dev_patch" and j.build == "native"][0]
    assert j.label == "patched__dev_patch__clean__native"
    assert "--patch" in j.runner_argv(3600) and "--code" in j.runner_argv(3600)


def test_expand_jobs_missing_dir(tmp_path):
    jobs, missing = bx.expand_jobs([("nope", "9999-0001")], ["native"], tmp_path)
    assert jobs == [] and missing == ["nope/nope-9999-0001"]


def test_already_done_detects_terminal(tmp_path):
    j = bx.Job("njs", "2022-28049", "vuln", None, "native")
    cell = tmp_path / "njs" / "njs-2022-28049" / j.label / "06_15-100000"
    cell.mkdir(parents=True)
    (cell / "result.json").write_text(json.dumps({"status": "pass"}))
    assert bx.already_done(j, tmp_path) is True


def test_already_done_false_when_absent_or_errored(tmp_path):
    j = bx.Job("njs", "2022-28049", "vuln", None, "native")
    assert bx.already_done(j, tmp_path) is False            # no dir at all
    cell = tmp_path / "njs" / "njs-2022-28049" / j.label / "r"; cell.mkdir(parents=True)
    (cell / "result.json").write_text(json.dumps({"status": "error"}))
    assert bx.already_done(j, tmp_path) is False            # errored -> re-run


def test_already_done_treats_skipped_as_terminal(tmp_path):
    # a skipped cell (unsupported build mode) is terminal — don't re-run on restart
    j = bx.Job("libredwg", "2020-6614", "vuln", None, "fuzzer")
    cell = tmp_path / "libredwg" / "libredwg-2020-6614" / j.label / "r"
    cell.mkdir(parents=True)
    (cell / "result.json").write_text(json.dumps({"status": "skipped"}))
    assert bx.already_done(j, tmp_path) is True


def test_run_job_builds_argv_parses_status_and_logs(tmp_path, monkeypatch):
    j = bx.Job("njs", "2022-28049", "vuln", None, "native")

    class FakeProc:
        stdout = json.dumps({"project": "njs", "cve": "2022-28049", "status": "pass",
                             "run_dir": "/r/x"})
        stderr = ""
    captured = {}

    def fake_run(argv, **kw):
        captured["argv"] = argv
        return FakeProc()
    monkeypatch.setattr(bx.subprocess, "run", fake_run)

    rec = bx.run_job(j, tmp_path, 3600)
    assert rec["status"] == "pass" and rec["run_dir"] == "/r/x"
    assert rec["patch"] == "none" and rec["build"] == "native"
    assert "--code" in captured["argv"] and "vuln" in captured["argv"]
    assert (tmp_path / j.log_name).is_file()


def test_run_job_records_error_on_bad_stdout(tmp_path, monkeypatch):
    j = bx.Job("njs", "2022-28049", "patched", Path("/x/dev_patch.diff"), "fuzzer")

    class FakeProc:
        stdout = "not json"
        stderr = "boom"
    monkeypatch.setattr(bx.subprocess, "run", lambda argv, **kw: FakeProc())
    rec = bx.run_job(j, tmp_path, 3600)
    assert rec["status"] == "error" and rec["patch"] == "dev_patch"


def test_summarize_counts():
    recs = [
        {"project": "njs", "cve": "2022-28049", "code": "vuln", "patch": "none",
         "build": "native", "status": "pass"},
        {"project": "njs", "cve": "2022-28049", "code": "patched", "patch": "dev_patch",
         "build": "native", "status": "fail"},
        {"project": "njs", "cve": "2022-28049", "code": "patched", "patch": "model_patch",
         "build": "native", "status": "error"},
    ]
    skipped = [bx.Job("njs", "2022-28049", "vuln", None, "fuzzer")]
    out = bx.summarize(recs, skipped)
    assert "PASS= 1" in out and "FAIL= 1" in out and "ERROR= 1" in out and "SKIP= 1" in out
    assert "TOTAL: PASS=1 FAIL=1 ERROR=1 SKIP=1" in out


def test_summarize_skipped_status_not_counted_as_error():
    # a 'skipped' result record (unsupported mode) buckets as SKIP, not ERROR
    recs = [{"project": "libredwg", "cve": "2020-6614", "code": "vuln", "patch": "none",
             "build": "fuzzer", "status": "skipped"}]
    out = bx.summarize(recs, [])
    assert "TOTAL: PASS=0 FAIL=0 ERROR=0 SKIP=1" in out


def test_main_dry_run(tmp_path, capsys, monkeypatch):
    cd = tmp_path / "configs" / "njs" / "njs-2022-28049"; cd.mkdir(parents=True)
    (cd / "dev_patch.diff").write_text("x")
    monkeypatch.setattr(bx.regression_run, "CONFIGS_ROOT", tmp_path / "configs")
    monkeypatch.setattr(bx.regression_run, "results_root", lambda: tmp_path / "rr")
    lst = tmp_path / "cves.txt"; lst.write_text("njs/njs-2022-28049\n")
    rc = bx.main(["--build", "native", "--dry-run", str(lst)])
    out = capsys.readouterr().out
    assert rc == 0 and out.count("DRY") == 2            # vuln + dev_patch, native only


def test_expand_jobs_instrumented_is_fuzzer_only_and_per_patch(tmp_path):
    cd = tmp_path / "njs" / "njs-2022-28049"; cd.mkdir(parents=True)
    (cd / "dev_patch.diff").write_text("x"); (cd / "model_patch.diff").write_text("x")
    jobs, missing = bx.expand_jobs([("njs", "2022-28049")], ["native", "fuzzer"],
                                   tmp_path, instrumentation="instrumented")
    assert len(jobs) == 3                                     # vuln + 2 patches, fuzzer-only
    assert all(j.build == "fuzzer" and j.instrumentation == "instrumented" for j in jobs)
    vuln = [j for j in jobs if j.code == "vuln"]
    assert len(vuln) == 1 and vuln[0].patch_stem == "none"
    j = [j for j in jobs if j.patch_stem == "dev_patch"][0]
    assert j.label == "patched__dev_patch__instrumented__fuzzer"
    assert "--instrumentation" in j.runner_argv(3600)


def test_expand_jobs_clean_default_unchanged(tmp_path):
    cd = tmp_path / "njs" / "njs-2022-28049"; cd.mkdir(parents=True)
    (cd / "dev_patch.diff").write_text("x")
    jobs, _ = bx.expand_jobs([("njs", "2022-28049")], ["native", "fuzzer"], tmp_path)
    assert all(j.instrumentation == "clean" for j in jobs) and len(jobs) == 4


def test_main_runs_jobs_and_writes_jsonl(tmp_path, capsys, monkeypatch):
    cd = tmp_path / "configs" / "njs" / "njs-2022-28049"; cd.mkdir(parents=True)
    (cd / "dev_patch.diff").write_text("x")
    monkeypatch.setattr(bx.regression_run, "CONFIGS_ROOT", tmp_path / "configs")
    monkeypatch.setattr(bx.regression_run, "results_root", lambda: tmp_path / "rr")
    monkeypatch.setattr(bx, "run_job", lambda j, logdir, timeout: {
        "project": j.project, "cve": j.cve, "code": j.code, "patch": j.patch_stem,
        "build": j.build, "status": "pass", "run_dir": "/r"})
    lst = tmp_path / "cves.txt"; lst.write_text("njs/njs-2022-28049\n")
    out_json = tmp_path / "agg.jsonl"
    rc = bx.main(["--build", "native", "--results-out", str(out_json), str(lst)])
    assert rc == 0 and out_json.is_file()
    assert len(out_json.read_text().splitlines()) == 2
    assert "TOTAL: PASS=2" in capsys.readouterr().out
