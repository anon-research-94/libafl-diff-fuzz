# tests/test_repeat_probe.py
import subprocess
import sys
from pathlib import Path
import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import repeat_probe as rp  # noqa: E402
import regression_run as rr  # noqa: E402


def test_probe_root_isolated_from_results(monkeypatch):
    monkeypatch.delenv("DFW_REGRESSION_PROBE_ROOT", raising=False)
    pr, res = rp.probe_root().resolve(), rr.results_root().resolve()
    assert pr != res
    assert res not in pr.parents and pr not in res.parents   # neither contains the other
    assert pr.name == "regression-probe"


def test_probe_root_env_override(monkeypatch):
    monkeypatch.setenv("DFW_REGRESSION_PROBE_ROOT", "/tmp/probe-x")
    assert rp.probe_root() == Path("/tmp/probe-x")


def test_probe_run_dir_under_probe_root(monkeypatch):
    monkeypatch.setenv("DFW_REGRESSION_PROBE_ROOT", "/tmp/probe-x")
    assert rp.probe_run_dir("njs", "2026_06_21-010203") == Path("/tmp/probe-x/njs/2026_06_21-010203")


def test_probe_container_name():
    assert rp.probe_container("libjpeg-turbo") == "regprobe-libjpeg-turbo"


def test_pick_probe_cve_first_sorted(monkeypatch, tmp_path):
    proj = tmp_path / "njs"
    for cve in ["2022-34029", "2021-46462"]:
        (proj / f"njs-{cve}").mkdir(parents=True)
    monkeypatch.setattr(rp, "CONFIGS_ROOT", tmp_path)
    assert rp.pick_probe_cve("njs") == "2021-46462"   # sorted -> earliest first


def test_gpac_excluded_from_suite_projects():
    assert "gpac" not in rp.SUITE_PROJECTS and "njs" in rp.SUITE_PROJECTS


def _stub_runner(monkeypatch, tmp_path, exec_calls, fail_cmd=None):
    """Wire repeat_probe's reused helpers to fakes; record every exec command."""
    monkeypatch.setenv("DFW_REGRESSION_PROBE_ROOT", str(tmp_path / "probe"))
    monkeypatch.setattr(rp, "load_registry", lambda p: {
        "build": {"native": {"commands": ["./configure", "make"]}},
        "pre_test_commands": ["echo pre"],
        "test_commands": ["run-tests"]})
    monkeypatch.setattr(rp, "resolve_cve_dir", lambda p, c: tmp_path)
    monkeypatch.setattr(rp, "pick_build_config", lambda d: tmp_path / "bc.toml")
    monkeypatch.setattr(rp, "_load_toml", lambda p: {"source": {"src_dir": "/src/x"}})
    monkeypatch.setattr(rp, "_docker",
                        lambda args, **k: subprocess.CompletedProcess(args, 0, "", ""))
    removed = []
    monkeypatch.setattr(rp, "_remove_container", lambda c: removed.append(c))

    def fake_exec(ctr, workdir, command, log_path, timeout):
        exec_calls.append(command)
        Path(log_path).write_text(f"ran: {command}\n")
        return (1 if command == fail_cmd else 0), 0.1
    monkeypatch.setattr(rp, "_docker_exec_capture", fake_exec)
    return removed


def test_probe_one_builds_once_then_n_test_runs(monkeypatch, tmp_path):
    calls = []
    removed = _stub_runner(monkeypatch, tmp_path, calls)
    meta = rp.probe_one("x", "2020-1", runs=3)
    assert meta["status"] == "ok"
    assert calls.count("./configure") == 1 and calls.count("make") == 1   # built once
    assert calls.count("echo pre") == 1                                   # pretest once
    assert calls.count("run-tests") == 3                                  # N test runs
    out = rp.probe_run_dir("x", meta["stamp"])
    assert sorted(p.name for p in out.glob("iter_*")) == ["iter_00", "iter_01", "iter_02"]
    assert (out / "iter_00" / "test_00.log").is_file()
    assert (out / "probe_meta.json").is_file()
    assert removed == ["regprobe-x"]                                      # torn down


def test_probe_one_build_failure_short_circuits(monkeypatch, tmp_path):
    calls = []
    removed = _stub_runner(monkeypatch, tmp_path, calls, fail_cmd="make")
    meta = rp.probe_one("x", "2020-1", runs=3)
    assert meta["status"] == "build_failed"
    assert calls.count("run-tests") == 0          # never reached the test loop
    assert removed == ["regprobe-x"]              # still torn down


def test_probe_one_pretest_failure_short_circuits(monkeypatch, tmp_path):
    calls = []
    removed = _stub_runner(monkeypatch, tmp_path, calls, fail_cmd="echo pre")
    meta = rp.probe_one("x", "2020-1", runs=3)
    assert meta["status"] == "setup_error"
    assert calls.count("run-tests") == 0          # never reached the test loop
    assert removed == ["regprobe-x"]              # still torn down


def test_parse_args_all_default_runs_and_jobs():
    a = rp.parse_args(["--all"])
    assert a.all and a.runs == rp.DEFAULT_RUNS and a.jobs == 8


def test_parse_args_project_repeatable():
    a = rp.parse_args(["--project", "njs", "--project", "jq", "-n", "5"])
    assert a.project == ["njs", "jq"] and a.runs == 5


def test_main_all_runs_each_project_once(monkeypatch, capsys):
    seen = []
    monkeypatch.setattr(rp, "probe_one",
                        lambda p, cve, runs, **k: (seen.append(p) or
                                                   {"status": "ok", "stamp": "S"}))
    monkeypatch.setattr(rp, "SUITE_PROJECTS", ["njs", "jq"])
    assert rp.main(["--all", "--jobs", "1"]) == 0
    assert sorted(seen) == ["jq", "njs"]
    assert "probe summary" in capsys.readouterr().out


def test_main_all_with_cve_is_rejected():
    with pytest.raises(SystemExit, match="--cve cannot be combined"):
        rp.main(["--all", "--cve", "2020-1"])
