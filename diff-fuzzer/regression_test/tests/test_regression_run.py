"""Unit tests for regression_run.py pure logic (no Docker)."""
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))  # regression_test/
import regression_run as rr  # noqa: E402


# ── resolve_build_action ───────────────────────────────────────────────────────

def test_build_action_native_with_commands():
    reg = {"harness_type": "prebuilt", "build": {"native": {"commands": ["./configure", "make"]}}}
    assert rr.resolve_build_action(reg, "native") == ("commands", ["./configure", "make"])


def test_build_action_prebuilt_fuzzer_uses_build_harness():
    assert rr.resolve_build_action({"harness_type": "prebuilt"}, "fuzzer") == ("build_harness",)


def test_build_action_default_harness_type_is_prebuilt():
    assert rr.resolve_build_action({}, "fuzzer") == ("build_harness",)


def test_build_action_rebuild_from_source_never_builds():
    reg = {"harness_type": "rebuild_from_source",
           "build": {"fuzzer": {"config_files": {"regression.rb": "..."}},
                     "native": {"config_files": {"regression.rb": "..."}}}}
    assert rr.resolve_build_action(reg, "fuzzer") == ("none",)
    assert rr.resolve_build_action(reg, "native") == ("none",)


def test_build_action_prebuilt_native_without_commands_is_none():
    assert rr.resolve_build_action({"harness_type": "prebuilt"}, "native") == ("none",)


# ── unsupported build modes (clean skip, e.g. libredwg fuzzer) ──────────────────

def test_unsupported_build_mode_predicate():
    reg = {"unsupported_build_modes": ["fuzzer"]}
    assert rr.is_unsupported_mode(reg, "fuzzer") is True
    assert rr.is_unsupported_mode(reg, "native") is False
    assert rr.is_unsupported_mode({}, "fuzzer") is False


def test_libredwg_registry_marks_fuzzer_unsupported():
    # libredwg fuzzer build strips the tested API (#ifndef __AFL_COMPILER) -> skip.
    reg = rr.load_registry("libredwg")
    assert rr.is_unsupported_mode(reg, "fuzzer") is True
    assert rr.is_unsupported_mode(reg, "native") is False


def test_config_key_is_safe_rejects_escape():
    assert rr.config_key_is_safe("regression.rb") is True
    assert rr.config_key_is_safe("sub/dir/conf.rb") is True
    assert rr.config_key_is_safe("/etc/passwd") is False
    assert rr.config_key_is_safe("../../escape") is False


# ── derive_label / derive_container ─────────────────────────────────────────────

def test_derive_label():
    assert rr.derive_label("vuln", "none", "clean", "native") == "vuln__none__clean__native"
    assert (rr.derive_label("patched", "model_patch", "instrumented", "fuzzer")
            == "patched__model_patch__instrumented__fuzzer")


def test_derive_container_includes_cve_and_patch():
    c = rr.derive_container("gpac", "2023-0760", "vuln", "none", "clean", "native")
    assert c.startswith("regtest-gpac-0760-vuln-none-clean-native")
    assert len(c) <= 55


def test_derive_container_unique_per_patch():
    # different candidate patches of the same cve+build must NOT collide (else
    # parallel runs share a container name and stomp on each other)
    a = rr.derive_container("gpac", "2023-0760", "patched", "dev_patch", "clean", "native")
    b = rr.derive_container("gpac", "2023-0760", "patched", "model_patch", "clean", "native")
    assert a != b


def test_derive_container_unique_across_build_for_long_patch():
    # a long patch stem must not truncate native/fuzzer into the same name
    a = rr.derive_container("gpac", "2023-0760", "patched", "agenticrepair_gpt-5.2", "clean", "native")
    b = rr.derive_container("gpac", "2023-0760", "patched", "agenticrepair_gpt-5.2", "clean", "fuzzer")
    assert a != b and len(a) <= 55 and len(b) <= 55


def test_derive_container_truncates_and_sanitizes():
    c = rr.derive_container("weird/proj name" * 5, "2023-0760", "patched", "dev_patch",
                            "instrumented", "fuzzer")
    assert len(c) <= 55
    assert "/" not in c and " " not in c


# ── _docker_exec_capture timeout handling ───────────────────────────────────────

def test_docker_exec_capture_timeout_decodes_bytes(tmp_path, monkeypatch):
    # text=True + timeout: TimeoutExpired.stdout/stderr come back as BYTES; the
    # handler must decode them (not crash on bytes+str) and record rc=124.
    import subprocess as sp
    def fake_run(*a, **k):
        raise sp.TimeoutExpired(cmd="docker", timeout=k.get("timeout", 1),
                                output=b"partial build\n", stderr=b"warn bytes\n")
    monkeypatch.setattr(rr.subprocess, "run", fake_run)
    log = tmp_path / "step.log"
    rc, dur = rr._docker_exec_capture("ctr", "/src", "make -j", log, 5)
    assert rc == 124
    text = log.read_text()
    assert "partial build" in text and "warn bytes" in text and "TIMEOUT after 5s" in text


def test_docker_exec_capture_handles_non_utf8(tmp_path, monkeypatch):
    # a step emitting a non-UTF-8 byte (0xc5 — libredwg's Windows-1252 build output)
    # must NOT crash the runner with UnicodeDecodeError. Substitute the docker exec
    # with a real command that emits 0xc5, honoring the kwargs the function passes.
    real = rr.subprocess.run
    def fake_run(argv, **kw):
        return real(["printf", r"\xc5build ok"], **kw)
    monkeypatch.setattr(rr.subprocess, "run", fake_run)
    log = tmp_path / "s.log"
    rc, dur = rr._docker_exec_capture("ctr", "/src", "make", log, 60)
    assert rc == 0
    assert "build ok" in log.read_text()    # decoded with replacement, no crash


def test_copy_artifacts_nonfatal_on_timeout(tmp_path, monkeypatch):
    # the artifact copy is the last step; a docker-cp timeout must NOT raise (else a
    # finished test run is discarded). It records ok=False and returns normally.
    import subprocess as sp
    def fake_docker(args, **k):
        raise sp.TimeoutExpired(cmd="docker cp", timeout=k.get("timeout", 600))
    monkeypatch.setattr(rr, "_docker", fake_docker)
    saved = rr._copy_artifacts("ctr", "/src/gpac",
                               ["testsuite/results/all_results.xml"], tmp_path / "artifacts")
    assert saved == [{"path": "testsuite/results/all_results.xml", "ok": False}]


def test_copy_artifacts_records_basename_dest(tmp_path, monkeypatch):
    # dst is the artifact's basename under artifacts/ (so the narrowed gpac artifact
    # lands at artifacts/all_results.xml, where extract_gpac now reads it).
    seen = {}
    def fake_docker(args, **k):
        seen["dst"] = args[-1]
        return rr.subprocess.CompletedProcess(args, 0, "", "")
    monkeypatch.setattr(rr, "_docker", fake_docker)
    rr._copy_artifacts("ctr", "/src/gpac",
                       ["testsuite/results/all_results.xml"], tmp_path / "artifacts")
    assert seen["dst"].endswith("/artifacts/all_results.xml")


def test_copy_artifacts_stages_via_exec_then_cp(tmp_path, monkeypatch):
    # docker cp can't read --tmpfs mounts, so the artifact is first staged onto the
    # container layer via `docker exec cp`, then docker cp'd from the staging path.
    calls = []
    monkeypatch.setattr(rr, "_docker", lambda args, **k:
                        (calls.append(args) or rr.subprocess.CompletedProcess(args, 0, "", "")))
    rr._copy_artifacts("ctr", "/src/gpac",
                       ["testsuite/results/all_results.xml"], tmp_path / "artifacts")
    assert calls[0][:3] == ["exec", "ctr", "sh"]                      # stage first, via exec
    assert "/src/gpac/testsuite/results/all_results.xml" in calls[0][-1]
    assert calls[1][0] == "cp"                                        # then docker cp
    assert calls[1][1] == "ctr:/dfw_artifact_stage/all_results.xml"   # from the staging path


def test_tmpfs_args_opt_in_and_paths():
    # opt-in: no field -> no flags (every non-tmpfs project's docker run is unchanged)
    assert rr._tmpfs_args({}, "/src/x") == []
    # field -> --tmpfs <src_dir>/<rel>:exec,size=<cap> (exec overrides Docker's noexec
    # so scripts on the mount can run); default size 16g
    assert rr._tmpfs_args({"tmpfs": ["testsuite"]}, "/src/gpac") == \
        ["--tmpfs", "/src/gpac/testsuite:exec,size=16g"]
    # custom size + multiple paths
    assert rr._tmpfs_args({"tmpfs": ["a/b", "c"], "tmpfs_size": "24g"}, "/s") == \
        ["--tmpfs", "/s/a/b:exec,size=24g", "--tmpfs", "/s/c:exec,size=24g"]


def test_gpac_registry_declares_tmpfs():
    # whole testsuite/ (not testsuite/results) — the submodule clone needs an empty dir
    reg = rr.load_registry("gpac")
    assert reg.get("tmpfs") == ["testsuite"]


def test_parse_args_start_timeout_default():
    args = rr.parse_args(["--project", "gpac", "--cve", "2021-32438"])
    assert args.start_timeout == 900


def test_resolve_instrumented_variant_patched(tmp_path):
    patch = tmp_path / "agenticrepair_gpt-5.2.diff"
    v = rr.resolve_instrumented_variant("patched", patch, tmp_path)
    assert v.name == "agenticrepair_gpt-5.2.instr.diff"


def test_resolve_instrumented_variant_vuln_uses_dev_markers(tmp_path):
    v = rr.resolve_instrumented_variant("vuln", None, tmp_path)
    assert v == tmp_path / "dev_patch.markers.diff"


def test_remove_container_is_best_effort(monkeypatch):
    # cleanup must force-remove AND never raise (a failing/slow rm must not mask
    # the run's result, and a timed-out `docker run` must still get cleaned up).
    calls = []
    def fake_docker(args, **k):
        calls.append(args)
        raise RuntimeError("daemon busy")
    monkeypatch.setattr(rr, "_docker", fake_docker)
    rr._remove_container("regtest-x")            # must NOT raise
    assert calls and calls[0][:2] == ["rm", "-f"]


# ── build_block ────────────────────────────────────────────────────────────────

def test_build_block_present_absent_and_empty():
    reg = {"build": {"native": {"commands": ["x"]}}}
    assert rr.build_block(reg, "native") == {"commands": ["x"]}
    assert rr.build_block(reg, "fuzzer") == {}
    assert rr.build_block({}, "native") == {}


# ── pick_build_config ───────────────────────────────────────────────────────────

def test_pick_build_config_prefers_vuln_vs_secbench(tmp_path):
    cve = tmp_path / "proj" / "proj-2020-1"
    for v in ["dev_vs_secbench", "vuln_vs_secbench", "vuln_vs_dev"]:
        (cve / v).mkdir(parents=True)
        (cve / v / "build_config.toml").write_text("x")
    assert rr.pick_build_config(cve).parent.name == "vuln_vs_secbench"


def test_pick_build_config_fallback_when_no_preferred(tmp_path):
    cve = tmp_path / "proj" / "proj-2020-1"
    (cve / "vuln_vs_agentic-5.2").mkdir(parents=True)
    (cve / "vuln_vs_agentic-5.2" / "build_config.toml").write_text("x")
    assert rr.pick_build_config(cve).parent.name == "vuln_vs_agentic-5.2"


def test_pick_build_config_exits_when_none(tmp_path):
    cve = tmp_path / "proj" / "proj-2020-1"
    (cve / "vuln_vs_secbench").mkdir(parents=True)  # dir exists, no build_config.toml
    with pytest.raises(SystemExit):
        rr.pick_build_config(cve)


# ── results_root ────────────────────────────────────────────────────────────────

def test_results_root_env_override(monkeypatch):
    monkeypatch.setenv("DFW_REGRESSION_RESULTS_ROOT", "/tmp/foo-results")
    assert rr.results_root() == Path("/tmp/foo-results")
