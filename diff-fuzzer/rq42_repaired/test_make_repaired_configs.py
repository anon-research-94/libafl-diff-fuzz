import json
import pytest
import make_repaired_configs as m


# ---- source-filter (Bug-1 fix: strip build-artifact pollution) ----

_POLLUTED = (
    "diff --git a/src/foo.c b/src/foo.c\n"
    "index 1111111..2222222 100644\n--- a/src/foo.c\n+++ b/src/foo.c\n"
    "@@ -1 +1 @@\n-int x;\n+int y;\n"
    "diff --git a/build/CMakeCache.txt b/build/CMakeCache.txt\n"
    "new file mode 100644\nindex 0000000..3333333\n--- /dev/null\n+++ b/build/CMakeCache.txt\n"
    "@@ -0,0 +1 @@\n+CACHE\n"
    "diff --git a/poc7_dash.mpd b/poc7_dash.mpd\n"
    "new file mode 100644\nindex 0000000..4444444\n--- /dev/null\n+++ b/poc7_dash.mpd\n"
    "@@ -0,0 +1 @@\n+POC\n"
)


def test_is_source_path_keeps_real_source():
    for p in ("src/foo.c", "libfaad/sbr_hfadj.c", "include/exiv2/value.cpp",
              "src/lib/openjp2/j2k.c", "src/media_tools/avilib.c"):
        assert m._is_source_path(p), p


def test_is_source_path_drops_generated_and_nonsource():
    for p in ("build/src/lib/openjp2/opj_config.h", "config.h", "src/svn_version.h",
              "include/exiv2/exv_conf.h", "aclocal.m4", "configure", "Makefile.in",
              "autom4te.cache/output.0", "poc7_dash.mpd", "input_000_dashinit.mp4",
              "tools/matdump", "test/test_mat", "INSTALL",
              "jconfig.h", "jconfigint.h"):           # libjpeg-turbo generated config headers
        assert not m._is_source_path(p), p


def test_filter_keeps_source_drops_artifacts():
    filtered, dropped = m.filter_patch_to_source(_POLLUTED)
    assert "diff --git a/src/foo.c" in filtered
    assert "CMakeCache" not in filtered and "poc7_dash" not in filtered
    assert dropped == ["build/CMakeCache.txt", "poc7_dash.mpd"]


def test_filter_section_content_preserved_exactly():
    filtered, _ = m.filter_patch_to_source(_POLLUTED)
    expected = ("diff --git a/src/foo.c b/src/foo.c\n"
                "index 1111111..2222222 100644\n--- a/src/foo.c\n+++ b/src/foo.c\n"
                "@@ -1 +1 @@\n-int x;\n+int y;\n")
    assert filtered == expected


def test_filter_empty_when_no_source():
    only_junk = ("diff --git a/build/x b/build/x\n--- /dev/null\n+++ b/build/x\n"
                 "@@ -0,0 +1 @@\n+z\n")
    filtered, dropped = m.filter_patch_to_source(only_junk)
    assert filtered == "" and dropped == ["build/x"]


def test_parse_campaign_date_hyphen():
    assert m.parse_campaign_date(
        "gpac-2023-4682__AgenticRepair-5.2__campaign_06-06_fuzz_1hr") == (6, 6)


def test_parse_campaign_date_underscore():
    assert m.parse_campaign_date(
        "exiv2-2017-18005__AgenticRepair-5.2__campaign_06_01_fuzz_1hr") == (6, 1)


def test_parse_campaign_date_prefixed_segment():
    # vva52_06-02: the date is the TRAILING MM-DD, not the 52_06 inside the prefix.
    assert m.parse_campaign_date(
        "faad2-2018-20194__AgenticRepair-5.2__campaign_vva52_06-02_fuzz_1hr") == (6, 2)


def test_parse_campaign_date_missing_raises():
    with pytest.raises(ValueError):
        m.parse_campaign_date("gpac-2023-4682__AgenticRepair-5.2__campaign_nope_fuzz_1hr")


def test_split_proj_cve_single_token():
    assert m.split_proj_cve("gpac-2023-4682") == ("gpac", "2023-4682")


def test_split_proj_cve_multi_segment_cve():
    assert m.split_proj_cve("libdwarf-2022-34299") == ("libdwarf", "2022-34299")


def test_dedup_keeps_newest_by_date():
    names = [
        "libdwarf-2022-34299__AgenticRepair-5.2__campaign_06-06_fuzz_1hr",
        "libdwarf-2022-34299__AgenticRepair-5.2__campaign_06-09_fuzz_1hr",
        "libdwarf-2022-34299__AgenticRepair-5.2__campaign_vva52_06-02_fuzz_1hr",
    ]
    chosen = m.dedup_instances(names)
    assert chosen == {
        "libdwarf-2022-34299":
            "libdwarf-2022-34299__AgenticRepair-5.2__campaign_06-09_fuzz_1hr"
    }


def test_dedup_distinct_cves_all_kept():
    names = [
        "gpac-2023-4682__AgenticRepair-5.2__campaign_06-06_fuzz_1hr",
        "matio-2019-9036__AgenticRepair-5.2__campaign_vva52_06-02_fuzz_1hr",
    ]
    assert set(m.dedup_instances(names)) == {"gpac-2023-4682", "matio-2019-9036"}


def test_arms_constant():
    assert m.ARMS == [
        ("arm_a_with_fuzzing", "rq4-oh-5.2-fuzz", "vuln_vs_rq4-oh-5.2-fuzz"),
        ("arm_b_without_fuzzing", "rq4-oh-5.2-nofuzz", "vuln_vs_rq4-oh-5.2-nofuzz"),
    ]


def _src_diff(marker, path="src/foo.c"):
    """A minimal valid one-file source diff (so the source-filter keeps it)."""
    return (f"diff --git a/{path} b/{path}\n"
            f"index 1111111..2222222 100644\n--- a/{path}\n+++ b/{path}\n"
            f"@@ -1 +1 @@\n-int x;\n+int {marker};\n")


def _make_instance(root, name, fuzz_text=None, nofuzz_text=None):
    inst = root / "instances" / name
    for arm, text in (("arm_a_with_fuzzing", fuzz_text if fuzz_text is not None else _src_diff("fuzz")),
                      ("arm_b_without_fuzzing", nofuzz_text if nofuzz_text is not None else _src_diff("nofuzz"))):
        d = inst / arm
        d.mkdir(parents=True)
        (d / "repaired_full.patch").write_text(text)
    return inst


def test_generate_copies_patches_and_records(tmp_path, monkeypatch):
    instances = tmp_path / "src"
    _make_instance(instances, "gpac-2023-4682__AgenticRepair-5.2__campaign_06-06_fuzz_1hr")
    configs_root = tmp_path / "configs"
    (configs_root / "gpac" / "gpac-2023-4682").mkdir(parents=True)
    out_dir = tmp_path / "out"; out_dir.mkdir()

    calls = []
    def fake_run(create_variant_py, cve_dir, base, target, variant):
        calls.append((cve_dir.name, target, variant))
        return {"variant": f"{cve_dir.name}/{variant}", "status": "created",
                "reason": "", "marker_count": 3}
    monkeypatch.setattr(m, "run_create_variant", fake_run)

    report = m.generate(instances / "instances", configs_root, out_dir,
                        create_variant_py=tmp_path / "create_variant.py", dry_run=False)

    # Source patches written (unchanged, since they are already source-only).
    cdir = configs_root / "gpac" / "gpac-2023-4682"
    assert (cdir / "rq4-oh-5.2-fuzz.diff").read_text() == _src_diff("fuzz")
    assert (cdir / "rq4-oh-5.2-nofuzz.diff").read_text() == _src_diff("nofuzz")
    # create_variant called once per arm with base + variant names.
    assert ("gpac-2023-4682", "rq4-oh-5.2-fuzz.diff", "vuln_vs_rq4-oh-5.2-fuzz") in calls
    assert ("gpac-2023-4682", "rq4-oh-5.2-nofuzz.diff", "vuln_vs_rq4-oh-5.2-nofuzz") in calls
    # Outputs written.
    assert (out_dir / "subset_rq42_repaired.txt").read_text().strip() == "gpac.cve-2023-4682"
    assert (out_dir / "dedup_manifest.json").is_file()
    assert (out_dir / "generation_report.md").is_file()
    assert report["totals"]["created"] == 2


def test_generate_flags_identical_arms(tmp_path, monkeypatch):
    instances = tmp_path / "src"
    _make_instance(instances, "matio-2019-9036__AgenticRepair-5.2__campaign_06-02_fuzz_1hr",
                   fuzz_text=_src_diff("same"), nofuzz_text=_src_diff("same"))
    configs_root = tmp_path / "configs"
    (configs_root / "matio" / "matio-2019-9036").mkdir(parents=True)
    out_dir = tmp_path / "out"; out_dir.mkdir()
    monkeypatch.setattr(m, "run_create_variant",
                        lambda *a, **k: {"variant": "x", "status": "created",
                                         "reason": "", "marker_count": 1})
    report = m.generate(instances / "instances", configs_root, out_dir,
                        create_variant_py=tmp_path / "cv.py", dry_run=False)
    row = report["cves"]["matio-2019-9036"]
    assert row["identical_arms"] is True


def test_generate_records_missing_patch(tmp_path, monkeypatch):
    instances = tmp_path / "src" / "instances"
    inst = instances / "gpac-2023-4682__AgenticRepair-5.2__campaign_06-06_fuzz_1hr"
    (inst / "arm_a_with_fuzzing").mkdir(parents=True)
    (inst / "arm_a_with_fuzzing" / "repaired_full.patch").write_text(_src_diff("a"))
    # arm_b missing entirely
    configs_root = tmp_path / "configs"
    (configs_root / "gpac" / "gpac-2023-4682").mkdir(parents=True)
    out_dir = tmp_path / "out"; out_dir.mkdir()
    monkeypatch.setattr(m, "run_create_variant",
                        lambda *a, **k: {"variant": "x", "status": "created",
                                         "reason": "", "marker_count": 1})
    report = m.generate(instances, configs_root, out_dir,
                        create_variant_py=tmp_path / "cv.py", dry_run=False)
    arms = report["cves"]["gpac-2023-4682"]["arms"]
    assert arms["rq4-oh-5.2-nofuzz"]["status"] == "missing_patch"
    assert report["totals"]["missing_patch"] == 1


def test_generate_filters_pollution(tmp_path, monkeypatch):
    instances = tmp_path / "src"
    polluted = _src_diff("fix") + (
        "diff --git a/build/CMakeCache.txt b/build/CMakeCache.txt\n"
        "new file mode 100644\nindex 0000000..3333333\n--- /dev/null\n+++ b/build/CMakeCache.txt\n"
        "@@ -0,0 +1 @@\n+CACHE\n")
    _make_instance(instances, "matio-2019-20018__AgenticRepair-5.2__campaign_06-02_fuzz_1hr",
                   fuzz_text=polluted, nofuzz_text=polluted)
    configs_root = tmp_path / "configs"
    (configs_root / "matio" / "matio-2019-20018").mkdir(parents=True)
    out_dir = tmp_path / "out"; out_dir.mkdir()
    monkeypatch.setattr(m, "run_create_variant",
                        lambda *a, **k: {"variant": "x", "status": "created",
                                         "reason": "", "marker_count": 1})
    report = m.generate(instances / "instances", configs_root, out_dir,
                        create_variant_py=tmp_path / "cv.py", dry_run=False)
    written = (configs_root / "matio" / "matio-2019-20018" / "rq4-oh-5.2-fuzz.diff").read_text()
    assert "src/foo.c" in written and "CMakeCache" not in written       # junk stripped
    manifest = json.loads((out_dir / "dedup_manifest.json").read_text())
    assert manifest["matio-2019-20018"]["arms"]["rq4-oh-5.2-fuzz"]["dropped_nonsource"] == ["build/CMakeCache.txt"]
    assert report["totals"]["dropped_files"] == 2                        # 1 per arm


def test_generate_excludes_named_cves(tmp_path, monkeypatch):
    instances = tmp_path / "src"
    _make_instance(instances, "gpac-2023-4682__AgenticRepair-5.2__campaign_06-06_fuzz_1hr")
    _make_instance(instances, "matio-2019-9036__AgenticRepair-5.2__campaign_06-02_fuzz_1hr")
    configs_root = tmp_path / "configs"
    (configs_root / "gpac" / "gpac-2023-4682").mkdir(parents=True)
    (configs_root / "matio" / "matio-2019-9036").mkdir(parents=True)
    out_dir = tmp_path / "out"; out_dir.mkdir()
    monkeypatch.setattr(m, "run_create_variant",
                        lambda *a, **k: {"variant": "x", "status": "created",
                                         "reason": "", "marker_count": 1})
    report = m.generate(instances / "instances", configs_root, out_dir,
                        create_variant_py=tmp_path / "cv.py", dry_run=False,
                        exclude={"gpac-2023-4682"})
    # excluded CVE absent; its config dir untouched (no token .diff written)
    assert "gpac-2023-4682" not in report["cves"]
    assert "matio-2019-9036" in report["cves"]
    assert report["n_cves"] == 1
    assert not (configs_root / "gpac" / "gpac-2023-4682" / "rq4-oh-5.2-fuzz.diff").exists()
    assert "matio.cve-2019-9036" == (out_dir / "subset_rq42_repaired.txt").read_text().strip()


def test_generate_preserves_hand_maintained_markers(tmp_path, monkeypatch):
    instances = tmp_path / "src"
    _make_instance(instances, "exiv2-2018-19607__AgenticRepair-5.2__campaign_06-02_fuzz_1hr")
    cdir = tmp_path / "configs" / "exiv2" / "exiv2-2018-19607"; cdir.mkdir(parents=True)
    # pre-existing hand-fixed instr/markers for the fuzz arm that must NOT be clobbered
    (cdir / "rq4-oh-5.2-fuzz.instr.diff").write_text("HANDFIX-INSTR")
    (cdir / "rq4-oh-5.2-fuzz.markers.diff").write_text("HANDFIX-MARKERS")
    out_dir = tmp_path / "out"; out_dir.mkdir()
    # mark ONLY the fuzz arm hand-maintained
    monkeypatch.setattr(m, "_hand_maintained_checker",
                        lambda root: (lambda p: p.name == "rq4-oh-5.2-fuzz.diff"))
    monkeypatch.setattr(m, "run_create_variant",
                        lambda *a, **k: {"variant": "x", "status": "created", "reason": "", "marker_count": 9})
    report = m.generate(instances / "instances", tmp_path / "configs", out_dir,
                        create_variant_py=tmp_path / "cv.py", dry_run=False)
    # hand-maintained arm: .instr/.markers preserved untouched
    assert (cdir / "rq4-oh-5.2-fuzz.instr.diff").read_text() == "HANDFIX-INSTR"
    assert (cdir / "rq4-oh-5.2-fuzz.markers.diff").read_text() == "HANDFIX-MARKERS"
    assert report["cves"]["exiv2-2018-19607"]["arms"]["rq4-oh-5.2-fuzz"]["hand_maintained"] is True
    assert report["cves"]["exiv2-2018-19607"]["arms"]["rq4-oh-5.2-nofuzz"]["hand_maintained"] is False


def test_report_md_honors_custom_arms():
    """_report_md must use the passed arms, not the module ARMS constant — else a
    custom token-base (e.g. regfb) KeyErrors on the hardcoded 'rq4-oh-5.2-fuzz'."""
    arms = [("with_fuzzing", "rq4-oh-5.2-regfb-fuzz", "vuln_vs_rq4-oh-5.2-regfb-fuzz"),
            ("without_fuzzing", "rq4-oh-5.2-regfb-nofuzz", "vuln_vs_rq4-oh-5.2-regfb-nofuzz")]
    report = {
        "n_cves": 1,
        "totals": {"attempted": 2, "created": 2, "skipped_markers0": 0,
                   "missing_patch": 0, "error": 0, "identical_arms": 0, "dropped_files": 3},
        "cves": {"jq-2023-50246": {"kept_date": "06-30", "identical_arms": False, "arms": {
            "rq4-oh-5.2-regfb-fuzz": {"status": "created", "marker_count": 3, "dropped": 2, "reason": ""},
            "rq4-oh-5.2-regfb-nofuzz": {"status": "created", "marker_count": 2, "dropped": 1, "reason": ""}}}},
    }
    md = m._report_md(report, arms)          # must not KeyError
    assert "rq4-oh-5.2-regfb-fuzz" in md and "rq4-oh-5.2-regfb-nofuzz" in md
