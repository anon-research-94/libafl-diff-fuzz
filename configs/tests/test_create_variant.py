# configs/tests/test_create_variant.py
import importlib.util, shutil, tomllib
from pathlib import Path

CONFIGS = Path(__file__).resolve().parents[1]
REPO = CONFIGS.parent

def _load():
    spec = importlib.util.spec_from_file_location("create_variant", CONFIGS / "create_variant.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod

def test_vuln_smola_variant_derives_from_sibling(tmp_path):
    cv = _load()
    cve_dir = CONFIGS / "mruby" / "mruby-2018-10199"
    new_variant = "vuln_vs_smola-5-mini"
    out = tmp_path / new_variant
    rec = cv.create_variant(
        cve_dir=cve_dir,
        base_variant_dir=cve_dir / "vuln_vs_secbench",
        target_patch="smola_gpt-5-mini.diff",
        new_variant_name=new_variant,
        patch_v1=None,
        dest_dir=out,
    )
    assert rec["status"] == "created", rec
    bc = tomllib.loads((out / "build_config.toml").read_text())
    rc = tomllib.loads((out / "runtime_config.toml").read_text())
    assert bc["source"]["patch_file"] == "/testcase/smola_gpt-5-mini.diff"
    assert "patch_file_v1" not in bc["source"]               # vuln base => single patch
    assert rc["corpus"]["output_dir"].endswith("smola-5-mini")
    # vuln_vs_* must NOT include v1_signal_killed
    ids = [r["id"] for r in rc["divergence"]["rules"]]
    assert "v1_signal_killed" not in ids
    assert rc["gate"]["marker_count"] >= 1
    # the derived instrumentation files exist next to the canonical patch
    assert (cve_dir / "smola_gpt-5-mini.markers.diff").exists()

def test_missing_base_returns_error_not_crash(tmp_path):
    cv = _load()
    cve_dir = CONFIGS / "mruby" / "mruby-2018-10199"
    rec = cv.create_variant(
        cve_dir=cve_dir,
        base_variant_dir=cve_dir / "does_not_exist_cond4",   # no build/runtime config
        target_patch="smola_gpt-5-mini.diff",
        new_variant_name="vuln_vs_smola-5-mini",
        patch_v1=None,
        dest_dir=tmp_path / "out",
    )
    assert rec["status"] == "error", rec
    assert "no build/runtime config" in rec["reason"]
    assert not (tmp_path / "out").exists()   # nothing written on the error path
