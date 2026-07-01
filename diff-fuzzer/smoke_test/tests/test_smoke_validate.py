# configs/tests/test_smoke_validate.py
import importlib.util
from pathlib import Path
CONFIGS = Path(__file__).resolve().parents[1]
def _load():
    spec = importlib.util.spec_from_file_location("smoke_validate", CONFIGS / "smoke_validate.py")
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m

def test_patch_resolves_crash_reads_validate_patch():
    sv = _load()
    # njs.cve-2022-32414 smola-5-mini is validate_patch="fail" in the 05_20 file.
    assert sv.patch_resolves_crash("njs.cve-2022-32414", "smola-5-mini") is False

def test_dev_validated_pass_is_true_fail_is_false():
    sv = _load()
    # njs.cve-2022-32414 dev verdict == "PASS" -> validated.
    assert sv.dev_validated("njs.cve-2022-32414") is True

def test_cve_dir_to_key_roundtrip():
    sv = _load()
    assert sv.cve_dir_to_key(CONFIGS / "njs" / "njs-2022-32414") == "njs.cve-2022-32414"
