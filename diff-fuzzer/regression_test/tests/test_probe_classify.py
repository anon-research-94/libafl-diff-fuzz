# tests/test_probe_classify.py
import sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import probe_classify as pc  # noqa: E402

def test_classify_flaky_and_stable_fail():
    # a fails 2/3 -> flaky; b fails 3/3 -> stable_fail
    res = pc.classify([{"a", "b"}, {"b"}, {"a", "b"}])
    assert res["n_valid"] == 3
    assert res["flaky"] == {"a": 2}
    assert res["stable_fail"] == {"b"}


def test_classify_excludes_none_iters():
    # the None iter is unusable and excluded from n_valid; a then fails 2/2 -> stable
    res = pc.classify([{"a"}, None, {"a"}])
    assert res["n_valid"] == 2
    assert res["flaky"] == {} and res["stable_fail"] == {"a"}


def test_classify_single_iter_has_no_flaky():
    res = pc.classify([{"a"}])
    assert res["n_valid"] == 1 and res["flaky"] == {} and res["stable_fail"] == {"a"}


def test_classify_all_pass_is_empty():
    res = pc.classify([set(), set()])
    assert res["flaky"] == {} and res["stable_fail"] == set()


def test_classify_all_none_is_empty():
    assert pc.classify([None, None]) == {"n_valid": 0, "flaky": {}, "stable_fail": set()}


def test_iter_failure_sets_uses_extractor(tmp_path):
    # two iters, njs extractor; iter_00 fails one file, iter_01 fails none -> [set, set()]
    (tmp_path / "iter_00").mkdir()
    (tmp_path / "iter_00" / "test_00.log").write_text("test/fs/x.t.js FAILED\n")
    (tmp_path / "iter_01").mkdir()
    (tmp_path / "iter_01" / "test_00.log").write_text("all good\n")
    sets = pc.iter_failure_sets("njs", tmp_path)
    assert sets == [{"test/fs/x.t.js"}, set()]
