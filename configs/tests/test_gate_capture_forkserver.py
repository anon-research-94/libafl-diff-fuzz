import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from gate_capture_forkserver import (
    wants_stdout, needs_capture, upsert_forkserver_false,
)

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib


def _rt(text):
    return tomllib.loads(text)


def test_wants_stdout_compare_stdout():
    assert wants_stdout(_rt('[output]\ncompare_stdout = true\n'))


def test_wants_stdout_predicate():
    rt = _rt('[divergence]\n[[divergence.rules]]\n'
             'predicates = [{ target = "v2_stdout", contains = "X" }]\n')
    assert wants_stdout(rt)


def test_wants_stdout_false_for_minimal():
    assert not wants_stdout(_rt('[output]\ncomparison = "none"\n'))


def test_stderr_predicate_is_not_capture():
    # stderr-content divergence was retired: a (now non-loadable) v1_stderr
    # predicate does NOT trigger capture gating.
    rt = _rt('[divergence]\n[[divergence.rules]]\n'
             'predicates = [{ target = "v1_stderr", contains = "ASAN" }]\n')
    assert not needs_capture(rt)


def test_needs_capture_stdout_only():
    assert needs_capture(_rt('[output]\ncompare_stdout = true\n'))
    assert needs_capture(_rt('[divergence]\n[[divergence.rules]]\n'
                             'predicates = [{ target = "v2_stdout", contains = "X" }]\n'))
    assert not needs_capture(_rt('[output]\ncomparison = "dir"\n'))


def test_upsert_inserts_after_target_header():
    text = '[target]\nv1_bin = "a"\n\n[output]\ncomparison = "none"\n'
    out = upsert_forkserver_false(text)
    assert out == '[target]\nforkserver = false\nv1_bin = "a"\n\n[output]\ncomparison = "none"\n', out


def test_upsert_replaces_existing_true():
    text = '[target]\nforkserver = true\nv1_bin = "a"\n'
    out = upsert_forkserver_false(text)
    assert "forkserver = false" in out, out
    assert "forkserver = true" not in out, out


def test_upsert_idempotent():
    text = '[target]\nv1_bin = "a"\n'
    once = upsert_forkserver_false(text)
    twice = upsert_forkserver_false(once)
    assert once == twice, twice
    assert once.count("forkserver = false") == 1, once


def test_upsert_noop_without_target_header():
    text = '[output]\ncomparison = "none"\n'
    assert upsert_forkserver_false(text) == text


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
    print("OK")
