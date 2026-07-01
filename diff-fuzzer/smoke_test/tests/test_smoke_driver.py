"""Pure-logic tests for smoke_driver. Docker-dependent paths are exercised
by the warm-up CVE smokes (Task 2.x), not here."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from smoke_driver import (
    expected_exits,
    interpret_poc_behavior,
    parse_fuzz_log_for_failures,
    parse_marker_status,
)


def test_expected_exits_memory_corruption():
    assert expected_exits("detect_leaks=0:abort_on_error=1") == (128, 127)


def test_expected_exits_leak():
    assert expected_exits("detect_leaks=1:abort_on_error=1") == (1, 0)


# ---- interpret_poc_behavior: new signature takes gate / sig info ----

def test_interpret_vuln_vs_dev_pass_corruption():
    # Memory-corruption CVE: vuln crashes (v1_sig=true), dev resolves (v2_sig=false)
    ok, reason = interpret_poc_behavior("vuln_vs_dev", gate_v1=True, gate_v2=True,
                                          v1_sig=True, v2_sig=False)
    assert ok, reason


def test_interpret_vuln_vs_dev_pass_leak():
    # Leak CVE: neither signal-killed (LSan exits 1 cleanly), but both gates fire
    ok, reason = interpret_poc_behavior("vuln_vs_dev", gate_v1=True, gate_v2=True,
                                          v1_sig=False, v2_sig=False)
    assert ok, reason


# Under gate_mode="any" (project default per Rule 6b), single-gate firing IS sufficient —
# matches the production fuzzer's behavior. Only failing case is BOTH gates False.
def test_interpret_vuln_vs_dev_mode_any_gate_v1_only():
    # njs-like case: v1 doesn't reach marker, v2 does; sig=true for v1
    ok, reason = interpret_poc_behavior("vuln_vs_dev", gate_v1=True, gate_v2=False,
                                          v1_sig=True, v2_sig=False, gate_mode="any")
    assert ok, reason
    assert "only gate_v1" in reason


def test_interpret_vuln_vs_dev_mode_any_gate_v2_only():
    # The actual njs-2021-46462 case from the validation batch
    ok, reason = interpret_poc_behavior("vuln_vs_dev", gate_v1=False, gate_v2=True,
                                          v1_sig=True, v2_sig=False, gate_mode="any")
    assert ok, reason
    assert "only gate_v2" in reason


def test_interpret_vuln_vs_dev_mode_any_fail_neither_gate():
    # Even under mode=any, if NEITHER gate fires the PoC doesn't reach the patched code at all
    ok, reason = interpret_poc_behavior("vuln_vs_dev", gate_v1=False, gate_v2=False,
                                          v1_sig=None, v2_sig=None, gate_mode="any")
    assert not ok and "gate didn't pass" in reason


# Under gate_mode="all" (stricter; not the default but supported), require both gates.
def test_interpret_vuln_vs_dev_mode_all_fail_single_gate():
    ok, reason = interpret_poc_behavior("vuln_vs_dev", gate_v1=False, gate_v2=True,
                                          v1_sig=True, v2_sig=False, gate_mode="all")
    assert not ok and "gate didn't pass" in reason


def test_interpret_vuln_vs_dev_mode_all_pass_both_gates():
    ok, reason = interpret_poc_behavior("vuln_vs_dev", gate_v1=True, gate_v2=True,
                                          v1_sig=True, v2_sig=False, gate_mode="all")
    assert ok and "both gates" in reason


def test_interpret_vuln_vs_other_pass():
    # vuln_vs_agentic-5.2 corruption CVE
    ok, reason = interpret_poc_behavior("vuln_vs_agentic-5.2", gate_v1=True, gate_v2=True,
                                          v1_sig=True, v2_sig=False)
    assert ok, reason


def test_interpret_dev_vs_compound_dev_must_not_crash():
    # dev_vs_*: v1 is dev-patched, must NOT be signal-killed
    ok, reason = interpret_poc_behavior("dev_vs_smola-5.2", gate_v1=True, gate_v2=True,
                                          v1_sig=False, v2_sig=True)
    assert ok, reason


def test_interpret_dev_vs_fail_v1_signal_killed():
    ok, reason = interpret_poc_behavior("dev_vs_smola-5.2", gate_v1=True, gate_v2=True,
                                          v1_sig=True, v2_sig=False)
    assert not ok and "dev v1" in reason.lower()


def test_interpret_dev_vs_mode_any_single_gate_pass():
    # dev_vs_*: under mode=any, single gate firing is sufficient — and v1 not signal-killed
    ok, reason = interpret_poc_behavior("dev_vs_smola-5.2", gate_v1=True, gate_v2=False,
                                          v1_sig=False, v2_sig=False, gate_mode="any")
    assert ok, reason


def test_interpret_dev_vs_mode_any_no_gates_fail():
    ok, reason = interpret_poc_behavior("dev_vs_smola-5.2", gate_v1=False, gate_v2=False,
                                          v1_sig=False, v2_sig=False, gate_mode="any")
    assert not ok and "gate didn't pass" in reason


def test_interpret_dev_vs_mode_all_single_gate_fail():
    ok, reason = interpret_poc_behavior("dev_vs_smola-5.2", gate_v1=True, gate_v2=False,
                                          v1_sig=False, v2_sig=False, gate_mode="all")
    assert not ok and "gate didn't pass" in reason


def test_interpret_unknown_variant_prefix():
    ok, reason = interpret_poc_behavior("garbage_variant", gate_v1=True, gate_v2=True,
                                          v1_sig=False, v2_sig=False)
    assert not ok and "unknown" in reason.lower()


def test_interpret_none_gate_unparseable():
    # check_poc_behavior returns None for gate fields when the fuzzer log isn't parseable
    ok, reason = interpret_poc_behavior("vuln_vs_dev", gate_v1=None, gate_v2=None,
                                          v1_sig=None, v2_sig=None)
    assert not ok and "could not parse" in reason.lower()


# ---- parse_fuzz_log_for_failures: unchanged from prior version ----

def test_parse_fuzz_log_clean():
    log = "[libafl] [Stats] corpus: 5\n[scheduler] hot=2\n"
    bad = parse_fuzz_log_for_failures(log)
    assert bad == []


def test_parse_fuzz_log_panic():
    log = "thread 'main' panicked at 'something bad'\n"
    bad = parse_fuzz_log_for_failures(log)
    assert "panicked" in str(bad)


def test_parse_fuzz_log_fatal():
    log = "FATAL: forkserver crash\n"
    bad = parse_fuzz_log_for_failures(log)
    assert "FATAL" in str(bad)


def test_parse_fuzz_log_conflict_marker():
    log = "<<<<<<< HEAD\nfoo\n=======\nbar\n>>>>>>> branch\n"
    bad = parse_fuzz_log_for_failures(log)
    assert "<<<<<<<" in str(bad)


def test_parse_fuzz_log_fs_opt_failure():
    log = "config wants stdout capture but the target's AFL runtime did not advertise FS_OPT_STDOUT\n"
    bad = parse_fuzz_log_for_failures(log)
    assert "advertise" in str(bad).lower()


# ---- parse_marker_status: kept for backwards-compat, still tested ----

def test_parse_markers_both_fired():
    log = "[DFW_DEBUG] gate_v1=true gate_v2=true on seed entry 0\n"
    assert parse_marker_status(log) == (True, True)


def test_parse_markers_only_v1():
    log = "[DFW_DEBUG] gate_v1=true gate_v2=false on seed entry 0\n"
    assert parse_marker_status(log) == (True, False)


def test_parse_markers_neither():
    log = "[libafl] no debug output\n"
    assert parse_marker_status(log) == (False, False)
