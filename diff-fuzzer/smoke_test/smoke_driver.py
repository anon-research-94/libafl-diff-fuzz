"""Smoke driver for Phase 2: run 7 checks for one (CVE, variant) pair.

Spawns a fresh container, calls setup_container.sh --smoke-test (which builds
v1/v2 + runs ~60s of fuzzing), then runs the 7 checks against the live
container + setup_container log. Tears the container down even on failure.

PoC-behavior + marker-firing checks delegate to smoke_validate.check_poc_behavior
(the proven-correct Phase 1 primitive that drives the actual fuzzer with
DFW_DEBUG=1 and parses its exec log) rather than re-implementing the gate logic.

Designed for batch invocation by the Phase 2 per-project drivers (Tasks 3.*/4.*)
and by Task 2.* warm-up CVEs."""
from __future__ import annotations
import argparse, json, os, re, shlex, subprocess, sys, tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent   # libafl-diff-fuzz/

# Make smoke_validate (sibling module) importable.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import smoke_validate  # noqa: E402


# ---- Pure-logic helpers (unit-tested in configs/tests/test_smoke_driver.py) ----

def expected_exits(asan_options: str) -> tuple[int, int]:
    """Return (v1_min_exit_for_crash, v2_max_exit_for_clean) for the gate.
    Leak CVEs (detect_leaks=1): v1 >= 1 (LSan exit code), v2 == 0.
    Otherwise (memory corruption / null-deref): v1 >= 128 (signal), v2 < 128.

    Kept for backwards-compat with existing tests; not used by the live driver
    after the refactor — interpret_poc_behavior derives expectations from the
    fuzzer's gate / sig fields instead of from a direct binary invocation."""
    if "detect_leaks=1" in asan_options:
        return (1, 0)
    return (128, 127)


def interpret_poc_behavior(variant: str, gate_v1: bool | None, gate_v2: bool | None,
                           v1_sig: bool | None, v2_sig: bool | None,
                           gate_mode: str = "any") -> tuple[bool, str]:
    """Pass/fail + reason for the PoC behavior check, given the fuzzer's
    gate-fired / signal-killed status for each version on the PoC seed and
    the runtime config's gate.mode.

    The driver delegates the actual fuzzer invocation to
    smoke_validate.check_poc_behavior; this function interprets its booleans
    against production gate semantics (gate.mode).

    Pass criteria:
      gate_mode="any" (default): at least one gate must fire (matches the
        production fuzzer's gate.mode="any" — single-gate firing is enough
        for divergence rules to consider the input).
      gate_mode="all": both gates must fire.
      dev_vs_*: additionally, v1 (dev-patched) must NOT be signal-killed.
    """
    if gate_v1 is None or gate_v2 is None:
        return False, f"could not parse gate status (gate_v1={gate_v1}, gate_v2={gate_v2}) — fuzzer may have failed to run"
    if gate_mode == "all":
        gate_passes = bool(gate_v1 and gate_v2)
    else:
        gate_passes = bool(gate_v1 or gate_v2)
    if not gate_passes:
        return False, (
            f"gate didn't pass under mode={gate_mode!r}: gate_v1={gate_v1}, gate_v2={gate_v2} — "
            "PoC doesn't reach the patched code on the required side(s)"
        )
    # Helper: describe which gates fired (informational; both is best, one is acceptable under mode=any).
    if gate_v1 and gate_v2:
        gate_note = "both gates fired"
    elif gate_v1:
        gate_note = "only gate_v1 fired (acceptable under mode=any; gate_v2=False)"
    else:
        gate_note = "only gate_v2 fired (acceptable under mode=any; gate_v1=False)"
    if variant.startswith("dev_vs_") and v1_sig is True:
        return False, f"dev v1 was signal-killed on PoC (v1_sig=true) — dev patch may not resolve the crash"
    if variant.startswith("vuln_vs_"):
        return True, f"{gate_note} (v1_sig={v1_sig}, v2_sig={v2_sig})"
    elif variant.startswith("dev_vs_"):
        return True, f"{gate_note}, dev v1 clean (v1_sig={v1_sig}, v2_sig={v2_sig})"
    return False, f"unknown variant prefix: {variant}"


_BAD_PATTERNS = [
    (re.compile(r'panicked', re.I), "panicked"),
    (re.compile(r'\bFATAL\b'), "FATAL"),
    (re.compile(r'conflict marker', re.I), "conflict marker"),
    (re.compile(r'<<<<<<<'), "<<<<<<<"),
    (re.compile(r'did not advertise', re.I), "did not advertise FS_OPT_STDOUT"),
]

def parse_fuzz_log_for_failures(log: str) -> list[str]:
    """Return list of bad-pattern labels found in the log."""
    found = []
    for rx, label in _BAD_PATTERNS:
        if rx.search(log):
            found.append(label)
    return found


def parse_marker_status(log: str) -> tuple[bool, bool]:
    """Return (gate_v1_fired, gate_v2_fired) from DFW_DEBUG output text.

    Kept for backwards-compat with existing tests; the live driver now sources
    gate status from smoke_validate.check_poc_behavior, not from text parsing."""
    v1 = bool(re.search(r'gate_v1=true', log))
    v2 = bool(re.search(r'gate_v2=true', log))
    return (v1, v2)


# ---- Docker-dependent runner ----

def _docker(args, **kw):
    return subprocess.run(["docker", *args], capture_output=True, text=True, **kw)


def _patch_basename(build_cfg_text: str, key: str) -> str | None:
    m = re.search(rf'^\s*{key}\s*=\s*"/testcase/([^"]+)"', build_cfg_text, re.M)
    return m.group(1) if m else None


def smoke_variant(cve_dir: Path, variant: str, *,
                  patch_v1: Path | None = None,
                  fuzzer_bin: Path = Path("/tmp/libafl-fuzzer")) -> dict:
    """Run the 7 checks. Returns a dict with overall + per-check results."""
    proj = cve_dir.parent.name
    cve_id = (cve_dir.name[len(proj) + 1:]
              if cve_dir.name.startswith(proj + "-") else cve_dir.name)
    img = f"hwiwonlee/secb.eval.x86_64.{proj}.cve-{cve_id}:patch"
    tag = re.sub(r'[^a-z0-9]', '', f"{proj}{cve_id}{variant}".lower())[:50]
    ctr = f"smoke-{tag}"
    var_dir = cve_dir / variant
    build_cfg = var_dir / "build_config.toml"
    rt_cfg = var_dir / "runtime_config.toml"
    out = {"cve": f"{proj}/{cve_dir.name}", "variant": variant, "status": "ERROR",
           "checks": {}, "reason": ""}
    if not (build_cfg.is_file() and rt_cfg.is_file()):
        out["reason"] = f"missing config: {var_dir}"
        return out

    try:
        rt = tomllib.loads(rt_cfg.read_text())
        t = rt["target"]; corpus = rt["corpus"]
        v1_bin = t["v1_bin"]; v2_bin = t["v2_bin"]
        out_dir = corpus["output_dir"]   # /testcase/libafl-findings-...
        # gate.mode determines how Check 2/4 interpret single-gate firing.
        # "any" (the project default per Rule 6b) means one gate is sufficient;
        # "all" requires both. Match production semantics in the smoke check.
        gate_mode = rt.get("gate", {}).get("mode", "any")
    except (KeyError, TypeError, tomllib.TOMLDecodeError) as e:
        out["reason"] = f"malformed runtime_config {rt_cfg}: {e}"
        return out
    canonical_patch = _patch_basename(build_cfg.read_text(), "patch_file")
    if not canonical_patch:
        out["reason"] = "no patch_file in build_config"
        return out
    patch_arg_host = cve_dir / canonical_patch

    container_up = False
    try:
        _docker(["rm", "-f", ctr], timeout=60)
        r = _docker(["run", "-d", "--platform", "linux/amd64", "--network", "host",
                     "--name", ctr, img, "sleep", "1800"], timeout=300)
        if r.returncode != 0:
            out["reason"] = f"docker run failed: {r.stderr[-200:]}"
            return out
        container_up = True

        cmd = [str(REPO / "setup_container.sh"), "--smoke-test", "--skip-fuzzer-build",
               "--fuzzer-bin", str(fuzzer_bin)]
        if patch_v1:
            cmd += ["--patch-v1", str(patch_v1)]
        cmd += [ctr, str(build_cfg), str(rt_cfg), str(patch_arg_host)]
        env = {**os.environ, "DFW_DEBUG": "1"}
        setup = subprocess.run(cmd, capture_output=True, text=True, timeout=1800, env=env)
        setup_log = setup.stdout + setup.stderr

        out["setup_returncode"] = setup.returncode
        if setup.returncode != 0:
            out["reason"] = (
                f"setup_container.sh failed with exit {setup.returncode}; "
                f"last 500 chars of log: {setup_log[-500:]!r}"
            )
            return out

        # Check 1: build
        e1 = _docker(["exec", ctr, "test", "-x", v1_bin], timeout=30).returncode
        e2 = _docker(["exec", ctr, "test", "-x", v2_bin], timeout=30).returncode
        out["checks"]["1_build"] = {
            "passed": e1 == 0 and e2 == 0,
            "reason": f"v1_bin={'OK' if e1==0 else 'MISSING'} v2_bin={'OK' if e2==0 else 'MISSING'}",
        }

        # Check 3: fuzzer clean (parse the setup_container log, which includes
        # the in-container 60s smoke fuzz output)
        bad = parse_fuzz_log_for_failures(setup_log)
        out["checks"]["3_clean"] = {
            "passed": len(bad) == 0,
            "reason": "no failure patterns in setup_container log" if not bad else f"found: {bad}",
        }

        # Check 5: corpus grew (from the 60s smoke fuzz that just ran)
        n_corpus_raw = _docker(["exec", ctr, "bash", "-c",
                                f"ls {shlex.quote(out_dir)}/corpus 2>/dev/null | wc -l"],
                               timeout=30).stdout.strip()
        n_corpus = int(n_corpus_raw or "0")
        out["checks"]["5_corpus_grew"] = {
            "passed": n_corpus >= 2,
            "reason": f"corpus_size={n_corpus} (want >= 2)",
        }

        # Check 6: divergence found (vuln_vs_dev only — the PoC seed should
        # immediately trigger v1-crash + v2-clean, captured as an objective by
        # the v1_signal_killed rule that setup_container.sh --smoke-test
        # injects into /tmp/libafl-smoke.toml).
        # LibAFL writes objectives to <output_dir>/solutions/ (its OnDiskCorpus
        # for solutions). The harness ALSO writes per-rule entries under
        # <output_dir>/crashes/<rule_id>/, but solutions/ is the canonical
        # objective count.
        if variant == "vuln_vs_dev":
            n_obj_raw = _docker(["exec", ctr, "bash", "-c",
                                 f"ls {shlex.quote(out_dir)}/solutions 2>/dev/null | wc -l"],
                                timeout=30).stdout.strip()
            n_obj = int(n_obj_raw or "0")
            out["checks"]["6_divergence"] = {
                "passed": n_obj >= 1,
                "reason": f"objectives_found={n_obj} (solutions/ dir)",
            }
        else:
            out["checks"]["6_divergence"] = {"passed": True, "reason": "n/a (not vuln_vs_dev)"}

        # Check 7: findings dir populated. Requires corpus/ dir (the primary
        # evidence the fuzzer ran). fuzz.log is NOT written by --smoke-test
        # mode (only by campaign runs that explicitly redirect via shell), so
        # don't require it. seeds_coverage is opportunistic — informational.
        corpus_present = _docker(["exec", ctr, "bash", "-c",
                                  f"test -d {shlex.quote(out_dir)}/corpus && echo Y || echo N"],
                                 timeout=30).stdout.strip()
        seeds_cov_present = _docker(["exec", ctr, "bash", "-c",
                                     f"test -d {shlex.quote(out_dir)}/seeds_coverage && echo Y || echo N"],
                                    timeout=30).stdout.strip()
        out["checks"]["7_findings_dir"] = {
            "passed": corpus_present == "Y",
            "reason": (f"corpus={corpus_present} "
                       f"seeds_coverage={seeds_cov_present} (informational; fuzz.log only written by campaign mode, not smoke)"),
        }

        # Check 2 + Check 4: delegate to smoke_validate.check_poc_behavior, which
        # runs the actual fuzzer on the PoC-only seed with DFW_DEBUG=1 inside the
        # container and parses gate / sig / marker status from the exec log.
        # This overwrites the findings dir, so it MUST happen after Checks 5-7.
        pocs = sorted(cve_dir.glob("poc_seed.*"))
        if not pocs:
            out["checks"]["2_poc_behavior"] = {"passed": False, "reason": "no poc_seed.* in cve dir"}
            out["checks"]["4_markers"] = {"passed": False, "reason": "no poc_seed.* in cve dir"}
        else:
            poc = pocs[0]
            _docker(["cp", str(poc), f"{ctr}:/testcase/{poc.name}"], timeout=60)
            cpb = smoke_validate.check_poc_behavior(ctr, str(rt_cfg), f"/testcase/{poc.name}")
            out["poc_behavior_raw"] = cpb.get("raw", "")[:1000]
            ok2, reason2 = interpret_poc_behavior(variant, cpb.get("gate_v1"), cpb.get("gate_v2"),
                                                   cpb.get("v1_sig"), cpb.get("v2_sig"),
                                                   gate_mode=gate_mode)
            out["checks"]["2_poc_behavior"] = {"passed": ok2, "reason": reason2}
            # Check 4: match production gate semantics — under mode="any", a single
            # gate firing is sufficient. Same logic as Check 2's gate evaluation.
            g1, g2 = cpb.get("gate_v1"), cpb.get("gate_v2")
            if gate_mode == "all":
                markers_passed = g1 is True and g2 is True
            else:
                markers_passed = g1 is True or g2 is True
            out["checks"]["4_markers"] = {
                "passed": markers_passed,
                "reason": f"gate_v1={g1} gate_v2={g2} (mode={gate_mode!r}; from check_poc_behavior fuzz exec)",
            }

    finally:
        if container_up:
            _docker(["rm", "-f", ctr], timeout=60)

    out["status"] = "PASS" if all(c["passed"] for c in out["checks"].values()) else "FAIL"
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cve-dir", required=True, type=Path)
    ap.add_argument("--variant", required=True)
    ap.add_argument("--patch-v1", type=Path, default=None,
                     help="canonical dev_patch path for dev_vs_* variants (passes through to setup_container)")
    ap.add_argument("--fuzzer-bin", type=Path, default=Path("/tmp/libafl-fuzzer"))
    ap.add_argument("--results-out", type=Path,
                     help="append the result JSON as a line to this file")
    a = ap.parse_args()
    res = smoke_variant(a.cve_dir, a.variant, patch_v1=a.patch_v1, fuzzer_bin=a.fuzzer_bin)
    print(json.dumps(res, indent=2))
    if a.results_out:
        with open(a.results_out, "a") as f:
            f.write(json.dumps(res) + "\n")
    sys.exit(0 if res["status"] == "PASS" else 1)


if __name__ == "__main__":
    main()
