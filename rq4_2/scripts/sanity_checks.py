#!/usr/bin/env python3
"""Degenerate-result + happy-path hypothesis checks for the 3-set Venn experiment.

Correctness/degeneracy checks (1-4) gate the exit code: exit 1 if any fail (results not
trustworthy — investigate, do NOT publish). Check 5 reports whether the result supports the
paper's hypothesis ("test-based validation is insufficient"); an unexpected result there is a
finding to interpret, not a bug, so it never fails the exit code.

Usage:
    uv run python rq4_2/scripts/sanity_checks.py <run_dir> [panel.jsonl]
"""
import csv
import json
import sys
from pathlib import Path

DEFAULT_PANEL = Path("rq4_2/agent_generated_tests_prep_20260629_132350/targets/full_panel.jsonl")


def truthy(v):
    return v in (True, "True", "true", "1", 1)


def main() -> int:
    run_dir = Path(sys.argv[1])
    panel = Path(sys.argv[2]) if len(sys.argv) > 2 else DEFAULT_PANEL
    rows = list(csv.DictReader((run_dir / "patch_evaluation_results.csv").open()))
    counts = json.loads((run_dir / "analysis" / "venn_counts.json").read_text())
    panel_rows = [json.loads(line) for line in panel.open() if line.strip()]

    gates, info = [], []

    def gate(name, ok, detail):
        gates.append((ok, name, detail))

    # 1. Universe reproduces the paper's Figure 5 (this IS the same 402-eval universe).
    pf = sum(1 for r in panel_rows if truthy(r["fuzz_divergent"]))
    pr = sum(1 for r in panel_rows if truthy(r["regression_failed"]))
    gate("panel reproduces paper Fig5 (fuzz=128, reg=22)", pf == 128 and pr == 22, f"fuzz={pf} reg={pr}")

    # 2. Generation not degenerate: agent tests actually pass on the vulnerable baseline.
    n = len(rows) or 1
    vp = sum(1 for r in rows if truthy(r["vulnerable_success"]))
    gate("vuln-baseline pass not degenerate (>30%)", vp / n > 0.30,
         f"{vp}/{n} = {vp / n:.0%}  (old degenerate run was 3.5%)")

    # 3. Agent set is actually scorable for most of the universe (not all dropped to build_failed).
    ev = counts.get("agent_evaluable_total", 0)
    gate("agent-evaluable coverage reasonable (>50%)", ev > 0.5 * counts["n_patch_evaluations"],
         f"evaluable={ev}/{counts['n_patch_evaluations']}")

    # 4. No build-failure false positives leaked into set C.
    bad = [r for r in rows if truthy(r["agent_generated_failure"]) and r.get("patched_build_status") != "built"]
    gate("no build-fail false positives in C", not bad,
         f"{len(bad)} C members without patched_build_status=built")

    # 5. HAPPY PATH: a large fuzz-only region (A∖(B∪C)) = tests (even agent-augmented) miss what
    #    differential fuzzing catches. Not a correctness gate — a non-happy result is still valid.
    fo, ft = counts["fuzz_only"], counts["fuzz_total"]
    frac = fo / ft if ft else 0
    info.append((frac > 0.5,
                 "happy path: fuzz-only is the majority of fuzz divergences",
                 f"fuzz_only(A∖(B∪C))={fo}/{ft} = {frac:.0%}; agent C total={counts['agent_generated_total']}, C∖A={counts['agent_generated_only']}"))

    print("== Correctness / degeneracy gates ==")
    for ok, name, detail in gates:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}")
    print("\n== Hypothesis (happy path) ==")
    for ok, name, detail in info:
        print(f"[{'HAPPY' if ok else 'UNEXPECTED'}] {name}: {detail}")

    ok_all = all(ok for ok, _, _ in gates)
    print("\nVERDICT:", "trustworthy" if ok_all else "INVESTIGATE — do not publish these numbers")
    return 0 if ok_all else 1


if __name__ == "__main__":
    raise SystemExit(main())
