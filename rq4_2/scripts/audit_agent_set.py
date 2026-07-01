#!/usr/bin/env python3
"""Post-hoc safety net for set C (agent_generated_failure).

The build/test classifier in the harness is a heuristic, not a contract, so a build failure
could in principle slip into set C. This independently re-checks EVERY C member: read its
patched-side log and grep for a DEFINITIVE build-failure marker. Any hit is a suspected false
positive that must be inspected before trusting the Venn.

Usage:
    uv run python rq4_2/scripts/audit_agent_set.py <run_dir>
e.g. rq4_2/scripts/audit_agent_set.py rq4_2/agent_generated_tests_runs/ag_func_gpt52_<stamp>
"""
import csv
import importlib.util
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().with_name("run_agent_generated_tests_experiment.py")


def load_module():
    spec = importlib.util.spec_from_file_location("exp", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["exp"] = mod
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    run_dir = Path(sys.argv[1])
    rows = list(csv.DictReader((run_dir / "patch_evaluation_results.csv").open()))
    m = load_module()
    patterns = m.DEFINITIVE_BUILD_FAILURE_PATTERNS

    members = [r for r in rows if m.truthy(r["agent_generated_failure"])]
    suspects = []
    for r in members:
        logs = Path(r["logs_dir"])
        text = m._read_log_text(
            logs / "patched_generated_tests.stdout.log",
            logs / "patched_generated_tests.stderr.log",
        )
        hits = [p.pattern for p in patterns if p.search(text)]
        if hits:
            suspects.append((r["patch_evaluation_id"], hits[0]))

    print(f"set C members (agent_generated_failure=True): {len(members)}")
    print(f"suspected false positives (definitive build marker in patched log): {len(suspects)}")
    for pid, pat in suspects:
        print(f"  SUSPECT {pid}\n          matched: {pat}")
    if not members:
        print("note: C is empty — nothing to audit (and nothing to overclaim).")
    return 1 if suspects else 0


if __name__ == "__main__":
    raise SystemExit(main())
