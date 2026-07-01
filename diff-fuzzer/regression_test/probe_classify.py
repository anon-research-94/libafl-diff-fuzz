#!/usr/bin/env python3
"""Classify a project's tests flaky/stable from a repeat_probe run.

For each iteration, extractors.extract(project, iter_dir).failures is the named failing
set; a test is flaky iff its membership varies across iters (code held constant). Reports
flaky + stable_fail; everything else is stable-pass. Run after repeat_probe.py.

NOTE: reads the EXTRACTOR's output, which for gpac is already _GPAC_FLAKY-filtered — so
this tool is for the unfiltered projects; gpac uses gpac_probe_classify.py.
"""
from __future__ import annotations
import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import extractors


def iter_failure_sets(project: str, probe_dir: Path) -> list:
    """One named failure set per iter_* dir (None if extraction fell back off the named
    extractor, e.g. to exit codes)."""
    out = []
    for it in sorted(Path(probe_dir).glob("iter_*")):
        nr = extractors.extract(project, it)
        out.append(nr.failures if nr.source == "extractor" else None)
    return out


def classify(failure_sets: list) -> dict:
    """flaky = a test failing in some-but-not-all valid iters; stable_fail = in all valid
    iters. Valid iters exclude None (unusable extraction)."""
    valid = [s for s in failure_sets if s is not None]
    n = len(valid)
    counts: dict = {}
    for s in valid:
        for t in s:
            counts[t] = counts.get(t, 0) + 1
    flaky = {t: c for t, c in counts.items() if 0 < c < n}
    stable_fail = {t for t, c in counts.items() if c == n and n > 0}
    return {"n_valid": n, "flaky": flaky, "stable_fail": stable_fail}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Classify flaky tests from a repeat_probe run.")
    ap.add_argument("probe_dir", type=Path, help="probe_root/<project>/<stamp>/ directory")
    args = ap.parse_args(argv)
    meta_path = args.probe_dir / "probe_meta.json"
    if not meta_path.is_file():
        sys.exit(f"[classify] no probe_meta.json in {args.probe_dir} (probe did not finish)")
    meta = json.loads(meta_path.read_text())
    project = meta["project"]
    sets = iter_failure_sets(project, args.probe_dir)
    res = classify(sets)
    n, flaky, stable_fail = res["n_valid"], res["flaky"], res["stable_fail"]
    print(f"project={project}  iters={len(sets)} (valid={n})  "
          f"FLAKY={len(flaky)}  stable_fail={len(stable_fail)}")
    if flaky:
        print("\n=== FLAKY (failure varied across identical runs) ===")
        for t, c in sorted(flaky.items(), key=lambda kv: -kv[1]):
            print(f"  {t:48} failed {c}/{n}")
        print("\n=== proven-flaky names ===")
        print("|".join(re.escape(t) for t in sorted(flaky)))
    else:
        print("  no flaky tests detected")
    return 0


if __name__ == "__main__":
    sys.exit(main())
