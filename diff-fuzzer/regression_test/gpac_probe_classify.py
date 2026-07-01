#!/usr/bin/env python3
"""Classify gpac tests as flaky / stable from N repeat-run all_results.xml files.

A test is FLAKY iff its verdict varies across identical repeat runs of one fixed
build (code held constant -> any variation is nondeterminism). Stable tests are
NOT flaky: if such a test differs vuln-vs-patched in a sweep, that's a REAL signal
to keep, not filter.

Usage:
    gpac_probe_classify.py run_*.xml [--report report.json]
      --report  cross-reference the sweep's differing-test set: for each test that
                produced a reg/impr, say whether the probe proves it flaky (filter)
                or stable (keep/investigate).
"""
import argparse
import glob
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

_TEST = re.compile(r'name="([^"]+)"[^>]*result="([^"]*)"')   # same shape as extract_gpac


def verdict(result: str) -> str:
    return "fail" if re.search(r"fail|error", result, re.I) else "pass"


def load_run(path: str) -> dict:
    """One all_results.xml -> {test_name: 'pass'|'fail'}."""
    text = Path(path).read_text(errors="replace")
    return {name: verdict(res) for name, res in _TEST.findall(text)}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("xml", nargs="+", help="the N repeat-run all_results.xml files")
    ap.add_argument("--report", type=Path,
                    help="EXISTING sweep-results JSON to cross-ref the differing set (input, not written)")
    args = ap.parse_args(argv)

    files = sorted(f for pat in args.xml for f in glob.glob(pat))
    if not files:
        sys.exit("no xml files matched")
    runs = [load_run(f) for f in files]
    n = len(runs)

    # per test: list of verdicts across the n runs (only runs where the test appeared)
    seen = defaultdict(list)
    for r in runs:
        for t, v in r.items():
            seen[t].append(v)

    flaky, stable_pass, stable_fail = {}, set(), set()
    for t, verdicts in seen.items():
        npass, nfail = verdicts.count("pass"), verdicts.count("fail")
        if npass and nfail:
            flaky[t] = (npass, nfail)
        elif nfail:
            stable_fail.add(t)
        else:
            stable_pass.add(t)

    print(f"runs={n}  tests_seen={len(seen)}  "
          f"FLAKY={len(flaky)}  stable_pass={len(stable_pass)}  stable_fail={len(stable_fail)}")
    print("\n=== FLAKY (verdict varied across identical runs) ===")
    for t, (p, f) in sorted(flaky.items(), key=lambda kv: -min(kv[1])):  # most-balanced first
        print(f"  {t:42} pass={p:>2} fail={f:>2}")

    # Cross-check the probe's classification against the live _GPAC_FLAKY filter:
    # what would it miss (proven-flaky but unfiltered) and what would it over-drop
    # (a STABLE test caught by a flaky pattern -> a real regression silently hidden)?
    try:
        from extractors import _GPAC_FLAKY
    except Exception:                       # noqa: BLE001 — run standalone w/o the package
        _GPAC_FLAKY = None
    if _GPAC_FLAKY is not None:
        missed = sorted(t for t in flaky if not _GPAC_FLAKY.search(t))
        overdropped = sorted(t for t in (stable_pass | stable_fail) if _GPAC_FLAKY.search(t))
        print("\n=== vs current _GPAC_FLAKY filter ===")
        print(f"  proven-flaky NOT yet filtered (ADD):  {missed or 'none — filter covers all'}")
        print(f"  STABLE tests the filter drops (over-filter risk):  "
              f"{overdropped or 'none — no stable test matches a flaky pattern'}")

    # --report = an EXISTING sweep-results JSON to cross-ref (an input, not an output).
    if args.report and not args.report.is_file():
        print(f"\n[--report] {args.report} not found — it must be an existing sweep-results "
              f"JSON to cross-ref (this flag reads, it does not write a report).", file=sys.stderr)
    elif args.report:
        rep = json.loads(args.report.read_text())
        differing = set()
        for c in rep["cves"]:
            if c["project"] != "gpac":
                continue
            for cmp in c["comparisons"]:
                differing |= set(cmp.get("regressions") or [])
                differing |= set(cmp.get("improvements") or [])
        print(f"\n=== sweep differing-set ({len(differing)} tests): probe verdict ===")
        for t in sorted(differing):
            if t in flaky:
                tag = f"FLAKY (filter)        pass/fail={flaky[t]}"
            elif t in seen:
                tag = "STABLE (keep/investigate)"
            else:
                tag = "not seen in probe (re-probe / media-gated?)"
            print(f"  {t:42} {tag}")

    # ready-to-paste alternation of proven-flaky names for _GPAC_FLAKY
    if flaky:
        print("\n=== proven-flaky test names (add to _GPAC_FLAKY) ===")
        print("|".join(re.escape(t) for t in sorted(flaky)))


if __name__ == "__main__":
    main()
