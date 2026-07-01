#!/usr/bin/env python3
"""Prune redundant `solutions/` subdirectories from completed campaign results.

Every diverging input that LibAFL saves to a `solutions/` objective corpus is
also written — byte-identical, with richer per-rule categorisation and a
`.cov.json` coverage sidecar — under the sibling `crashes/<rule_id>/` tree (the
single `DivergenceObjective::is_interesting()` return value gates both writes).
The analysis pipeline (`collect_results.py`) reads only `crashes/`. So for
archived campaigns the `solutions/` dirs are redundant and can be reclaimed.

SAFETY
------
- Dry-run by default: prints what *would* be removed and the reclaimable size.
  Nothing is deleted unless you pass `--apply`.
- A target is any directory named `solutions` that has a sibling `crashes/`
  dir — the fuzzer always writes both as siblings in its output_dir, so this
  identifies a real findings dir under both the current
  `<run>/libafl-findings*/{crashes,solutions}` layout and the older flat
  `<run>/{crashes,solutions}` layout.
- The sibling `crashes/` is the redundancy guarantee: a `solutions/` with no
  `crashes/` sibling is SKIPPED and warned — we never delete the sole copy of a
  finding.
- Refuses to operate outside the resolved results root.

USAGE
-----
  python prune_solutions.py                 # dry-run over default fuzz-results
  python prune_solutions.py --root <dir>    # dry-run over a specific tree
  python prune_solutions.py --apply         # actually delete (after reviewing)
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys
from pathlib import Path

# Default results root: env override wins, else the repo's fuzz-results/ tree.
# This file lives at libafl-diff-fuzz/diff-fuzzer/result_analysis/, so the
# repo root is three parents up, and fuzz-results sits beside libafl-diff-fuzz.
_DEFAULT_ROOT = Path(
    os.environ.get(
        "DFW_RESULTS_ROOT",
        Path(__file__).resolve().parents[3] / "fuzz-results",
    )
)

def dir_size_bytes(path: Path) -> int:
    """Total size of all regular files under `path` (follows no symlinks)."""
    total = 0
    for root, _dirs, files in os.walk(path, followlinks=False):
        for name in files:
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except OSError:
                pass  # vanished/unreadable — ignore for the estimate
    return total


def human(n: int) -> str:
    f = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if f < 1024 or unit == "TiB":
            return f"{f:.1f} {unit}" if unit != "B" else f"{int(f)} B"
        f /= 1024
    return f"{f:.1f} TiB"


def find_solutions_dirs(root: Path) -> list[Path]:
    """Every `solutions/` dir under `root` that has a sibling `crashes/` dir.

    The sibling-`crashes/` test (rather than a parent-name match) catches both
    the current `<run>/libafl-findings*/solutions` layout and the older flat
    `<run>/solutions` layout, while never matching a stray non-findings dir.
    """
    found: list[Path] = []
    for dirpath, dirnames, _files in os.walk(root, followlinks=False):
        if "solutions" in dirnames and "crashes" in dirnames:
            found.append(Path(dirpath) / "solutions")
    return sorted(found)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=_DEFAULT_ROOT,
                    help=f"results tree to scan (default: {_DEFAULT_ROOT})")
    ap.add_argument("--apply", action="store_true",
                    help="actually delete (default is a dry-run that deletes nothing)")
    args = ap.parse_args()

    root = args.root.resolve()
    if not root.is_dir():
        print(f"error: results root does not exist or is not a directory: {root}",
              file=sys.stderr)
        return 2

    targets = find_solutions_dirs(root)
    if not targets:
        print(f"No libafl-findings*/solutions directories found under {root}")
        return 0

    mode = "DELETE" if args.apply else "DRY-RUN (no changes)"
    print(f"Mode: {mode}")
    print(f"Root: {root}")
    print(f"Found {len(targets)} solutions dir(s).\n")

    reclaimable = 0
    to_delete: list[Path] = []
    skipped: list[Path] = []

    for sol in targets:
        # Safety invariant: never delete unless the crashes backup is present.
        crashes = sol.parent / "crashes"
        if not crashes.is_dir():
            skipped.append(sol)
            continue
        # Safety: stay inside the root.
        try:
            sol.relative_to(root)
        except ValueError:
            skipped.append(sol)
            continue
        reclaimable += dir_size_bytes(sol)
        to_delete.append(sol)

    for sol in to_delete:
        print(f"  [{'removed' if args.apply else 'would remove'}] {sol}")
        if args.apply:
            shutil.rmtree(sol)

    if skipped:
        print(f"\n  SKIPPED {len(skipped)} dir(s) with no sibling crashes/ "
              f"(not safe to delete):")
        for sol in skipped:
            print(f"    [skip] {sol}")

    verb = "Reclaimed" if args.apply else "Reclaimable"
    print(f"\n{verb}: {human(reclaimable)} across {len(to_delete)} dir(s).")
    if not args.apply:
        print("\nThis was a DRY-RUN. Re-run with --apply to delete.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
