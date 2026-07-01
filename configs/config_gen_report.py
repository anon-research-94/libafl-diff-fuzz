#!/usr/bin/env python3
"""Aggregate per-variant JSON records (one JSON object per line, from
create_variant.py --record) into a single human-readable end-of-run report.

Usage: config_gen_report.py records.jsonl
"""
import json, sys
from collections import defaultdict

def main():
    path = sys.argv[1]
    created, skipped, errors = [], [], []
    for line in open(path):
        line = line.strip()
        if not line:
            continue
        r = json.loads(line)
        {"created": created, "skipped_markers0": skipped, "error": errors}.get(
            r["status"], errors).append(r)
    print("=" * 70)
    print("CONFIG GENERATION REPORT")
    print("=" * 70)
    print(f"created:          {len(created)}")
    print(f"skipped markers=0:{len(skipped)}")
    print(f"errors:           {len(errors)}")
    if skipped:
        print("\n--- SKIPPED (markers=0, no gateable site) — REVIEW THESE ---")
        for r in skipped:
            print(f"  {r['variant']}: {r['reason']}")
    if errors:
        print("\n--- ERRORS — REVIEW THESE ---")
        for r in errors:
            print(f"  {r['variant']}: {r.get('reason','')}")

if __name__ == "__main__":
    main()
