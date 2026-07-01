"""Filter + summarize differential regression-testing results.

Companion to result_analysis/parse_results.py, for the regression-test campaign
(regression_summary_06-25.json). Restricts to the clean + native, high-confidence,
balanced 6-source panel and reports per-source *faithfulness* — how often a patch
leaves the project's own regression suite intact. See README.md.
"""

import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parents[2] / "data"         # libafl-diff-fuzz/data (CWD-independent)
DEFAULT_INPUT = DATA_DIR / "regression_summary_06-25.json"
DEFAULT_JSON_OUT = Path(__file__).resolve().parent / "out" / "regression_filtered_06-25.json"

# 6 patch sources (stragglers agent_patch/agentmem_patch excluded), fuzzing-study names
SOURCE_ORDER = ["dev_patch", "model_patch",
                "agenticrepair_gpt-5-mini", "agenticrepair_gpt-5.2",
                "smola_gpt-5-mini", "smola_gpt-5.2"]
SOURCE_LABEL = {"dev_patch": "dev", "model_patch": "SEC-bench",
                "agenticrepair_gpt-5-mini": "AgenticRepair-mini",
                "agenticrepair_gpt-5.2": "AgenticRepair-5.2",
                "smola_gpt-5-mini": "Smola-mini", "smola_gpt-5.2": "Smola-5.2"}
SOURCE_SET = set(SOURCE_ORDER)


def _kept(cm):                                                  # clean+native, high-conf, 6-source
    return (cm["instrumentation"] == "clean" and cm["build"] == "native"
            and cm["confidence"] == "high" and cm["patch"] in SOURCE_SET)


def load_filtered(path=DEFAULT_INPUT):
    """Return (rows, meta). Balanced panel = CVEs with a surviving high-confidence
    clean+native row for ALL 6 sources; rows = one dict per kept CVE x source."""
    data = json.load(open(path))
    per_cve = defaultdict(dict)                                 # (project,cve) -> {source: cm}
    cn_cves, all_cves = set(), set()
    for c in data["cves"]:
        key = (c["project"], c["cve"])
        all_cves.add(key)
        for cm in c["comparisons"]:
            if cm["instrumentation"] == "clean" and cm["build"] == "native":
                cn_cves.add(key)
            if _kept(cm):
                per_cve[key][cm["patch"]] = cm

    complete = {k: sd for k, sd in per_cve.items() if SOURCE_SET <= set(sd)}
    dropped = sorted(cn_cves - set(complete))                   # had clean+native, off the panel

    rows = []
    for (project, cve), sd in sorted(complete.items()):
        for src in SOURCE_ORDER:
            cm = sd[src]
            rows.append({"project": project, "cve": cve,
                         "source": src, "source_label": SOURCE_LABEL[src],
                         "regression_count": cm["regression_count"] or 0,
                         "improvement_count": cm["improvement_count"] or 0,
                         "regressions": list(cm["regressions"]),
                         "improvements": list(cm["improvements"])})
    meta = {
        "input": str(path), "generated_at": data.get("generated_at"),
        "filter": {"instrumentation": "clean", "build": "native", "confidence": "high",
                   "balanced_panel_all_sources": True,
                   "excluded_patches": ["agent_patch", "agentmem_patch"]},
        "sources": SOURCE_ORDER,
        "n_cves": len(complete), "n_rows": len(rows),
        "n_projects": len({p for p, _ in complete}),
        "dropped_cves": [f"{p}/{cv}" for p, cv in dropped],
        "cves_without_clean_native": [f"{p}/{cv}" for p, cv in sorted(all_cves - cn_cves)],
    }
    return rows, meta


def compute_faithfulness(rows):
    """Return (per_source_aggregates, sorted regressed-CVE list)."""
    agg = {s: {"source": s, "source_label": SOURCE_LABEL[s], "n": 0, "clean": 0,
               "regressed_cves": 0, "total_regressions": 0, "total_improvements": 0}
           for s in SOURCE_ORDER}
    regressed = set()
    for r in rows:
        a = agg[r["source"]]
        a["n"] += 1
        a["total_regressions"] += r["regression_count"]
        a["total_improvements"] += r["improvement_count"]
        if r["regression_count"] == 0:
            a["clean"] += 1
        else:
            a["regressed_cves"] += 1
            regressed.add((r["project"], r["cve"]))
    for a in agg.values():
        a["faithful_pct"] = round(100 * a["clean"] / a["n"], 1) if a["n"] else 0.0
    return [agg[s] for s in SOURCE_ORDER], sorted(regressed)


def _print_summary(meta, fa, regressed):
    print(f"Regression-testing summary  (campaign {meta['generated_at']})")
    print("  filter: instrumentation=clean, build=native, confidence=high, "
          "balanced 6-source panel (stragglers excluded)")
    print(f"  subset: {meta['n_cves']} CVEs x 6 sources = {meta['n_rows']} rows, "
          f"{meta['n_projects']} projects")
    print(f"  dropped (had clean+native, off panel): {len(meta['dropped_cves'])} "
          f"-> {', '.join(meta['dropped_cves']) or '(none)'}")
    if meta["cves_without_clean_native"]:
        print(f"  no clean+native slice at all: {', '.join(meta['cves_without_clean_native'])}")
    print(f"  CVEs regressed by >=1 source: {len(regressed)}")
    print()
    hdr = (f"{'source':<20}{'n':>4}{'clean':>7}{'faithful%':>11}"
           f"{'regCVEs':>9}{'totReg':>8}{'totImp':>8}")
    print(hdr)
    print("-" * len(hdr))
    for a in sorted(fa, key=lambda x: -x["faithful_pct"]):          # most faithful first
        print(f"{a['source_label']:<20}{a['n']:>4}{a['clean']:>7}{a['faithful_pct']:>10.1f}%"
              f"{a['regressed_cves']:>9}{a['total_regressions']:>8}{a['total_improvements']:>8}")


def write_json(path, meta, fa, regressed, rows):
    out = dict(meta)
    out["regressed_cves"] = [f"{p}/{cv}" for p, cv in regressed]
    out["faithfulness"] = fa
    out["rows"] = rows
    path.parent.mkdir(parents=True, exist_ok=True)
    json.dump(out, open(path, "w"), indent=2)
    print(f"\nwrote filtered JSON: {path}")


def write_csv(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["project", "cve", "source", "source_label",
                    "regression_count", "improvement_count", "regressions", "improvements"])
        for r in rows:
            w.writerow([r["project"], r["cve"], r["source"], r["source_label"],
                        r["regression_count"], r["improvement_count"],
                        ";".join(r["regressions"]), ";".join(r["improvements"])])
    print(f"wrote CSV: {path}")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    ap.add_argument("--json-out", type=Path, default=DEFAULT_JSON_OUT,
                    help="filtered/processed output JSON (default out/regression_filtered_06-25.json)")
    ap.add_argument("--no-json", action="store_true", help="skip writing the output JSON")
    ap.add_argument("--csv-out", type=Path, help="optional per-row CSV")
    args = ap.parse_args()

    rows, meta = load_filtered(args.input)
    fa, regressed = compute_faithfulness(rows)
    _print_summary(meta, fa, regressed)
    if not args.no_json:
        write_json(args.json_out, meta, fa, regressed, rows)
    if args.csv_out:
        write_csv(args.csv_out, rows)


if __name__ == "__main__":
    main()
