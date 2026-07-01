#!/usr/bin/env python
"""RQ4-2 regression-test comparison: AgenticRepair+GPT-5.2 baseline vs OpenHands arms.

Consumes one or more `parse_regression_results.py` summary JSONs (the `cves` schema:
per-CVE `comparisons` with regression_count/improvement_count vs the vuln baseline).
Records are union'd across inputs, so agentic-5.2 can come from one summary and the
OH arms from another. Restricts to clean+native, high-confidence comparisons and to
the CVEs evaluated for all three sources.

Arm mapping (per user): arm1 = no fuzzing feedback (rq4-oh-5.2-nofuzz);
arm2 = with fuzzing feedback (rq4-oh-5.2-fuzz). Baseline = agenticrepair_gpt-5.2.
"""
import argparse
import csv
import json
import sys
from collections import defaultdict
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
RESULT_ANALYSIS = SCRIPT_DIR.parent / "result_analysis"
sys.path.insert(0, str(RESULT_ANALYSIS))
from vis_results import apply_style, save  # noqa: E402

# (patch source id, machine label, display label) -- baseline -> arm1 -> arm2
SOURCES = [
    ("agenticrepair_gpt-5.2", "baseline_ar5.2", "AR+5.2"),
    ("rq4-oh-5.2-nofuzz",     "arm1_oh_nofuzz", "OH no-fuzz"),
    ("rq4-oh-5.2-fuzz",       "arm2_oh_fuzz",   "OH +fuzz"),
]
SRC_IDS = [s[0] for s in SOURCES]


def load_comparisons(paths, instrumentation, build, confidences):
    """Union -> {(project, cve): {patch: comparison}} for the chosen instr/build/confidence."""
    by_cve = defaultdict(dict)
    for p in paths:
        data = json.load(open(p))
        for entry in data.get("cves", []):
            key = (entry["project"], entry["cve"])
            for c in entry.get("comparisons", []):
                if c.get("instrumentation") != instrumentation or c.get("build") != build:
                    continue
                if confidences and c.get("confidence") not in confidences:
                    continue
                if c["patch"] in SRC_IDS:
                    by_cve[key][c["patch"]] = c
    return by_cve


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--input", action="append", required=True, type=Path,
                    help="parse_regression_results summary JSON; repeatable (union'd)")
    ap.add_argument("--instrumentation", default="clean")
    ap.add_argument("--build", default="native")
    ap.add_argument("--confidence", default="high",
                    help="comma-separated allowed confidences, or 'any' (default: high)")
    ap.add_argument("--out-dir", type=Path, default=SCRIPT_DIR)
    ap.add_argument("--fig-dir", type=Path, default=SCRIPT_DIR / "out")
    ap.add_argument("--dpi", type=int, default=160)
    ap.add_argument("--no-fig", action="store_true")
    # Arm/baseline patch tokens — override for a different round (e.g. regfb).
    ap.add_argument("--baseline-token", default="agenticrepair_gpt-5.2")
    ap.add_argument("--arm1-token", default="rq4-oh-5.2-nofuzz")
    ap.add_argument("--arm2-token", default="rq4-oh-5.2-fuzz")
    args = ap.parse_args(argv)

    global SOURCES, SRC_IDS
    SOURCES = [
        (args.baseline_token, "baseline_ar5.2", "AR+5.2"),
        (args.arm1_token,     "arm1_oh_nofuzz", "OH no-fuzz"),
        (args.arm2_token,     "arm2_oh_fuzz",   "OH +fuzz"),
    ]
    SRC_IDS = [s[0] for s in SOURCES]

    confidences = None if args.confidence == "any" else set(args.confidence.split(","))
    by_cve = load_comparisons(args.input, args.instrumentation, args.build, confidences)

    # coverage per source + shared set (CVEs evaluated for all three)
    cov = {sid: {k for k, v in by_cve.items() if sid in v} for sid in SRC_IDS}
    for sid, _, lbl in SOURCES:
        print(f"  {lbl:11s} ({sid}): {len(cov[sid])} CVEs")
    shared = sorted(set.intersection(*cov.values())) if all(cov.values()) else []
    print(f"\nshared CVEs (all 3 sources, {args.instrumentation}+{args.build}, "
          f"confidence={args.confidence}): {len(shared)}")
    missing = {sid for sid in SRC_IDS if not cov[sid]}
    if missing:
        print(f"[error] no comparisons found for: {missing}. Check --input / instr / build / confidence.")
        if not shared:
            return 1

    rows, agg = [], {}
    for sid, mlabel, _ in SOURCES:
        agg[sid] = {"n": 0, "regressed": 0, "improved": 0,
                    "total_regressions": 0, "total_improvements": 0}
    for proj, cve in shared:
        for sid, mlabel, _ in SOURCES:
            c = by_cve[(proj, cve)][sid]
            rc, ic = int(c.get("regression_count", 0)), int(c.get("improvement_count", 0))
            a = agg[sid]
            a["n"] += 1
            a["regressed"] += rc > 0
            a["improved"] += ic > 0
            a["total_regressions"] += rc
            a["total_improvements"] += ic
            rows.append({
                "project": proj, "cve": cve, "source": sid, "arm": mlabel,
                "regression_count": rc, "improvement_count": ic,
                "common_failures": c.get("common_failures"),
                "regressed": rc > 0,
                "regressions": ";".join(c.get("regressions", [])),
                "confidence": c.get("confidence"),
            })

    n = len(shared)
    print(f"\nRegression vs vuln over {n} shared CVEs ({args.instrumentation}+{args.build})")
    print(f"{'source':12s}{'CVEs regressed':>16s}{'total regr.':>13s}{'total impr.':>13s}{'faithful%':>11s}")
    print("-" * 65)
    for sid, _, lbl in SOURCES:
        a = agg[sid]
        faith = 100.0 * (a["n"] - a["regressed"]) / a["n"] if a["n"] else 0.0
        print(f"{lbl:12s}{a['regressed']:>10d}/{a['n']:<5d}{a['total_regressions']:>13d}"
              f"{a['total_improvements']:>13d}{faith:>10.1f}%")

    # CSVs
    args.out_dir.mkdir(parents=True, exist_ok=True)
    long_path = args.out_dir / "rq42_regression_comparison.csv"
    with long_path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(f"  wrote {long_path}")
    sum_path = args.out_dir / "rq42_regression_summary.csv"
    with sum_path.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["source", "label", "n_cves", "cves_regressed", "cves_improved",
                    "total_regressions", "total_improvements", "faithful_pct"])
        for sid, _, lbl in SOURCES:
            a = agg[sid]
            faith = round(100.0 * (a["n"] - a["regressed"]) / a["n"], 1) if a["n"] else 0.0
            w.writerow([sid, lbl, a["n"], a["regressed"], a["improved"],
                        a["total_regressions"], a["total_improvements"], faith])
    print(f"  wrote {sum_path}")

    if not args.no_fig:
        fig_reg_vs_imp(n, agg, args.fig_dir, args.dpi)
        fig_cves(rows, n, args.fig_dir, args.dpi)


def fig_reg_vs_imp(n, agg, fig_dir, dpi):
    """Diverging bar (per vis_reg_vs_imp): regression-suite test cases broken vs fixed."""
    import matplotlib.pyplot as plt
    import numpy as np
    apply_style()
    plt.rcParams["font.serif"] = ["Times New Roman", "Times", "DejaVu Serif"]
    title_fs, label_fs, tick_fs, val_fs = 29, 27, 30, 32

    data = [(flabel, agg[sid]["total_regressions"], agg[sid]["total_improvements"])
            for sid, _, flabel in SOURCES]
    y = np.arange(len(data))
    fig, ax = plt.subplots(figsize=(11, 5.6))
    ax.barh(y, [-d[1] for d in data], color="#d6604d", edgecolor="black", linewidth=0.6,
            label="regressions (broken)")
    ax.barh(y, [d[2] for d in data], color="#4393c3", edgecolor="black", linewidth=0.6,
            label="improvements (fixed)")
    for i, d in enumerate(data):
        if d[1]:
            ax.text(-d[1] - 0.6, i, str(d[1]), va="center", ha="right", fontsize=val_fs)
        if d[2]:
            ax.text(d[2] + 0.6, i, str(d[2]), va="center", ha="left", fontsize=val_fs)
    ax.set_yticks(list(y))
    ax.set_yticklabels([d[0] for d in data], fontsize=tick_fs)
    ax.invert_yaxis()                                   # AR+5.2 (baseline) on top
    ax.axvline(0, color="black", lw=0.8)
    left = max(d[1] for d in data) + 6
    right = max(d[2] for d in data) + 6
    ax.set_xlim(-left, right)
    ax.xaxis.set_major_formatter(plt.FuncFormatter(lambda x, _: f"{abs(int(x))}"))
    ax.tick_params(axis="x", labelsize=tick_fs)
    ax.set_xlabel("regression-suite test cases     ← broken   |   fixed →", fontsize=label_fs)
    ax.set_title("Regression-Suite Tests Broken vs. Fixed\nper Patch Variant", fontsize=title_fs)
    # legend below the axis so it never overlaps the (full-width) bars
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.24), ncol=2,
              frameon=False, fontsize=23)
    ax.xaxis.grid(True)
    ax.yaxis.grid(False)
    fig_dir.mkdir(parents=True, exist_ok=True)
    save(fig, fig_dir / "rq42_regression_reg_vs_imp.pdf", dpi)


def fig_cves(rows, n, fig_dir, dpi):
    """Per-CVE regression presence across the 3 variants -- shows the regressed
    sets are NOT identical (shared rows vs variant-specific rows)."""
    import matplotlib.pyplot as plt
    import numpy as np
    from matplotlib.colors import ListedColormap
    from matplotlib.patches import Patch
    apply_style()
    plt.rcParams["font.serif"] = ["Times New Roman", "Times", "DejaVu Serif"]

    insts = sorted({f"{r['project']}.{r['cve']}" for r in rows})
    idx = {sid: j for j, (sid, _, _) in enumerate(SOURCES)}
    row_of = {inst: i for i, inst in enumerate(insts)}
    mat = np.zeros((len(insts), len(SOURCES)), dtype=int)
    for r in rows:
        mat[row_of[f"{r['project']}.{r['cve']}"], idx[r["source"]]] = r["regression_count"]
    # only show CVEs that regress somewhere (clean = uninformative rows dropped)
    keep = [i for i in range(len(insts)) if mat[i].sum() > 0]
    order = sorted(keep, key=lambda i: (-mat[i].sum(), insts[i]))
    mat, insts = mat[order], [insts[i].replace("cve-", "") for i in order]

    # binary color (regressed / not) so a single large-count CVE doesn't wash out the rest;
    # the actual count is annotated in each regressed cell.
    binmat = (mat > 0).astype(int)
    cmap = ListedColormap(["#f0f0f0", "#d6604d"])
    fig, ax = plt.subplots(figsize=(9, max(4.5, 0.7 * len(insts) + 1.8)))
    ax.imshow(binmat, aspect="auto", cmap=cmap, vmin=0, vmax=1)
    ax.grid(False)                       # no gridlines bleeding through the cells
    ax.set_xticks(range(len(SOURCES)))
    ax.set_xticklabels([lbl for _, _, lbl in SOURCES], fontsize=28)
    ax.set_yticks(range(len(insts)))
    ax.set_yticklabels(insts, fontsize=20)
    for i in range(len(insts)):
        for j in range(len(SOURCES)):
            if mat[i, j]:
                ax.text(j, i, mat[i, j], ha="center", va="center", fontsize=22, color="white")
    ax.set_title(f"CVEs with Regressions by Patch Variant (N={n})", fontsize=26)
    handles = [Patch(facecolor="#d6604d", edgecolor="black", label="regression (cell = # tests)"),
               Patch(facecolor="#f0f0f0", edgecolor="black", label="no regression")]
    ax.legend(handles=handles, loc="upper center", bbox_to_anchor=(0.5, -0.06 - 0.5 / len(insts)),
              ncol=2, fontsize=24, frameon=False)
    fig_dir.mkdir(parents=True, exist_ok=True)
    save(fig, fig_dir / "rq42_regression_cves.pdf", dpi)


if __name__ == "__main__":
    main()
