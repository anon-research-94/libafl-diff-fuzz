#!/usr/bin/env python
"""RQ4-2 divergence comparison: baseline AgenticRepair+GPT-5.2 vs OH-repair arms.

Reads one or more collect_results summary JSONs (records are union'd across files),
restricts to the shared set of CVEs present in all three vuln_vs_* variants, and
reports per-CVE meaningful-divergence rates plus a per-type breakdown. Counts only.

Arm mapping (per user): arm1 = no fuzzing feedback (rq4-oh-5.2-nofuzz),
arm2 = with fuzzing feedback (rq4-oh-5.2-fuzz).
"""
import argparse
import csv
import json
import sys
from collections import defaultdict
from pathlib import Path

# Reuse the shared figure style + divergence semantics from the result_analysis pipeline.
SCRIPT_DIR = Path(__file__).resolve().parent
RESULT_ANALYSIS = SCRIPT_DIR.parent / "result_analysis"
sys.path.insert(0, str(RESULT_ANALYSIS))
from vis_results import apply_style, save, is_meaningful  # noqa: E402
from parse_results import div_cond_rename  # noqa: E402

# (variant id, machine label, display label) -- order is the comparison axis baseline -> arm1 -> arm2
VARIANTS = [
    ("vuln_vs_agentic-5.2",       "baseline_ar5.2", "AR+5.2"),
    ("vuln_vs_rq4-oh-5.2-nofuzz", "arm1_oh_nofuzz", "OH no-fuzz"),
    ("vuln_vs_rq4-oh-5.2-fuzz",   "arm2_oh_fuzz",   "OH +fuzz"),
]
# bar colors: neutral gray for the baseline reference; distinct Set2 hues for the two arms
BAR_COLORS = ["#b0b0b0", "#8da0cb", "#66c2a5"]
VARIANT_IDS = [v[0] for v in VARIANTS]
# Meaningful divergence types in vuln_vs_* (v1_signal_killed is absent there by design).
MEANINGFUL_RULES = ["cond1_v2_crash", "cond3_exit_code", "cond4_output_diff"]
ALL_RULES = MEANINGFUL_RULES + ["cond2_both_crash"]
SHORT_RUN_S = 3000  # flag runs that ended well short of the 1h target


def load_union(paths):
    """Union records from several summaries, keyed (project, cve_lower, variant)."""
    merged, conflicts = {}, []
    for p in paths:
        with open(p) as f:
            data = json.load(f)
        for r in data["records"]:
            k = (r["project"], r["cve"].lower(), r["variant"])
            if k in merged and merged[k].get("divergences") != r.get("divergences"):
                conflicts.append(k)
            merged[k] = r
    return merged, conflicts


def shared_instances(merged):
    """CVE instances (project.cve) having a record for all three target variants."""
    by_inst = defaultdict(dict)
    for (proj, cve, variant), rec in merged.items():
        if variant in VARIANT_IDS:
            by_inst[f"{proj}.{cve}"][variant] = rec
    shared = sorted(i for i, vs in by_inst.items() if all(v in vs for v in VARIANT_IDS))
    dropped = sorted(i for i, vs in by_inst.items() if i not in shared)
    return by_inst, shared, dropped


def rule_counts(rec):
    div = rec.get("divergences") or {}
    return {r: int(div.get(r, 0)) for r in ALL_RULES}


def build_rows(by_inst, shared):
    """One row per (instance, variant) over the shared set."""
    rows = []
    for inst in shared:
        proj, cve = inst.split(".", 1)
        for variant_id, mlabel, _ in VARIANTS:
            rec = by_inst[inst][variant_id]
            counts = rule_counts(rec)
            dur = rec.get("run_duration_seconds")
            rows.append({
                "project": proj,
                "cve": cve,
                "variant": variant_id,
                "arm": mlabel,
                "total_divergences": rec.get("total_divergences", 0),
                **{div_cond_rename(r): counts[r] for r in ALL_RULES},
                "has_meaningful": is_meaningful(rec.get("divergences")),
                "n_meaningful_types": sum(1 for r in MEANINGFUL_RULES if counts[r] > 0),
                "run_status": rec.get("run_status"),
                "run_duration_seconds": dur,
                "short_run": bool(dur is not None and dur < SHORT_RUN_S),
                "compare_stdout": rec.get("compare_stdout"),
            })
    return rows


def aggregate(rows):
    """Per-variant tallies over the shared CVEs."""
    agg = {}
    n_cves = len({r["cve"] for r in rows})
    for variant_id, mlabel, flabel in VARIANTS:
        vrows = [r for r in rows if r["variant"] == variant_id]
        agg[variant_id] = {
            "arm": mlabel,
            "label": flabel.replace("\n", " "),
            "n_cves": len(vrows),
            "n_meaningful": sum(1 for r in vrows if r["has_meaningful"]),
            "n_none": sum(1 for r in vrows if not r["has_meaningful"]),
            **{div_cond_rename(r): sum(1 for vr in vrows if vr[div_cond_rename(r)] > 0)
               for r in ALL_RULES},
            "sum_divergences": sum(r["total_divergences"] for r in vrows),
        }
    return n_cves, agg


def print_table(n_cves, agg):
    print(f"\nRQ4-2 vuln-vs-patch divergences over {n_cves} shared CVEs")
    print("(cells = # CVEs triggering that divergence type)\n")
    type_cols = [div_cond_rename(r) for r in MEANINGFUL_RULES] + ["BothCrash"]
    header = f"{'variant':30s}{'AnyMeaningful':>15s}{'None':>7s}" + "".join(f"{c:>16s}" for c in type_cols)
    print(header)
    print("-" * len(header))
    for variant_id, _, _ in VARIANTS:
        a = agg[variant_id]
        line = f"{a['label']:30s}{a['n_meaningful']:>10d}/{a['n_cves']:<4d}{a['n_none']:>7d}"
        line += "".join(f"{a[c]:>16d}" for c in type_cols)
        print(line)
    print(f"\n(raw total divergence inputs, all CVEs summed:  " +
          ", ".join(f"{agg[v]['label']}={agg[v]['sum_divergences']}" for v, _, _ in VARIANTS) + ")")


def write_csvs(rows, n_cves, agg, out_dir):
    out_dir.mkdir(parents=True, exist_ok=True)
    long_path = out_dir / "rq42_divergence_comparison.csv"
    fields = ["project", "cve", "variant", "arm", "total_divergences",
              *[div_cond_rename(r) for r in ALL_RULES],
              "has_meaningful", "n_meaningful_types", "run_status",
              "run_duration_seconds", "short_run", "compare_stdout"]
    with long_path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    print(f"  wrote {long_path}")

    sum_path = out_dir / "rq42_divergence_summary.csv"
    scols = ["variant", "arm", "label", "n_cves", "n_meaningful", "n_none",
             *[div_cond_rename(r) for r in ALL_RULES], "sum_divergences"]
    with sum_path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=scols)
        w.writeheader()
        for variant_id, _, _ in VARIANTS:
            w.writerow({"variant": variant_id, **agg[variant_id]})
    print(f"  wrote {sum_path}")


def fig_bars(n_cves, agg, fig_dir, dpi):
    import matplotlib.pyplot as plt
    import numpy as np
    apply_style()
    plt.rcParams["font.serif"] = ["Times New Roman", "Times", "DejaVu Serif"]
    title_fs, label_fs, tick_fs, leg_fs, val_fs = 37, 34, 31, 30, 30

    # "PatchCrashOnly" reads clearer than the canonical "V2CrashOnly" on the axis.
    metrics = ["Any"] + [("PatchCrashOnly" if r == "cond1_v2_crash" else div_cond_rename(r))
                         for r in MEANINGFUL_RULES]
    x = np.arange(len(metrics)) * 1.45   # spread groups so long type labels don't crowd
    width = 0.32

    fig, ax = plt.subplots(figsize=(13, 7))
    for i, (variant_id, _, flabel) in enumerate(VARIANTS):
        a = agg[variant_id]
        counts = [a["n_meaningful"]] + [a[div_cond_rename(r)] for r in MEANINGFUL_RULES]
        vals = [100.0 * c / n_cves for c in counts]   # % of total CVEs
        bars = ax.bar(x + (i - 1) * width, vals, width, label=flabel,
                      color=BAR_COLORS[i], edgecolor="black", linewidth=0.4)
        ax.bar_label(bars, fmt="%.0f", fontsize=val_fs, padding=2)

    ax.set_xticks(x)
    ax.set_xticklabels(metrics, fontsize=27)   # smaller than tick_fs so long labels don't overlap
    ax.tick_params(axis="y", labelsize=tick_fs)
    ax.set_ylabel(f"% of total CVEs (N={n_cves})", fontsize=label_fs)
    ax.legend(fontsize=leg_fs)
    ax.set_ylim(0, 118)   # headroom so the 100% bar's value label clears the top spine
    ax.xaxis.grid(False)           # drop vertical gridlines; keep horizontal
    ax.yaxis.grid(True)
    fig_dir.mkdir(parents=True, exist_ok=True)
    save(fig, fig_dir / "rq42_divergence_bars.pdf", dpi)


def fig_heatmap(rows, n_cves, fig_dir, dpi):
    import matplotlib.pyplot as plt
    import numpy as np
    apply_style()
    plt.rcParams["font.serif"] = ["Times New Roman", "Times", "DejaVu Serif"]

    insts = sorted({f"{r['project']}.{r['cve']}" for r in rows})
    idx = {v[0]: j for j, v in enumerate(VARIANTS)}
    mat = np.zeros((len(insts), len(VARIANTS)), dtype=int)
    inst_row = {inst: i for i, inst in enumerate(insts)}
    for r in rows:
        mat[inst_row[f"{r['project']}.{r['cve']}"], idx[r["variant"]]] = r["n_meaningful_types"]

    # sort rows so richer/divergent CVEs cluster together
    order = sorted(range(len(insts)), key=lambda i: (-mat[i].sum(), -mat[i, 0], insts[i]))
    mat, insts = mat[order], [insts[i].replace("cve-", "") for i in order]

    fig, ax = plt.subplots(figsize=(8.5, max(11, 0.42 * len(insts))))
    im = ax.imshow(mat, aspect="auto", cmap="YlOrRd", vmin=0, vmax=3)
    ax.grid(False)                       # no gridlines bleeding through the cells
    ax.set_xticks(range(len(VARIANTS)))
    ax.set_xticklabels([v[2].replace("\n", " ") for v in VARIANTS], rotation=0, fontsize=28)
    ax.set_yticks(range(len(insts)))
    ax.set_yticklabels(insts, fontsize=16)
    for i in range(len(insts)):
        for j in range(len(VARIANTS)):
            ax.text(j, i, mat[i, j], ha="center", va="center", fontsize=18,
                    color="black" if mat[i, j] < 2 else "white")
    ax.set_title(f"Meaningful divergence types per CVE\n({n_cves} shared)", fontsize=26)
    cbar = fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04, ticks=[0, 1, 2, 3])
    cbar.set_label("# meaningful divergence types", fontsize=22)
    cbar.ax.tick_params(labelsize=19)
    fig_dir.mkdir(parents=True, exist_ok=True)
    save(fig, fig_dir / "rq42_divergence_heatmap.pdf", dpi)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--summary", action="append", required=True, type=Path,
                    help="collect_results summary JSON; repeatable (records are union'd)")
    ap.add_argument("--out-dir", type=Path, default=SCRIPT_DIR,
                    help="directory for CSV outputs (default: this script's dir)")
    ap.add_argument("--fig-dir", type=Path, default=SCRIPT_DIR / "out",
                    help="directory for PDF figures (default: <script dir>/out)")
    ap.add_argument("--dpi", type=int, default=160)
    ap.add_argument("--no-fig", action="store_true", help="skip figure generation")
    # Variant ids -- override for a different round (e.g. regfb).
    ap.add_argument("--baseline-variant", default="vuln_vs_agentic-5.2")
    ap.add_argument("--arm1-variant", default="vuln_vs_rq4-oh-5.2-nofuzz")
    ap.add_argument("--arm2-variant", default="vuln_vs_rq4-oh-5.2-fuzz")
    args = ap.parse_args(argv)

    global VARIANTS, VARIANT_IDS
    VARIANTS = [
        (args.baseline_variant, "baseline_ar5.2", "AR+5.2"),
        (args.arm1_variant,     "arm1_oh_nofuzz", "OH no-fuzz"),
        (args.arm2_variant,     "arm2_oh_fuzz",   "OH +fuzz"),
    ]
    VARIANT_IDS = [v[0] for v in VARIANTS]

    merged, conflicts = load_union(args.summary)
    if conflicts:
        print(f"[warn] {len(conflicts)} keys present in >1 summary with differing divergences "
              "(kept last):")
        for k in conflicts:
            print(f"    {k}")

    by_inst, shared, dropped = shared_instances(merged)
    print(f"shared CVEs (all 3 variants): {len(shared)}")
    if dropped:
        print(f"dropped CVEs (missing >=1 variant): {len(dropped)}")
        for i in dropped:
            have = sorted(v.replace("vuln_vs_", "") for v in by_inst[i])
            print(f"    {i}: have {have}")

    rows = build_rows(by_inst, shared)
    n_cves, agg = aggregate(rows)
    print_table(n_cves, agg)

    # data-quality footnotes
    shorts = sorted({(r["project"], r["cve"], r["arm"]) for r in rows if r["short_run"]})
    if shorts:
        print("\n[note] short runs (<%ds) in the shared set:" % SHORT_RUN_S)
        for proj, cve, arm in shorts:
            print(f"    {proj}.{cve} | {arm}")

    write_csvs(rows, n_cves, agg, args.out_dir)
    if not args.no_fig:
        fig_bars(n_cves, agg, args.fig_dir, args.dpi)
        fig_heatmap(rows, n_cves, args.fig_dir, args.dpi)


if __name__ == "__main__":
    main()
