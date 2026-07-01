"""Visualize differential regression-testing results.

Companion to result_analysis/vis_results.py. Consumes the same balanced 6-source panel
as filter_regression_results.py (clean + native, high-confidence, all-6-sources) and writes
publication-quality PNGs of patch faithfulness. Run from anywhere. See README.md.
"""

import argparse
import sys
from collections import defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
from matplotlib.patches import Patch  # noqa: E402

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import filter_regression_results as pr  # noqa: E402

# Reuse the shared style/save from result_analysis (imports allowed, no edits); fallback local.
sys.path.insert(0, str(HERE.parent / "result_analysis"))
try:
    from vis_results import apply_style, save
except Exception:                                               # pragma: no cover
    import seaborn as sns

    def apply_style():
        sns.set_theme(style="whitegrid")
        plt.rcParams.update({"font.family": "serif",
                             "font.serif": ["Times New Roman", "Times", "DejaVu Serif"],
                             "font.size": 13, "axes.titlesize": 18, "axes.titleweight": "bold",
                             "axes.labelsize": 14, "legend.fontsize": 12})

    def save(fig, path, dpi):
        path = path.with_suffix(".pdf")                         # vector PDF output
        fig.savefig(path, dpi=dpi, bbox_inches="tight")
        plt.close(fig)
        print(f"  wrote {path}")

SRC = pr.SOURCE_ORDER                                           # dev, SEC-bench, AR x2, Smola x2
LAB = pr.SOURCE_LABEL
LABELS = [LAB[s] for s in SRC]
ZERO_COLOR = "#ededed"
BAR_COLOR = "#4c72b0"                                           # single bar color (faithfulness)


def _ar(label):                                                # shorten AgenticRepair -> AR for tick labels
    return label.replace("AgenticRepair", "AR")


def _regressed_sets(rows):
    """source -> set of (project, cve) it regresses (>=1 broken test)."""
    s = defaultdict(set)
    for r in rows:
        if r["regression_count"] > 0:
            s[r["source"]].add((r["project"], r["cve"]))
    return s


# --- 1. faithfulness leaderboard -------------------------------------------
def fig_faithfulness(fa, out_dir, dpi):
    data = sorted(fa, key=lambda a: a["faithful_pct"])          # ascending -> most faithful on top
    fig, ax = plt.subplots(figsize=(8, 4.2))
    ax.barh([_ar(a["source_label"]) for a in data], [a["faithful_pct"] for a in data],
            color=BAR_COLOR, edgecolor="black", linewidth=0.6)
    for i, a in enumerate(data):                                # white bbox so labels clear the gridlines
        ax.text(a["faithful_pct"] + 1.5, i, f"{a['faithful_pct']:.1f}%  ({a['clean']}/{a['n']})",
                va="center", fontsize=12,
                bbox=dict(boxstyle="round,pad=0.15", facecolor="white", edgecolor="none", alpha=0.85))
    ax.set_xlim(0, 114)
    ax.set_xlabel("% of CVEs with no test regressions   (higher = more faithful)")
    ax.set_title("Patch faithfulness")
    save(fig, out_dir / "vis_faithfulness.png", dpi)


# --- 1b. regression rate (inverse of faithfulness) -------------------------
def fig_regression_rate(fa, out_dir, dpi):
    rate = lambda a: round(100 * a["regressed_cves"] / a["n"], 1) if a["n"] else 0.0
    data = sorted(fa, key=rate)                                 # ascending -> worst regressor on top
    fig, ax = plt.subplots(figsize=(8, 4.2))
    ax.barh([_ar(a["source_label"]) for a in data], [rate(a) for a in data],
            color="#d6604d", edgecolor="black", linewidth=0.6)
    for i, a in enumerate(data):
        ax.text(rate(a) + 0.4, i, f"{rate(a):.1f}%  ({a['regressed_cves']}/{a['n']})",
                va="center", fontsize=18,
                bbox=dict(boxstyle="round,pad=0.15", facecolor="white", edgecolor="none", alpha=0.85))
    top = int(np.ceil((max(rate(a) for a in data) + 4) / 5) * 5)   # round up to a multiple of 5
    ax.set_xlim(0, top)
    ax.set_xticks(np.arange(0, top + 1, 5))                     # whole-number ticks every 5
    ax.tick_params(axis="both", labelsize=18)
    ax.set_xlabel("% of CVEs with ≥1 test regression", fontsize=20)
    ax.set_title("Patch regression rate")
    save(fig, out_dir / "vis_regression_rate.png", dpi)


# --- 2. regressions vs improvements (diverging) ----------------------------
def fig_reg_vs_imp(fa, out_dir, dpi):
    data = sorted(fa, key=lambda a: a["total_regressions"])     # ascending -> heaviest on top
    y = range(len(data))
    fig, ax = plt.subplots(figsize=(8, 4.2))
    ax.barh(y, [-a["total_regressions"] for a in data], color="#d6604d",
            edgecolor="black", linewidth=0.6, label="regressions")
    ax.barh(y, [a["total_improvements"] for a in data], color="#4393c3",
            edgecolor="black", linewidth=0.6, label="improvements")
    for i, a in enumerate(data):
        if a["total_regressions"]:
            ax.text(-a["total_regressions"] - 0.8, i, str(a["total_regressions"]),
                    va="center", ha="right", fontsize=22)
        if a["total_improvements"]:
            ax.text(a["total_improvements"] + 0.8, i, str(a["total_improvements"]),
                    va="center", ha="left", fontsize=22)
    ax.set_yticks(list(y))
    ax.set_yticklabels([_ar(a["source_label"]) for a in data])
    ax.tick_params(axis="both", labelsize=20)
    ax.axvline(0, color="black", lw=0.8)
    left = max(a["total_regressions"] for a in data) + 7        # asymmetric: positive side stays tight
    right = max(a["total_improvements"] for a in data) + 7
    ax.set_xlim(-left, right)
    ax.xaxis.set_major_formatter(plt.FuncFormatter(lambda x, _: f"{abs(int(x))}"))
    ax.set_xlabel("named tests        ← broken      |      fixed →", fontsize=20)
    ax.set_title("Tests broken vs. fixed per patch source")
    ax.legend(loc="lower left", frameon=False, fontsize=20)
    save(fig, out_dir / "vis_reg_vs_imp.png", dpi)


# --- 3. project x source regression heatmap --------------------------------
def fig_heatmap_project(rows, out_dir, dpi):
    projs = sorted({r["project"] for r in rows})
    pidx = {p: i for i, p in enumerate(projs)}
    sidx = {s: j for j, s in enumerate(SRC)}
    M = np.zeros((len(projs), len(SRC)))
    for r in rows:
        M[pidx[r["project"]], sidx[r["source"]]] += r["regression_count"]
    masked = np.ma.masked_equal(M, 0)
    cmap = plt.cm.Reds.copy()
    cmap.set_bad(ZERO_COLOR)
    fig, ax = plt.subplots(figsize=(7, 0.45 * len(projs) + 1.6))
    im = ax.imshow(masked, cmap=cmap, aspect="auto", vmin=1, vmax=max(M.max(), 1))
    ax.grid(False)                                              # else whitegrid bisects cells
    ax.set_xticks(range(len(SRC)))
    ax.set_xticklabels(LABELS, rotation=30, ha="right")
    ax.set_yticks(range(len(projs)))
    ax.set_yticklabels(projs)
    fig.colorbar(im, ax=ax, label="tests broken (sum over project's CVEs)", shrink=0.8)
    ax.set_title("Where regressions concentrate: project × patch source\n"
                 "(gray = no regressions)")
    save(fig, out_dir / "vis_heatmap_project.png", dpi)


# --- 4. per-CVE regression detail (the regressed CVEs only) ----------------
def fig_regressed_cves(rows, out_dir, dpi):
    cell = defaultdict(dict)
    for r in rows:
        cell[(r["project"], r["cve"])][r["source"]] = r["regression_count"]
    regr = [k for k in cell if any(cell[k].get(s, 0) > 0 for s in SRC)]
    regr.sort(key=lambda k: (-sum(cell[k].get(s, 0) for s in SRC), k))   # heaviest first
    M = np.array([[cell[k].get(s, 0) for s in SRC] for k in regr], dtype=float)
    masked = np.ma.masked_equal(M, 0)
    cmap = plt.cm.OrRd.copy()
    cmap.set_bad(ZERO_COLOR)
    fig, ax = plt.subplots(figsize=(7, 0.32 * len(regr) + 1.6))
    im = ax.imshow(masked, cmap=cmap, aspect="auto", vmin=1, vmax=max(M.max(), 1))
    ax.grid(False)                                              # else whitegrid bisects cells
    ax.set_xticks(range(len(SRC)))
    ax.set_xticklabels(LABELS, rotation=30, ha="right")
    ax.set_yticks(range(len(regr)))
    ax.set_yticklabels([f"{p}/{cv}" for p, cv in regr], fontsize=9)
    fig.colorbar(im, ax=ax, label="tests broken", shrink=0.7)
    ax.set_title("Per-CVE regressions: CVEs broken by ≥1 source\n(gray = clean)")
    save(fig, out_dir / "vis_regressed_cves.png", dpi)


# --- 5. overlap Venn (5-set, pyvenn) ---------------------------------------
VENN5_COLORS = ["#66c2a5", "#fdae6b", "#e6550d", "#fa9fb5", "#c51b8a"]  # SEC-bench, AR-mini, AR-5.2, Smola-mini, Smola-5.2


def _draw_venn5(universe, title, out_path, dpi):
    """5-set Venn via pyvenn (symmetric 5-ellipse); only non-zero counts shown, bolded.
    The custom circle layout can't do 5 sets, so this uses the `venn` package."""
    try:
        from venn import venn as pyvenn
    except ImportError:
        print(f"  [venn] pyvenn not installed; skipping {out_path.name}. `pip install venn`.")
        return
    fig, ax = plt.subplots(figsize=(9, 8))
    try:
        pyvenn(universe, cmap=VENN5_COLORS, fmt="{size}", fontsize=12, legend_loc="upper left", ax=ax)
    except TypeError:                                          # older pyvenn without cmap-as-list
        pyvenn(universe, fmt="{size}", fontsize=12, legend_loc="upper left", ax=ax)
    for t in ax.texts:                                         # hide zero regions; bold the rest
        if t.get_text() in ("", "0"):
            t.set_visible(False)
        else:
            t.set_fontweight("bold")
    ax.set_title(title)
    save(fig, out_path, dpi)


def fig_venn(rows, out_dir, dpi):
    sets = _regressed_sets(rows)
    _draw_venn5({                                              # 5 patch sources (dev omitted), agents split
        "SEC-bench": sets.get("model_patch", set()),
        "AgenticRepair-mini": sets.get("agenticrepair_gpt-5-mini", set()),
        "AgenticRepair-5.2": sets.get("agenticrepair_gpt-5.2", set()),
        "Smola-mini": sets.get("smola_gpt-5-mini", set()),
        "Smola-5.2": sets.get("smola_gpt-5.2", set()),
    }, "CVEs regressed by each source", out_dir / "vis_venn5.png", dpi)


# --- 6. fuzzing-divergence vs. regression overlap (2-set Venns) -------------
DATA_DIR = HERE.parent.parent / "data"                         # libafl-diff-fuzz/data
FUZZ_DEFAULT = DATA_DIR / "summary_2026-06-11.json"
# fuzzing source key -> regression source key
SRC_FZ2REG = {"dev": "dev_patch", "secbench": "model_patch",
              "agentic-5-mini": "agenticrepair_gpt-5-mini", "agentic-5.2": "agenticrepair_gpt-5.2",
              "smola-5-mini": "smola_gpt-5-mini", "smola-5.2": "smola_gpt-5.2"}


def _fuzz_cve_set(fuzz_input):
    """(project, cve) set of the fuzzing common subset — used to restrict the regression
    figures to the CVEs shared by both campaigns."""
    import json
    import parse_results as prs
    from vis_results import build_tidy, pushd
    with pushd(HERE.parent):
        kept = prs.compute_aggregates(json.load(open(fuzz_input)), filter_common=True)[3]
    df = build_tidy(kept)
    df["cve"] = df["instance"].map(lambda s: s.split("cve-")[-1])
    return set(zip(df["project"], df["cve"]))


def _fuzz_patch_sets(fuzz_input):
    """Per fuzzing baseline family -> (evaluated patches, meaningfully-diverging patches),
    keyed by (project, cve, regression-source-key). Reuses result_analysis tooling."""
    import json
    import parse_results as prs
    from vis_results import build_tidy, pushd
    with pushd(HERE.parent):                                    # compute_aggregates reads filter files from diff-fuzzer/
        kept = prs.compute_aggregates(json.load(open(fuzz_input)), filter_common=True)[3]
    df = build_tidy(kept)
    df = df[~df["filler"]].copy()
    df["cve"] = df["instance"].map(lambda s: s.split("cve-")[-1])
    df["regkey"] = df["source"].map(SRC_FZ2REG)
    out = {}
    for fam in ("vuln", "dev"):
        sub = df[(df["side"] == fam) & df["regkey"].notna()]
        evaluated = {(r.project, r.cve, r.regkey) for r in sub.itertuples()}
        flagged = {(r.project, r.cve, r.regkey) for r in sub[sub["meaningful"]].itertuples()}
        out[fam] = (evaluated, flagged)
    return out


def _draw_venn2(set_f, set_r, title, out_path, dpi):
    from matplotlib_venn import venn2
    fig, ax = plt.subplots(figsize=(5.5, 4.6))                 # smaller venn; title/legend keep grid sizes
    ax.set_axis_off()
    v = venn2([set_f, set_r], set_labels=("", ""),             # legend instead (avoids bottom-label clash)
              set_colors=("#fc8d62", "#4c72b0"), alpha=0.55, ax=ax)
    for t in v.subset_labels:                                  # the count labels inside the circles
        if t:
            t.set_fontsize(23)
    fig.legend(handles=[Patch(facecolor="#fc8d62", alpha=0.6, label="fuzzing divergence"),
                        Patch(facecolor="#4c72b0", alpha=0.6, label="regression")],
               loc="lower center", bbox_to_anchor=(0.5, 0.02), ncol=2, frameon=False, fontsize=25)
    fig.suptitle(title, fontsize=26, fontweight="bold", y=0.97)
    fig.subplots_adjust(top=0.85, bottom=0.13)                 # room for the relatively larger title/legend
    save(fig, out_path, dpi)


def _draw_venn2_grid(evaluated, flagged, reg_all, reg_flagged, title, out_path, dpi):
    """One 2-set Venn per patch source (subplots), fuzzing divergence vs regression."""
    from matplotlib_venn import venn2
    srcs = [s for s in SRC if any(k[2] == s for k in evaluated)]   # SRC order; dev absent for dev-baseline
    ncol = 3
    nrow = (len(srcs) + ncol - 1) // ncol
    fig, axes = plt.subplots(nrow, ncol, figsize=(3.1 * ncol, 3.4 * nrow))
    axes = np.array(axes).reshape(-1)
    for ax in axes:
        ax.set_axis_off()
    for i, s in enumerate(srcs):
        ax = axes[i]
        univ = {k for k in evaluated if k[2] == s} & reg_all
        F = {k for k in flagged if k[2] == s} & univ
        R = {k for k in reg_flagged if k[2] == s} & univ
        if F or R:
            v = venn2([F, R], set_labels=("", ""), set_colors=("#fc8d62", "#4c72b0"), alpha=0.55, ax=ax)
            for t in v.subset_labels:                          # the count labels inside the circles
                if t:
                    t.set_fontsize(23)
        ax.set_anchor("N")                                     # top-align boxes so row titles line up
        ax.set_title(_ar(LAB[s]), fontsize=23, fontweight="normal")   # source name only, unbold
    fig.legend(handles=[Patch(facecolor="#fc8d62", alpha=0.6, label="fuzzing divergence"),
                        Patch(facecolor="#4c72b0", alpha=0.6, label="regression")],
               loc="lower center", ncol=2, frameon=False, fontsize=25)
    fig.suptitle(title, fontsize=26, fontweight="bold", y=0.99)
    fig.subplots_adjust(wspace=0.26, hspace=0.32, top=0.76, bottom=0.10)   # lower top so the 2-line suptitle clears subplot titles
    save(fig, out_path, dpi)


def fig_fuzz_vs_regression(rows, fuzz_input, out_dir, dpi):
    """Per fuzzing baseline (vs vulnerable, vs dev patch): one combined 2-set Venn of
    regression-flagged vs fuzzing-divergent patches, plus a per-source subplot grid.
    Patch = (project, cve, source)."""
    try:
        fam_sets = _fuzz_patch_sets(fuzz_input)
    except Exception as e:                                      # missing fuzzing summary / pkg
        print(f"  [vsfuzz] skipped: {e}")
        return
    reg_all = {(r["project"], r["cve"], r["source"]) for r in rows}
    reg_flagged = {(r["project"], r["cve"], r["source"]) for r in rows if r["regression_count"] > 0}
    out_dir.mkdir(parents=True, exist_ok=True)
    meta = {"vuln": ("vs vulnerable", "vuln"), "dev": ("vs dev patch", "dev")}
    for fam, (evaluated, flagged) in fam_sets.items():
        universe = evaluated & reg_all                         # patches both campaigns evaluated for this baseline
        F = flagged & universe
        R = reg_flagged & universe
        sub, tag = meta[fam]
        gtitle = f"Fuzzing divergence vs. regression\n({sub})"   # shared by aggregate + per-source
        _draw_venn2(F, R, gtitle, out_dir / f"vis_fuzz_vs_reg_{tag}.png", dpi)
        _draw_venn2_grid(evaluated, flagged, reg_all, reg_flagged, gtitle,
                         out_dir / f"vis_fuzz_vs_reg_{tag}_bysource.png", dpi)


FIGURES = {"faithfulness": "fig_faithfulness", "regrate": "fig_regression_rate",
           "regimp": "fig_reg_vs_imp", "project": "fig_heatmap_project",
           "cves": "fig_regressed_cves", "venn": "fig_venn", "vsfuzz": "fig_fuzz_vs_regression"}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--input", type=Path, default=pr.DEFAULT_INPUT)
    ap.add_argument("--output", type=Path, default=HERE / "out")
    ap.add_argument("--fuzz-input", type=Path, default=FUZZ_DEFAULT,
                    help="fuzzing summary JSON (for the vsfuzz Venns + shared-subset filter)")
    ap.add_argument("--full-panel", action="store_true",
                    help="use the full regression panel (skip restricting to fuzzing-shared CVEs)")
    ap.add_argument("--only", help="comma list: " + ",".join(FIGURES))
    ap.add_argument("--dpi", type=int, default=160)
    args = ap.parse_args()

    apply_style()
    args.output.mkdir(parents=True, exist_ok=True)
    rows, _ = pr.load_filtered(args.input)
    if not args.full_panel:                                    # restrict to CVEs shared with the fuzzing subset
        try:
            shared = _fuzz_cve_set(args.fuzz_input)
            before = {(r["project"], r["cve"]) for r in rows}
            rows = [r for r in rows if (r["project"], r["cve"]) in shared]
            dropped = sorted(before - shared)
            n = len({(r["project"], r["cve"]) for r in rows})
            print(f"  shared subset: {n} CVEs"
                  + (f"; dropped {', '.join('/'.join(d) for d in dropped)}" if dropped else ""))
        except Exception as e:
            print(f"  [warn] fuzzing subset unavailable ({e}); using full regression panel")
    fa, _ = pr.compute_faithfulness(rows)
    want = set(args.only.split(",")) if args.only else set(FIGURES)

    if "faithfulness" in want:
        fig_faithfulness(fa, args.output, args.dpi)
    if "regrate" in want:
        fig_regression_rate(fa, args.output, args.dpi)
    if "regimp" in want:
        fig_reg_vs_imp(fa, args.output, args.dpi)
    if "project" in want:
        fig_heatmap_project(rows, args.output, args.dpi)
    if "cves" in want:
        fig_regressed_cves(rows, args.output, args.dpi)
    if "venn" in want:
        fig_venn(rows, args.output, args.dpi)
    if "vsfuzz" in want:
        fig_fuzz_vs_regression(rows, args.fuzz_input, args.output / "vs_fuzzing", args.dpi)


if __name__ == "__main__":
    main()
