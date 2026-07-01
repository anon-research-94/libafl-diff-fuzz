"""Generate visualizations of differential-fuzzing results from a summary JSON.

Sibling of parse_results.py: consumes the same collect_results.py summary JSON,
restricts to the curated common subset (parse_results filter_common, 79 CVEs x 11
variants), and writes publication-quality PNGs. Run from anywhere; filter helpers
need diff-fuzzer as CWD, handled via pushd().
"""

import argparse
import contextlib
import json
import os
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
import seaborn as sns  # noqa: E402
from matplotlib.colors import LogNorm  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402
from matplotlib.patches import Patch, Rectangle  # noqa: E402

DIFF_FUZZER_DIR = Path(__file__).resolve().parent.parent          # filter files live here
sys.path.insert(0, str(Path(__file__).resolve().parent))
import parse_results as pr  # noqa: E402

# --- dimensions -------------------------------------------------------------
VULN_VARIANTS = ["vuln_vs_dev", "vuln_vs_secbench", "vuln_vs_agentic-5.2",
                 "vuln_vs_agentic-5-mini", "vuln_vs_smola-5.2", "vuln_vs_smola-5-mini"]
DEV_VARIANTS = ["dev_vs_secbench", "dev_vs_agentic-5.2", "dev_vs_agentic-5-mini",
                "dev_vs_smola-5.2", "dev_vs_smola-5-mini"]
RAW_RULES = ["v1_signal_killed", "cond1_v2_crash", "cond3_exit_code",
             "cond4_output_diff", "cond2_both_crash"]            # keys as in record divergences
SOURCES = ["dev", "secbench", "agentic-5.2", "agentic-5-mini", "smola-5.2", "smola-5-mini"]
# v1_signal_killed is disabled in vuln_vs_* by design (v1 crashing is the baseline there)
VULN_RULES = ["cond1_v2_crash", "cond3_exit_code", "cond4_output_diff", "cond2_both_crash"]
DEV_RULES = ["v1_signal_killed"] + VULN_RULES
REMOTE_PREFIX = "fuzz-results"              # run_path prefix to remap locally

# --- style (mirrors patch_analysis/analyze_patches.py) ----------------------
RULE_COLORS = {                                                  # Set2-ish, stable per rule
    "v1_signal_killed": "#66c2a5", "cond1_v2_crash": "#fc8d62",
    "cond3_exit_code": "#8da0cb", "cond4_output_diff": "#e78ac3",
    "cond2_both_crash": "#ffd92f",
}
RULE_LABELS = {r: pr.div_cond_rename(r) for r in RAW_RULES}
SOURCE_LABEL = {"dev": "dev", "secbench": "SEC-bench", "agentic-5.2": "AR+5.2",
                "agentic-5-mini": "AR+5-mini", "smola-5.2": "smola+5.2",
                "smola-5-mini": "smola+5-mini"}
SIDE_COLORS = {"vuln": "#fc8d62", "dev": "#8da0cb"}
ZERO_COLOR, FILLER_COLOR, NONE_COLOR = "#ededed", "#cdd6f4", "#cccccc"
CWE_NAMES = {                                                    # short names for the CWEs in the dataset
    "CWE-787": "Out-of-bounds Write", "CWE-125": "Out-of-bounds Read",
    "CWE-476": "NULL Pointer Dereference", "CWE-416": "Use After Free",
    "CWE-122": "Heap-based Buffer Overflow", "CWE-119": "Improper Memory-Buffer Restriction",
    "CWE-401": "Missing Release of Memory", "CWE-772": "Missing Release of Resource",
    "CWE-190": "Integer Overflow/Wraparound", "CWE-120": "Buffer Copy w/o Size Check",
    "CWE-121": "Stack-based Buffer Overflow", "CWE-754": "Improper Check for Unusual Cond.",
    "CWE-126": "Buffer Over-read", "CWE-193": "Off-by-one Error",
    "CWE-908": "Use of Uninitialized Resource", "CWE-20": "Improper Input Validation",
    "CWE-415": "Double Free", "CWE-823": "Out-of-range Pointer Offset",
    "CWE-824": "Access of Uninitialized Pointer", "CWE-770": "Allocation w/o Limits",
}


def apply_style():
    sns.set_theme(style="whitegrid")
    plt.rcParams.update({
        "font.family": "serif", "font.serif": ["Times New Roman", "Times", "DejaVu Serif"],
        "font.size": 13, "axes.titlesize": 18, "axes.titleweight": "bold",
        "axes.labelsize": 14, "legend.fontsize": 12,
    })


@contextlib.contextmanager
def pushd(path):
    prev = os.getcwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(prev)


def short_inst(instance):
    return instance.replace("cve-", "")                         # 'exiv2.cve-2017-1' -> 'exiv2.2017-1'


def save(fig, path, dpi):
    path = path.with_suffix(".pdf")                             # vector PDF output
    fig.savefig(path, dpi=dpi, bbox_inches="tight")
    plt.close(fig)
    print(f"  wrote {path}")


# --- data -------------------------------------------------------------------
def is_meaningful(divergences):
    """A 'meaningful' divergence is any non-BothCrash finding (matches parse_results)."""
    return any(c > 0 for r, c in (divergences or {}).items() if r != "cond2_both_crash")


def load_results(path):
    with open(path) as f:
        return json.load(f)


def build_tidy(kept_records):
    """One row per kept (cve, variant) with rule counts + derived presence/volume fields."""
    rows = []
    for inst, variant, rec in kept_records:
        div = rec.get("divergences") or {}
        filler = bool(rec.get("_filler"))
        side, source = variant.split("_vs_")
        counts = {r: int(div.get(r, 0)) for r in RAW_RULES}
        nonzero = {r: c for r, c in counts.items() if c > 0}
        primary = max(nonzero, key=nonzero.get) if nonzero else ("filler" if filler else "none")
        rows.append({
            "instance": inst, "project": inst.split(".")[0], "variant": variant,
            "side": side, "source": source,
            "total_divergences": np.nan if filler else rec.get("total_divergences", 0),
            "final_corpus_size": np.nan if filler else rec.get("final_corpus_size", np.nan),
            "filler": filler, "meaningful": is_meaningful(div), "primary_rule": primary,
            **counts,
        })
    return pd.DataFrame(rows)


# --- Fig 1: overview --------------------------------------------------------
def fig_overview(aggs, df, out_dir, dpi):
    res_by_variant = aggs[0]
    variants = VULN_VARIANTS + DEV_VARIANTS

    def vcount(v, rule):                                         # combine cond4 file+stdout
        rbv = res_by_variant.get(v, {})
        if rule == "cond4_output_diff":
            return rbv.get("cond4_output_diff_file", 0) + rbv.get("cond4_output_diff_stdout", 0)
        return rbv.get(rule, 0)

    fig, (axa, axb) = plt.subplots(1, 2, figsize=(15, 8), gridspec_kw={"width_ratios": [2.3, 1]})

    y = np.arange(len(variants))
    left = np.zeros(len(variants))
    for rule in RAW_RULES:
        vals = np.array([vcount(v, rule) for v in variants])
        axa.barh(y, vals, left=left, color=RULE_COLORS[rule], edgecolor="white", linewidth=0.6)
        left += vals
    axa.set_yticks(y)
    axa.set_yticklabels([pr.variant_label(v) for v in variants])
    axa.invert_yaxis()
    axa.axhline(len(VULN_VARIANTS) - 0.5, color="0.6", lw=1, ls="--")
    axa.set_xlabel("# CVE instances triggering each type (a CVE may trigger several)")
    axa.set_title("(a) Divergence types per config")

    vol = [df[r].sum() for r in RAW_RULES]
    axb.pie(vol, colors=[RULE_COLORS[r] for r in RAW_RULES],
            autopct=lambda p: f"{p:.0f}%" if p >= 3 else "", pctdistance=0.78,
            wedgeprops=dict(width=0.42, edgecolor="white"))
    axb.set_title(f"(b) Finding volume by type\n(total {int(sum(vol)):,})")

    handles = [Patch(facecolor=RULE_COLORS[r], label=RULE_LABELS[r]) for r in RAW_RULES]
    fig.legend(handles=handles, loc="lower center", ncol=5, frameon=False,
               bbox_to_anchor=(0.5, 0.0), prop={"family": "serif"})
    fig.tight_layout(rect=[0, 0.07, 1, 1])
    save(fig, out_dir / "vis_overview_rule_distribution.png", dpi)


# --- Fig 2: CVE x variant heatmap (per family) ------------------------------
def fig_heatmap(df, family, out_dir, dpi):
    variants = VULN_VARIANTS if family == "vuln" else DEV_VARIANTS
    sub = df[df["variant"].isin(variants)]
    piv = sub.pivot(index="instance", columns="variant", values="total_divergences").reindex(columns=variants)
    fillmask = (sub.pivot(index="instance", columns="variant", values="filler")
                .reindex(columns=variants).fillna(False).astype(bool))
    order = piv.sum(axis=1, skipna=True).sort_values(ascending=False).index
    piv, fillmask = piv.loc[order], fillmask.loc[order]

    M = piv.to_numpy(dtype=float)
    Mplot = np.where(M > 0, M, np.nan)                          # zeros/NaN -> "bad" color
    vmax = np.nanmax(M) if np.isfinite(np.nanmax(M)) else 10
    cmap = sns.color_palette("rocket_r", as_cmap=True).copy()
    cmap.set_bad(ZERO_COLOR)
    nrows, ncols = M.shape

    fig, ax = plt.subplots(figsize=(1.3 * ncols + 3, max(9, 0.22 * nrows + 2)))
    im = ax.imshow(Mplot, aspect="auto", cmap=cmap, norm=LogNorm(vmin=1, vmax=max(vmax, 10)))
    for i in range(nrows):
        for j in range(ncols):
            if fillmask.iat[i, j]:
                ax.add_patch(Rectangle((j - 0.5, i - 0.5), 1, 1, facecolor=FILLER_COLOR,
                                       hatch="xx", edgecolor="white", lw=0.5))
    ax.set_xticks(range(ncols))
    ax.set_xticklabels([SOURCE_LABEL.get(v.split("_vs_")[1], v) for v in variants], rotation=30, ha="right")
    ax.set_yticks(range(nrows))
    ax.set_yticklabels([short_inst(s) for s in piv.index], fontsize=8)
    ax.set_title(f"Divergence volume — CVE x {family}_vs_* config")
    cbar = fig.colorbar(im, ax=ax, fraction=0.025, pad=0.02)
    cbar.set_label("total divergences (log)")
    ax.legend(handles=[Patch(facecolor=ZERO_COLOR, label="0 findings"),
                       Patch(facecolor=FILLER_COLOR, hatch="xx", label="N/A (not fuzzed)")],
              loc="lower left", bbox_to_anchor=(0, 1.01), ncol=2, fontsize=10, frameon=False)
    save(fig, out_dir / f"vis_heatmap_{family}.png", dpi)


# --- Fig 2b: aggregated heatmap by project (per family) ---------------------
def fig_heatmap_project(df, family, out_dir, dpi):
    variants = VULN_VARIANTS if family == "vuln" else DEV_VARIANTS
    fam = df[df.variant.isin(variants)]
    real = fam[~fam.filler]                                     # fillers (not fuzzed) excluded from means
    piv = real.pivot_table(index="project", columns="variant", values="total_divergences",
                           aggfunc="mean").reindex(columns=variants)
    nproj = fam.groupby("project")["instance"].nunique()
    order = piv.mean(axis=1, skipna=True).sort_values(ascending=False).index
    piv = piv.loc[order]

    M = piv.to_numpy(dtype=float)
    Mplot = np.where(M > 0, M, np.nan)                          # 0 / NaN -> "bad" color
    pos = Mplot[np.isfinite(Mplot)]
    norm = LogNorm(vmin=max(pos.min(), 0.1) if pos.size else 1,
                   vmax=max(pos.max(), 10) if pos.size else 10)
    cmap = sns.color_palette("rocket_r", as_cmap=True).copy()
    cmap.set_bad(ZERO_COLOR)
    nrows, ncols = M.shape

    fig, ax = plt.subplots(figsize=(1.6 * ncols + 3, 0.5 * nrows + 2.5))
    im = ax.imshow(Mplot, aspect="auto", cmap=cmap, norm=norm)
    ax.grid(False)
    ax.set_xticks(range(ncols))
    ax.set_xticklabels([SOURCE_LABEL.get(v.split("_vs_")[1], v) for v in variants], rotation=30, ha="right")
    ax.set_yticks(range(nrows))
    ax.set_yticklabels([f"{p} (n={nproj[p]})" for p in piv.index])
    ax.set_title(f"Mean divergences per CVE — project x {family}_vs_* config")
    cbar = fig.colorbar(im, ax=ax, fraction=0.03, pad=0.02)
    cbar.set_label("mean total divergences / CVE (log)")
    save(fig, out_dir / f"vis_heatmap_project_{family}.png", dpi)


# --- Fig 3: model comparison (cross-family) ---------------------------------
def fig_model_comparison(df, out_dir, dpi):
    fig, (axa, axb) = plt.subplots(1, 2, figsize=(15, 7), gridspec_kw={"width_ratios": [1, 1.3]})

    def n_meaningful(side, source):
        s = df[(df.side == side) & (df.source == source) & (~df.filler)]
        return int(s["meaningful"].sum())

    x = np.arange(len(SOURCES))
    w = 0.38
    vuln = [n_meaningful("vuln", s) for s in SOURCES]
    dev = [np.nan if s == "dev" else n_meaningful("dev", s) for s in SOURCES]
    axa.bar(x - w / 2, vuln, w, color=SIDE_COLORS["vuln"], label="vuln_vs_*")
    axa.bar(x + w / 2, [0 if np.isnan(c) else c for c in dev], w, color=SIDE_COLORS["dev"], label="dev_vs_*")
    axa.text(0, 1, "no dev_vs_dev", rotation=90, fontsize=9, color="0.5", ha="center", va="bottom")
    axa.set_xticks(x)
    axa.set_xticklabels([SOURCE_LABEL[s] for s in SOURCES], rotation=25, ha="right")
    axa.set_ylabel("# CVEs with meaningful divergence (of 79)")
    axa.set_title("(a) Instances diverging per patch source")
    axa.legend(frameon=False)

    rows = []
    for side in ("vuln", "dev"):
        for s in SOURCES:
            if side == "dev" and s == "dev":
                continue
            sub = df[(df.side == side) & (df.source == s) & (~df.filler)]
            for val in sub["total_divergences"].dropna():
                rows.append({"source": SOURCE_LABEL[s], "side": side, "val": val})
    bdf = pd.DataFrame(rows)
    sns.boxplot(data=bdf, x="source", y="val", hue="side", ax=axb, palette=SIDE_COLORS,
                fliersize=2, linewidth=1.2)
    axb.set_yscale("symlog")
    axb.set_ylim(bottom=0)                                       # non-negative; hide symlog's neg half
    axb.set_xlabel("")
    axb.set_ylabel("total divergences (symlog)")
    axb.set_title("(b) Finding volume per patch source")
    axb.tick_params(axis="x", rotation=25)
    axb.legend(title="", frameon=False)
    fig.tight_layout()
    save(fig, out_dir / "vis_model_comparison.png", dpi)


# --- Fig 4: productivity & efficiency (per family) --------------------------
def fig_productivity(df, family, out_dir, dpi):
    variants = VULN_VARIANTS if family == "vuln" else DEV_VARIANTS
    sub = df[(df.variant.isin(variants)) & (~df.filler)]
    per_cve = sub.groupby("instance")["total_divergences"].sum().sort_values(ascending=False)
    n_zero = int((per_cve == 0).sum())

    fig, (axa, axb) = plt.subplots(1, 2, figsize=(16, max(9, 0.2 * len(per_cve) + 2)),
                                   gridspec_kw={"width_ratios": [1, 1.1]})
    yy = np.arange(len(per_cve))
    axa.barh(yy, per_cve.values, color="#4c9a8f")
    axa.set_xscale("log")
    axa.set_xlim(left=0.7)
    axa.set_yticks(yy)
    axa.set_yticklabels([short_inst(s) for s in per_cve.index], fontsize=8)
    axa.invert_yaxis()
    axa.set_xlabel("total divergences across family (log)")
    axa.set_title(f"(a) Per-CVE findings — {family}_vs_*")
    axa.text(0.97, 0.02, f"{n_zero}/{len(per_cve)} CVEs: 0 findings", transform=axa.transAxes,
             ha="right", va="bottom", fontsize=12,
             bbox=dict(boxstyle="round", facecolor="white", edgecolor="0.7"))

    for rule in RAW_RULES + ["none"]:
        pts = sub[sub.primary_rule == rule]
        if pts.empty:
            continue
        color = NONE_COLOR if rule == "none" else RULE_COLORS[rule]
        axb.scatter(pts.final_corpus_size, pts.total_divergences, s=18, color=color,
                    alpha=0.7, edgecolor="none", label=RULE_LABELS.get(rule, "None"))
    axb.set_yscale("symlog")
    axb.set_ylim(bottom=0)                                       # non-negative; hide symlog's neg half
    axb.set_xlabel("final corpus size")
    axb.set_ylabel("total divergences (symlog)")
    axb.set_title(f"(b) Corpus size vs. findings — {family}_vs_*")
    axb.legend(fontsize=10, frameon=False, ncol=2)
    fig.tight_layout()
    save(fig, out_dir / f"vis_productivity_{family}.png", dpi)


# --- Fig 5: Venn of meaningful divergence by patch source (per family) ------
def _diverging_cves(df, family, sources):
    """CVE instances that meaningfully diverge in any of the given source configs."""
    s = set()
    for src in sources:
        sub = df[(df.side == family) & (df.source == src) & (df.meaningful) & (~df.filler)]
        s |= set(sub.instance)
    return s


def _draw_pyvenn(data, family, out_path, dpi):
    """Filled-ellipse Venn via pyvenn for an arbitrary label->set mapping (2-6 sets)."""
    try:
        from venn import venn as pyvenn
    except ImportError:
        print(f"  [venn] pyvenn not installed; skipping {out_path.name}. `pip install venn`.")
        return
    fig, ax = plt.subplots(figsize=(9, 8))
    pyvenn(data, fmt="{size}", fontsize=13, legend_loc="upper left", ax=ax)
    ax.set_title(f"CVEs where the {family} program diverges (meaningfully)\nfrom each patch source")
    save(fig, out_path, dpi)


def fig_venn_pyvenn(df, out_dir, dpi):
    """pyvenn filled Venns: vuln 4-set (agents combined, +dev) and 5-set separated per family."""
    _draw_pyvenn({
        "dev": _diverging_cves(df, "vuln", ["dev"]),
        "SEC-bench": _diverging_cves(df, "vuln", ["secbench"]),
        "AgenticRepair": _diverging_cves(df, "vuln", ["agentic-5.2", "agentic-5-mini"]),
        "Smola": _diverging_cves(df, "vuln", ["smola-5.2", "smola-5-mini"]),
    }, "vuln", out_dir / "vis_venn4_vuln.png", dpi)

    sep = ["secbench", "agentic-5.2", "agentic-5-mini", "smola-5.2", "smola-5-mini"]
    for fam in ("vuln", "dev"):
        _draw_pyvenn({SOURCE_LABEL[s]: _diverging_cves(df, fam, [s]) for s in sep},
                     fam, out_dir / f"vis_venn5_{fam}.png", dpi)


# --- Phase 2: time-to-first-divergence ------------------------------------
TIME_TICKS = [0.5, 1, 10, 60, 600, 3600]
TIME_TICKLABELS = ["<1s", "1s", "10s", "1m", "10m", "1h"]


def _run_start(run, fdir, duration):
    """Absolute t0 for a run: earliest corpus-file mtime (run start), else log end - duration."""
    corp = fdir / "corpus"
    if corp.is_dir():
        mins = []
        with os.scandir(corp) as it:
            for e in it:
                try:
                    mins.append(e.stat().st_mtime)
                except OSError:
                    pass
        if mins:
            return min(mins)
    log = run / "fuzz.log"
    return os.path.getmtime(log) - duration if log.exists() else None


def extract_ttf(kept_records, results_root, cache_path, refresh=False):
    """Per (cve, variant): earliest crash-file mtime per rule minus run start = time-to-first.

    Returns {"<instance>||<variant>": {rule_id: seconds}}; cached to cache_path (rescans
    millions of crash files otherwise). Fillers and runs without a crashes/ dir are skipped.
    """
    if cache_path.exists() and not refresh:
        print(f"  [ttf] using cache {cache_path} (--ttf-refresh to rescan)")
        return json.loads(cache_path.read_text())

    results_root = Path(results_root)
    out = {}
    todo = [(i, v, r) for i, v, r in kept_records if not r.get("_filler")]
    print(f"  [ttf] scanning crash mtimes across {len(todo)} runs (first run is slow)...")
    for idx, (inst, variant, rec) in enumerate(todo):
        run = Path(rec["run_path"].replace(REMOTE_PREFIX, str(results_root)))
        fdir = run / rec.get("findings_dir_name", "")
        crashes = fdir / "crashes"
        if not crashes.is_dir():
            continue
        duration = rec.get("run_duration_seconds", 3600) or 3600
        t0 = _run_start(run, fdir, duration)
        if t0 is None:
            continue
        per = {}
        for rd in crashes.iterdir():
            if not rd.is_dir():
                continue
            first = None
            with os.scandir(rd) as it:
                for e in it:
                    if e.name.endswith((".cov.json", ".lock")):
                        continue
                    try:
                        m = e.stat().st_mtime
                    except OSError:
                        continue
                    if first is None or m < first:
                        first = m
            if first is not None:
                per[rd.name] = max(0.0, min(first - t0, duration))
        if per:
            out[f"{inst}||{variant}"] = per
        if idx % 100 == 0:
            print(f"  [ttf] {idx}/{len(todo)}")
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(json.dumps(out))
    print(f"  [ttf] cached -> {cache_path}")
    return out


def _style_time_x(ax, labelsize=None):
    ax.set_xscale("log")
    ax.set_xlim(0.5, 3600)
    ax.set_xticks(TIME_TICKS)
    ax.set_xticklabels(TIME_TICKLABELS)
    ax.grid(True, alpha=0.25)
    if labelsize:
        ax.tick_params(labelsize=labelsize)


def _cumulative(ttfs):
    """Step coords with y as the % of these CVEs found by time t (each line ends at 100,
    since every divergence is found within the 1-hour run); floor sub-1s at 0.5 for log x."""
    ts = sorted(max(t, 0.5) for t in ttfs)
    n = len(ts)
    ys = [0] + list(range(1, n + 1)) + [n]
    return [0.5] + ts + [3600], [100.0 * y / n for y in ys]


def fig_ttf_aggregate(ttf, family, out_dir, dpi):
    variants = VULN_VARIANTS if family == "vuln" else DEV_VARIANTS
    rules = VULN_RULES if family == "vuln" else DEV_RULES
    fig, ax = plt.subplots(figsize=(10, 6))
    for rule in rules:
        per_cve = {}                                            # earliest TTF across the family's configs
        for key, per in ttf.items():
            inst, var = key.split("||")
            if var not in variants or rule not in per:
                continue
            per_cve[inst] = min(per_cve.get(inst, 1e9), per[rule])
        if not per_cve:
            continue
        xs, ys = _cumulative(per_cve.values())
        ax.step(xs, ys, where="post", color=RULE_COLORS[rule], lw=2.2,
                label=f"{RULE_LABELS[rule]} (n={len(per_cve)})")
    any_cve = {}                                                # earliest divergence of ANY type per CVE
    for key, per in ttf.items():
        inst, var = key.split("||")
        if var not in variants:
            continue
        times = [per[r] for r in rules if r in per]
        if times:
            any_cve[inst] = min(any_cve.get(inst, 1e9), min(times))
    if any_cve:
        xs, ys = _cumulative(any_cve.values())
        ax.step(xs, ys, where="post", color="black", lw=2.6, ls="--", zorder=10,
                label=f"Any divergence (n={len(any_cve)})")
    _style_time_x(ax, labelsize=18)
    ax.set_ylim(0, 104)
    ax.set_ylabel("% of divergent CVEs with\n≥ 1 divergence found by time t", fontsize=23)
    ax.set_xlabel("Time into 1-hour campaign", fontsize=23)
    ax.set_title(f"Time to first divergence — {family}_vs_* (any config)", fontsize=26)
    ax.legend(loc="lower right", ncol=1, fontsize=18,         # white bg so lines never obstruct it
              frameon=True, facecolor="white", framealpha=0.92, edgecolor="0.8")
    save(fig, out_dir / f"vis_ttf_aggregate_{family}.png", dpi)


def fig_ttf_perconfig(ttf, family, out_dir, dpi):
    variants = VULN_VARIANTS if family == "vuln" else DEV_VARIANTS
    rules = VULN_RULES if family == "vuln" else DEV_RULES
    ncol = 3
    nrow = int(np.ceil(len(variants) / ncol))
    fig, axes = plt.subplots(nrow, ncol, figsize=(5 * ncol, 3.6 * nrow), sharex=True, sharey=True)
    axes = np.atleast_1d(axes).flatten()
    # vuln: fill column-major (top->bottom, left->right) so dev/secb share the left column,
    # the two AR configs the middle, the two smola configs the right
    order = ([variants[c * nrow + r] for r in range(nrow) for c in range(ncol)]
             if family == "vuln" else variants)
    for i, variant in enumerate(order):
        ax = axes[i]
        for rule in rules:
            ttfs = [per[rule] for k, per in ttf.items()
                    if k.split("||")[1] == variant and rule in per]
            if not ttfs:
                continue
            xs, ys = _cumulative(ttfs)
            ax.step(xs, ys, where="post", color=RULE_COLORS[rule], lw=1.8)
        any_times = []                                          # earliest divergence of ANY type per CVE
        for k, per in ttf.items():
            if k.split("||")[1] != variant:
                continue
            times = [per[r] for r in rules if r in per]
            if times:
                any_times.append(min(times))
        if any_times:
            xs, ys = _cumulative(any_times)
            ax.step(xs, ys, where="post", color="black", lw=1.8, ls="--", zorder=10)
        _style_time_x(ax, labelsize=17)
        ax.set_ylim(0, 104)
        ax.set_title(pr.variant_label(variant), fontsize=20)
    for j in range(len(variants), len(axes)):
        axes[j].axis("off")
    handles = [Patch(facecolor=RULE_COLORS[r], label=RULE_LABELS[r]) for r in rules]
    handles.append(Line2D([0], [0], color="black", lw=2.0, ls="--", label="Any divergence"))
    spare = list(range(len(variants), len(axes)))              # empty grid cells (dev leaves one)
    if spare:                                                  # use the spare cell for a 1-col legend
        axes[spare[0]].legend(handles=handles, loc="center", ncol=1, frameon=False,
                              prop={"family": "serif", "size": 22})
        rect_bottom = 0.0
    else:
        fig.legend(handles=handles, loc="lower center", ncol=len(rules) + 1, frameon=False,
                   bbox_to_anchor=(0.5, 0.0), prop={"family": "serif", "size": 20})
        rect_bottom = 0.05
    fig.suptitle(f"Time to first divergence — {family}_vs_* (per config)", fontsize=26, fontweight="bold")
    fig.supylabel("% of divergent CVEs with\n≥ 1 divergence found by time t", fontsize=23)
    fig.tight_layout(rect=[0, rect_bottom, 1, 0.97])
    save(fig, out_dir / f"vis_ttf_perconfig_{family}.png", dpi)


# --- CWE distribution (CWEs from the SongTonyLi/CVE_NVD HF dataset) ---------
def _cwe_dataset(cache_path, refresh=False):
    """Full dataset map instance_id -> weakness_enumeration string (cached). None if
    no cache and the fetch fails."""
    if cache_path.exists() and not refresh:
        return json.loads(cache_path.read_text())
    import urllib.request
    base = ("https://datasets-server.huggingface.co/rows?dataset=SongTonyLi/CVE_NVD"
            "&config=default&split=train&offset={off}&length=100")
    try:
        ds = {}
        for off in range(0, 2000, 100):
            rows = json.loads(urllib.request.urlopen(base.format(off=off), timeout=60).read())["rows"]
            if not rows:
                break
            for r in rows:
                ds[r["row"]["instance_id"]] = (r["row"].get("weakness_enumeration") or "").strip()
    except Exception as e:                                       # offline / API change
        print(f"  [cwe] fetch failed ({e})")
        return None
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(json.dumps(ds))
    print(f"  [cwe] cached {len(ds)} instances -> {cache_path}")
    return ds


def _cwe_counts(groups, mode):
    """groups: instance -> ordered CWE list. mode 'each' (count every CWE) or 'primary'
    (first only). Returns (Counter, n_unknown, n_total)."""
    from collections import Counter
    c, unk = Counter(), 0
    for lst in groups.values():
        if not lst:
            unk += 1
        elif mode == "primary":
            c[lst[0]] += 1
        else:
            for x in lst:
                c[x] += 1
    return c, unk, len(groups)


def _cwe_label(cwe):
    return cwe if cwe == "Unknown" else f"{cwe}  {CWE_NAMES.get(cwe, '')}".rstrip()


def _cwe_note(mode, groups):
    nm = sum(1 for l in groups.values() if len(l) > 1)
    head = "first-listed CWE per CVE" if mode == "primary" else f"each listed CWE counted ({nm} CVEs list ≥2)"
    return head + " · Unknown = no CWE in dataset"


def _draw_cwe_bar(counts, unknown_n, title, note, xlabel, out_path, dpi):
    items = sorted(counts.items(), key=lambda kv: kv[1])        # ascending -> biggest on top (barh)
    if unknown_n:
        items = [("Unknown", unknown_n)] + items                # Unknown pinned to the bottom
    vals = [v for _, v in items]
    colors = ["#b0b0b0" if k == "Unknown" else "#4c72b0" for k, _ in items]
    fig, ax = plt.subplots(figsize=(9, 0.5 * len(items) + 1.4))
    ax.barh(range(len(items)), vals, color=colors, edgecolor="black", linewidth=0.6)
    for i, v in enumerate(vals):
        ax.text(v + 0.15, i, str(v), va="center", fontsize=14)
    ax.set_yticks(range(len(items)))
    ax.set_yticklabels([_cwe_label(k) for k, _ in items], fontsize=13)
    ax.set_xlim(0, max(vals) + max(1.5, 0.06 * max(vals)))
    ax.set_xlabel(xlabel)
    ax.set_title(title)
    ax.text(0.98, 0.02, note, transform=ax.transAxes, ha="right", va="bottom",
            fontsize=10, style="italic", color="#555555")
    save(fig, out_path, dpi)


def _draw_cwe_compare(sc, sunk, sn, fc, funk, fn, mode, title, out_path, dpi):
    keys = sorted(set(sc) | set(fc), key=lambda k: fc.get(k, 0))   # ascending by full-set count
    data = [("Unknown", sunk, funk)] + [(k, sc.get(k, 0), fc.get(k, 0)) for k in keys]
    y = np.arange(len(data))
    h = 0.4
    fig, ax = plt.subplots(figsize=(9.5, 0.55 * len(data) + 1.6))
    ax.barh(y + h / 2, [100 * s / sn for _, s, _ in data], h, color="#fc8d62",
            edgecolor="black", linewidth=0.5, label=f"fuzzed ({sn})")
    ax.barh(y - h / 2, [100 * f / fn for _, _, f in data], h, color="#8da0cb",
            edgecolor="black", linewidth=0.5, label=f"full dataset ({fn})")
    ax.set_yticks(y)
    ax.set_yticklabels([_cwe_label(k) for k, _, _ in data], fontsize=13)
    ax.set_xlabel("% of CVEs" + ("  (each listed CWE counted)" if mode == "each" else "  (primary CWE)"))
    ax.set_title(title)
    ax.legend(frameon=False, fontsize=14)
    save(fig, out_path, dpi)


def fig_cwe(df, out_dir, dpi, cache_path, refresh=False):
    """CWE-type figures over the 79 fuzzed CVEs + comparison to the full dataset, for both
    multi-CWE conventions (count each listed CWE vs primary/first only)."""
    ds = _cwe_dataset(cache_path, refresh)
    if ds is None:
        print("  [cwe] skipping CWE figures (no cached data + fetch failed).")
        return
    import re
    cwes_of = lambda s: re.findall(r"CWE-\d+", s or "")
    ds_by_cve = {"cve-" + k.split("cve-")[-1]: v for k, v in ds.items()}
    our = sorted(df["instance"].unique())
    subset = {i: cwes_of(ds[i] if i in ds else ds_by_cve.get("cve-" + i.split("cve-")[-1], "")) for i in our}
    full = {k: cwes_of(v) for k, v in ds.items()}

    for mode in ("each", "primary"):
        sc, sunk, sn = _cwe_counts(subset, mode)
        fc, funk, fn = _cwe_counts(full, mode)
        tag = "primary CWE" if mode == "primary" else "each listed CWE"
        xlab = "# CVEs" + ("  (each listed CWE counted)" if mode == "each" else "  (primary CWE)")
        _draw_cwe_bar(sc, sunk, f"CWE types across the {sn} fuzzed CVEs  ({tag})",
                      _cwe_note(mode, subset), xlab, out_dir / f"vis_cwe_{mode}.png", dpi)
        _draw_cwe_compare(sc, sunk, sn, fc, funk, fn, mode,
                          f"CWE distribution: fuzzed {sn} vs. full dataset {fn}  ({tag})",
                          out_dir / f"vis_cwe_compare_{mode}.png", dpi)
    print(f"  [cwe] fuzzed {sum(1 for l in subset.values() if l)}/{len(subset)} classified; "
          f"full dataset {len(full)} instances")


def main(args):
    apply_style()
    out_dir = args.output
    out_dir.mkdir(parents=True, exist_ok=True)
    only = set(args.only.split(",")) if args.only else None

    def want(name):
        return only is None or name in only

    with pushd(DIFF_FUZZER_DIR):
        results = load_results(args.input)
        aggs = pr.compute_aggregates(results, filter_common=True)
        df = build_tidy(aggs[3])
        print(f"subset: {df.instance.nunique()} CVEs, {df.variant.nunique()} variants, "
              f"{int(df.filler.sum())} fillers -> {out_dir}")
        if want("overview"):
            fig_overview(aggs, df, out_dir, args.dpi)
        if want("heatmap"):
            fig_heatmap(df, "vuln", out_dir, args.dpi)
            fig_heatmap(df, "dev", out_dir, args.dpi)
        if want("project"):
            fig_heatmap_project(df, "vuln", out_dir, args.dpi)
            fig_heatmap_project(df, "dev", out_dir, args.dpi)
        if want("model"):
            fig_model_comparison(df, out_dir, args.dpi)
        if want("productivity"):
            fig_productivity(df, "vuln", out_dir, args.dpi)
            fig_productivity(df, "dev", out_dir, args.dpi)
        if want("venn"):
            fig_venn_pyvenn(df, out_dir, args.dpi)
        if want("ttf"):
            if args.results_root and Path(args.results_root).is_dir():
                ttf_dir = out_dir / "ttf-divergence"            # all TTF outputs in their own subfolder
                ttf_dir.mkdir(parents=True, exist_ok=True)
                ttf = extract_ttf(aggs[3], args.results_root, ttf_dir / "ttf_cache.json",
                                  refresh=args.ttf_refresh)
                fig_ttf_aggregate(ttf, "vuln", ttf_dir, args.dpi)
                fig_ttf_aggregate(ttf, "dev", ttf_dir, args.dpi)
                fig_ttf_perconfig(ttf, "vuln", ttf_dir, args.dpi)
                fig_ttf_perconfig(ttf, "dev", ttf_dir, args.dpi)
            else:
                print(f"  [ttf] results-root not found ({args.results_root}); skipping TTF figures.")
        if want("cwe"):
            fig_cwe(df, out_dir, args.dpi, out_dir / "cwe_cache.json", refresh=args.cwe_refresh)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="visualize differential fuzzing results")
    parser.add_argument("--input", type=Path,
                        default=DIFF_FUZZER_DIR.parent / "data" / "summary_2026-06-11.json",
                        help="summary results JSON (output of collect_results.py)")
    parser.add_argument("--output", type=Path,
                        default=DIFF_FUZZER_DIR / "result_analysis" / "out",
                        help="output directory for PNGs (default: %(default)s)")
    parser.add_argument("--results-root", type=Path, default=Path.home() / "fuzz-data" / "fuzz-results",
                        help="raw 1-hr fuzz-results tree for the TTF figures (default: %(default)s)")
    parser.add_argument("--ttf-refresh", action="store_true",
                        help="rescan crash mtimes instead of using the cached ttf_cache.json")
    parser.add_argument("--cwe-refresh", action="store_true",
                        help="re-fetch CWE data from SongTonyLi/CVE_NVD instead of using out/cwe_cache.json")
    parser.add_argument("--only", type=str, default=None,
                        help="comma list: overview,heatmap,project,model,productivity,venn,ttf,cwe")
    parser.add_argument("--dpi", type=int, default=160)
    args = parser.parse_args()

    args.input = args.input.resolve()
    args.output = args.output.resolve()
    if not str(args.input).endswith(".json"):
        sys.exit(f"ERROR: --input {args.input} must be a JSON file")
    if not args.input.is_file():
        sys.exit(f"ERROR: --input {args.input} does not exist or is not a file")

    main(args)
