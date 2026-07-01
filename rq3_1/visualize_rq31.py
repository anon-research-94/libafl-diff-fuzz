#!/usr/bin/env python3
"""RQ 3.1 visualizations. Tells the story in five figures, saved to rq31_out/figs/.

  fig1_headline       — "bigger patches diverge more": binned divergence rate vs size + logistic curve
  fig2_corr_heatmap   — Analysis A: Kendall tau-b grid (size metric x source), * = BH-significant
  fig3_source_profile — syntactic vs semantic side by side: patch size (violin) + divergence rate (bar, 95% CI)
  fig4_category_heat  — which divergence categories each source triggers (V2CrashOnly/ExitCodesDiffer/OutputsDiffer)
  fig5_diversity_mix  — composition of div_diversity (0/1/2/3) per source

Run from repo root:  .venv/bin/python diff-fuzzer/patch_analysis/visualize_rq31.py
"""
import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import statsmodels.api as sm

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TABLE = os.path.join(REPO, "rq3_1", "rq31_table.csv")
SUMMARY = os.path.join(REPO, "data", "summary_2026-06-11.json")
OUT = os.path.join(REPO, "rq3_1", "out", "figs")

SOURCES = ["developer", "secbench", "agenticrepair_gpt-5-mini",
           "agenticrepair_gpt-5.2", "smola_gpt-5-mini", "smola_gpt-5.2"]
SHORT = {"developer": "dev", "secbench": "secbench", "agenticrepair_gpt-5-mini": "AR·mini",
         "agenticrepair_gpt-5.2": "AR·5.2", "smola_gpt-5-mini": "smola·mini", "smola_gpt-5.2": "smola·5.2"}
VARIANT = {"developer": "vuln_vs_dev", "secbench": "vuln_vs_secbench",
           "agenticrepair_gpt-5-mini": "vuln_vs_agentic-5-mini", "agenticrepair_gpt-5.2": "vuln_vs_agentic-5.2",
           "smola_gpt-5-mini": "vuln_vs_smola-5-mini", "smola_gpt-5.2": "vuln_vs_smola-5.2"}
COLOR = dict(zip(SOURCES, plt.cm.tab10(np.linspace(0, 1, 10))[[0, 2, 1, 3, 4, 6]]))
CATS = [("cond1_v2_crash", "V2CrashOnly"), ("cond3_exit_code", "ExitCodesDiffer"),
        ("cond4_output_diff", "OutputsDiffer")]

plt.rcParams.update({"font.size": 11, "axes.titleweight": "bold", "figure.dpi": 140,
                     "axes.grid": True, "grid.alpha": 0.25})


def wilson(k, n, z=1.96):
    """Wilson 95% CI for a proportion (good for small n / extreme rates)."""
    if n == 0:
        return 0, 0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return c - h, c + h


def category_flags(df):
    """Per (cve, source): did each counted category fire (>0) in its vuln_vs_* record."""
    recs = json.load(open(SUMMARY))["records"]
    by = {(f"{r['project']}.{r['cve'].lower()}", r["variant"]): r for r in recs}
    out = []
    for _, row in df.iterrows():
        dv = by[(row.cve_id, VARIANT[row.source])]["divergences"]
        out.append({k: int(dv.get(k, 0) > 0) for k, _ in CATS})
    return pd.concat([df.reset_index(drop=True), pd.DataFrame(out)], axis=1)


# --------------------------------------------------------------------------- 1
def fig_headline(df):
    fig, ax = plt.subplots(figsize=(9, 5.5))
    x = df["log_loc_added"].values
    y = df["div_binary"].values

    # binned empirical divergence rate (equal-count bins)
    order = np.argsort(x)
    nbin = 8
    for chunk in np.array_split(order, nbin):
        xm, ym, n = x[chunk].mean(), y[chunk].mean(), len(chunk)
        lo, hi = wilson(y[chunk].sum(), n)
        ax.errorbar(xm, ym, yerr=[[ym - lo], [hi - ym]], fmt="o", ms=9, color="#222",
                    ecolor="#888", capsize=4, zorder=5)

    # pooled logistic curve (illustrative)
    res = sm.Logit(y, sm.add_constant(x)).fit(disp=0)
    gx = np.linspace(x.min(), x.max(), 100)
    gp = res.predict(sm.add_constant(gx))
    ax.plot(gx, gp, color="#d6336c", lw=2.5, label="logistic fit", zorder=4)
    orr = np.exp(res.params[1])

    # raw patches as a rug at 0 / 1
    ax.plot(x[y == 1], np.full((y == 1).sum(), 1.04), "|", color="#d6336c", alpha=0.4, ms=8)
    ax.plot(x[y == 0], np.full((y == 0).sum(), -0.04), "|", color="#495057", alpha=0.4, ms=8)

    ax.set_xlabel("patch size  —  log(1 + lines added)")
    ax.set_ylabel("P(at least one divergence)")
    ax.set_title("Bigger patches diverge more")
    ax.set_ylim(-0.09, 1.12)
    ax.text(0.03, 0.95, f"pooled (unadjusted) OR ≈ {orr:.2f} / log-line\nbug-adjusted OR ≈ 2.25 (Analysis B)\n"
            f"black = empirical rate per size bin, 95% CI",
            transform=ax.transAxes, va="top", fontsize=9.5,
            bbox=dict(boxstyle="round,pad=0.4", fc="#fff3bf", ec="#e8c100"))
    ax.legend(loc="lower right")
    fig.tight_layout()
    fig.savefig(os.path.join(OUT, "fig1_headline.png"))
    plt.close(fig)


# --------------------------------------------------------------------------- 2
def fig_corr_heatmap():
    a = pd.read_csv(os.path.join(REPO, "rq3_1/out/A_correlations.csv"))
    a = a[a.outcome == "div_diversity"]
    scopes = ["pooled"] + SOURCES
    metrics = ["files_edited", "num_hunks", "loc_added", "loc_removed"]
    M = np.array([[a[(a.metric == m) & (a.scope == s)].tau_b.values[0] for s in scopes] for m in metrics])
    S = np.array([[a[(a.metric == m) & (a.scope == s)].sig_bh.values[0] for s in scopes] for m in metrics])

    fig, ax = plt.subplots(figsize=(9, 4.6))
    im = ax.imshow(M, cmap="RdBu_r", vmin=-0.55, vmax=0.55, aspect="auto")
    ax.set_xticks(range(len(scopes)), ["pooled"] + [SHORT[s] for s in SOURCES], rotation=30, ha="right")
    ax.set_yticks(range(len(metrics)), metrics)
    for i in range(len(metrics)):
        for j in range(len(scopes)):
            star = "*" if S[i, j] else ""
            ax.text(j, i, f"{M[i, j]:.2f}{star}", ha="center", va="center", fontsize=9,
                    color="white" if abs(M[i, j]) > 0.33 else "black")
    ax.set_title("Analysis A — Kendall τ-b: size metric × source  (div_diversity)")
    fig.colorbar(im, ax=ax, label="τ-b  (rank correlation)", shrink=0.85)
    ax.text(1.0, -0.18, "*  = significant after BH-FDR (q=0.05)", transform=ax.transAxes,
            ha="right", fontsize=9, color="#555")
    fig.tight_layout()
    fig.savefig(os.path.join(OUT, "fig2_corr_heatmap.png"))
    plt.close(fig)


# --------------------------------------------------------------------------- 3
def fig_source_profile(df):
    fig, (axL, axR) = plt.subplots(1, 2, figsize=(13, 5.5))

    # syntactic: patch size distribution (loc_added, log axis)
    data = [df[df.source == s]["loc_added"].values + 1 for s in SOURCES]   # +1 so log handles zeros
    parts = axL.violinplot(data, showmedians=True, widths=0.85)
    for pc, s in zip(parts["bodies"], SOURCES):
        pc.set_facecolor(COLOR[s]); pc.set_alpha(0.75)
    for key in ("cmedians", "cbars", "cmins", "cmaxes"):
        parts[key].set_color("#333")
    axL.set_yscale("log")
    axL.set_xticks(range(1, 7), [SHORT[s] for s in SOURCES], rotation=30, ha="right")
    axL.set_ylabel("lines added  (log scale, +1)")
    axL.set_title("Syntactic — how big are the patches?")

    # semantic: divergence rate with Wilson 95% CI
    rates, los, his = [], [], []
    for s in SOURCES:
        sub = df[df.source == s]["div_binary"]
        rates.append(sub.mean()); lo, hi = wilson(sub.sum(), len(sub)); los.append(lo); his.append(hi)
    rates = np.array(rates)
    axR.bar(range(6), rates, color=[COLOR[s] for s in SOURCES],
            yerr=[rates - np.array(los), np.array(his) - rates], capsize=5, edgecolor="#333")
    for i, r in enumerate(rates):
        axR.text(i, his[i] + 0.02, f"{r*100:.0f}%", ha="center", fontsize=9, fontweight="bold")
    axR.set_xticks(range(6), [SHORT[s] for s in SOURCES], rotation=30, ha="right")
    axR.set_ylabel("share of patches with ≥1 divergence")
    axR.set_ylim(0, max(his) + 0.12)
    axR.set_title("Semantic — how often do they diverge?")
    fig.suptitle("Source profiles: all agents write larger patches; AgenticRepair (esp. 5.2) diverges most", fontsize=13, fontweight="bold")
    fig.tight_layout()
    fig.savefig(os.path.join(OUT, "fig3_source_profile.png"))
    plt.close(fig)


# --------------------------------------------------------------------------- 4
def fig_category_heat(dfc):
    M = np.array([[dfc[dfc.source == s][k].mean() for k, _ in CATS] for s in SOURCES])
    fig, ax = plt.subplots(figsize=(7.5, 5))
    im = ax.imshow(M, cmap="YlOrRd", vmin=0, vmax=M.max() * 1.05, aspect="auto")
    ax.set_xticks(range(len(CATS)), [n for _, n in CATS], rotation=15, ha="right")
    ax.set_yticks(range(len(SOURCES)), [SHORT[s] for s in SOURCES])
    for i in range(len(SOURCES)):
        for j in range(len(CATS)):
            ax.text(j, i, f"{M[i, j]*100:.0f}%", ha="center", va="center", fontsize=10,
                    color="white" if M[i, j] > M.max() * 0.6 else "black")
    ax.set_title("Which divergence types does each source trigger?")
    fig.colorbar(im, ax=ax, label="share of the 79 patches", shrink=0.85)
    fig.tight_layout()
    fig.savefig(os.path.join(OUT, "fig4_category_heat.png"))
    plt.close(fig)


# --------------------------------------------------------------------------- 5
def fig_diversity_mix(df):
    fig, ax = plt.subplots(figsize=(9, 5))
    shades = ["#e9ecef", "#74c0fc", "#1c7ed6", "#0b3d91"]   # 0,1,2,3 kinds
    bottoms = np.zeros(6)
    for d in range(4):
        vals = np.array([(df[df.source == s]["div_diversity"] == d).sum() / 79 for s in SOURCES])
        ax.bar(range(6), vals, bottom=bottoms, color=shades[d], edgecolor="white",
               label=f"{d} kind" + ("s" if d != 1 else ""))
        bottoms += vals
    ax.set_xticks(range(6), [SHORT[s] for s in SOURCES], rotation=30, ha="right")
    ax.set_ylabel("share of the 79 patches")
    ax.set_title("Composition of divergence diversity (0–3 kinds) by source")
    ax.legend(title="distinct divergence kinds", ncol=4, loc="lower center", bbox_to_anchor=(0.5, -0.28))
    fig.tight_layout()
    fig.savefig(os.path.join(OUT, "fig5_diversity_mix.png"))
    plt.close(fig)


def main():
    os.makedirs(OUT, exist_ok=True)
    df = pd.read_csv(TABLE)
    dfc = category_flags(df)
    fig_headline(df)
    fig_corr_heatmap()
    fig_source_profile(df)
    fig_category_heat(dfc)
    fig_diversity_mix(df)
    print("wrote 5 figures ->", os.path.relpath(OUT, REPO) + "/")
    for f in sorted(os.listdir(OUT)):
        print("  ", f)


if __name__ == "__main__":
    main()
