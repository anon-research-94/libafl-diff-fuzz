#!/usr/bin/env python3
"""Generate rq3_1/RQ3.1_results.docx — per-analysis results doc (A, B, C, D).

Each analysis section has: Goal / What we measure (LaTeX) / What it means / Results + figures /
Explanation / Data. LaTeX is rendered to PNG via matplotlib mathtext (no LaTeX install needed).

Run from repo root:  .venv/bin/python rq3_1/make_results_docx.py
"""
import os
import math

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import scipy.stats as ss
from docx import Document
from docx.shared import Inches, Pt, RGBColor
from statsmodels.stats.contingency_tables import cochrans_q

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "out")
FIGS = os.path.join(OUT, "figs")
TMP = os.path.join(OUT, "_eq")
DOCX = os.path.join(HERE, "RQ3.1_results.docx")
os.makedirs(TMP, exist_ok=True)

SHORT = {"developer": "developer", "secbench": "SEC-bench",
         "agenticrepair_gpt-5-mini": "AR·mini", "agenticrepair_gpt-5.2": "AR·5.2",
         "smola_gpt-5-mini": "smola·mini", "smola_gpt-5.2": "smola·5.2"}
ORDER = list(SHORT)
_eqn = 0


def eq(doc, latex, width_in):
    """Render a LaTeX (mathtext) string to PNG and embed it."""
    global _eqn
    _eqn += 1
    path = os.path.join(TMP, f"eq{_eqn}.png")
    fig = plt.figure(figsize=(0.1, 0.1))
    fig.text(0.0, 0.0, latex, fontsize=16)
    fig.savefig(path, dpi=220, bbox_inches="tight", pad_inches=0.04, transparent=True)
    plt.close(fig)
    doc.add_picture(path, width=Inches(width_in))


def fig(doc, fname, width_in, caption):
    doc.add_picture(os.path.join(FIGS, fname) if not fname.startswith("/") else fname, width=Inches(width_in))
    p = doc.add_paragraph()
    r = p.add_run(caption)
    r.italic = True
    r.font.size = Pt(9)


def bullets(doc, items):
    for b in items:
        doc.add_paragraph(b, style="List Bullet")


def table(doc, headers, rows, title):
    doc.add_paragraph(title).runs[0].bold = True
    t = doc.add_table(rows=1, cols=len(headers))
    t.style = "Light Grid Accent 1"
    for c, h in zip(t.rows[0].cells, headers):
        c.paragraphs[0].add_run(h).bold = True
    for row in rows:
        for c, v in zip(t.add_row().cells, row):
            c.text = str(v)
    for row in t.rows:
        for c in row.cells:
            for p in c.paragraphs:
                for run in p.runs:
                    run.font.size = Pt(8.5)
    doc.add_paragraph()


def sub(doc, label, text=None):
    p = doc.add_paragraph()
    p.add_run(label + "  ").bold = True
    if text:
        p.add_run(text)
    return p


def labeled(doc, label, text):
    p = doc.add_paragraph()
    p.add_run(label).bold = True
    p.add_run(" " + text)
    return p


def fmt_p(value):
    value = float(value)
    if value < 0.001:
        return f"{value:.3e}"
    return f"{value:.4f}"


def fmt_ci(lo, hi):
    return f"{float(lo):.2f}–{float(hi):.2f}"


def wald_z(row):
    se = (math.log(float(row["ci_hi"])) - math.log(float(row["ci_lo"]))) / (2 * 1.96)
    return float(row["estimate"]) / se


def effect_sentence(row, label):
    return (f"β = {float(row['estimate']):.3f}, Wald z = {wald_z(row):.3f}, "
            f"{label} = {float(row['ratio']):.2f}, 95% CI [{fmt_ci(row['ci_lo'], row['ci_hi'])}], "
            f"p = {fmt_p(row['p'])}.")


def lrt_sentence(row, label):
    return (f"{label}: χ²({int(row['df'])}) = {float(row['chi2']):.3f}, "
            f"p = {fmt_p(row['p'])}.")


# =====================================================================================
def main():
    df = pd.read_csv(os.path.join(HERE, "rq31_table.csv"))
    A = pd.read_csv(os.path.join(OUT, "A_correlations.csv"))
    doc = Document()
    doc.styles["Normal"].font.size = Pt(10.5)

    t = doc.add_heading("RQ 3.1 — Are syntactic and semantic patch differences correlated?", 0)
    t.runs[0].font.color.rgb = RGBColor(0x1c, 0x29, 0x3b)
    doc.add_paragraph(
        "This report summarizes RQ 3.1 on the common 79-CVE subset. Each CVE has six patch sources "
        "(developer, SEC-bench, AgenticRepair/smola × GPT-5-mini/5.2), yielding 474 patch observations. "
        "For each patch, we measure syntactic size after removing comment-only and whitespace-only changes, "
        "and semantic divergence from differential fuzzing.")
    doc.add_heading("Outcome notation", 1)
    labeled(doc, "Binary divergence:", "div_binary=1 means at least one counted semantic divergence category occurs. "
            "Equivalently:")
    eq(doc, r"$P(\mathrm{div\_diversity}>0)=P(\mathrm{div\_binary}=1)$", 3.6)
    labeled(doc, "Divergence diversity:", "div_diversity counts how many distinct divergence categories occur "
            "(0–3 categories).")
    labeled(doc, "Syntactic metrics:", "files_edited, num_hunks, loc_added, and loc_removed measure patch size.")

    # ----------------------------------------------------------------- ANALYSIS A
    doc.add_heading("Analysis A — Exploratory correlation scan (syntactic → semantic)", 1)
    labeled(doc, "Question:", "Which syntactic metrics are monotonically associated with which semantic outcomes?")
    labeled(doc, "Method:", "Kendall's rank correlation, τ-b variant. τ-b is primary because it handles ties, "
            "and this dataset has many ties in both size metrics and divergence outcomes.")
    labeled(doc, "Procedure 1:", "For every pair of syntactic metric and semantic outcome "
            "(div_binary, div_diversity), compute τ-b and its p-value once over all patches pooled and once "
            "within each source separately.")
    labeled(doc, "Procedure 2:", "Collect all p-values from the entire scan into one family and apply "
            "Benjamini-Hochberg FDR correction at q=0.05. Report both raw and adjusted p-values.")
    labeled(doc, "Procedure 3:", "Compute the Kendall τ-b correlation matrix among the syntactic metrics "
            "(files_edited, num_hunks, loc_added, loc_removed). Strong collinearity informs Analysis B.")
    labeled(doc, "What it means:", "Positive τ-b means patches with larger syntactic metric values tend to rank "
            "higher in semantic divergence. τ-b is an exploratory association, not a causal estimate.")
    pooled = A[A.scope == "pooled"]
    valid_a = int(A["p_raw"].notna().sum())
    sig_a = int(A["sig_bh"].sum())
    pooled_sig = int(pooled["sig_bh"].sum())
    per_source_sig = sig_a - pooled_sig
    tau_min, tau_max = pooled["tau_b"].min(), pooled["tau_b"].max()
    collin = pd.read_csv(os.path.join(OUT, "A_collinearity.csv"), index_col=0)
    off_diag = [
        float(collin.loc[a, b])
        for i, a in enumerate(collin.index)
        for j, b in enumerate(collin.columns)
        if i < j
    ]
    collinearity_stats = []
    for i, a in enumerate(collin.index):
        for j, b in enumerate(collin.columns):
            if i < j:
                res = ss.kendalltau(df[a], df[b], variant="b")
                collinearity_stats.append((a, b, float(res.statistic), float(res.pvalue)))
    sub(doc, "Results:")
    doc.add_heading("A1. Kendall τ-b correlation scan", 2)
    doc.add_heading("Pooled and per-source rank correlations", 3)
    labeled(doc, "Question:", "For each syntactic size metric and semantic outcome, do larger patches tend to "
            "rank higher in semantic divergence?")
    labeled(doc, "Null hypothesis:", "For each metric/outcome/scope cell, Kendall τ-b=0. There is no monotonic "
            "rank association between the syntactic metric and the semantic outcome.")
    eq(doc, r"$H_0:\tau_b=0$", 1.2)
    labeled(doc, "Numeric result:", "The correlation scan produced these values after BH-FDR correction:")
    bullets(doc, [
        f"{sig_a}/{valid_a} valid correlation cells reject.",
        f"{pooled_sig}/8 pooled cells reject.",
        f"{per_source_sig}/48 per-source cells reject.",
        f"Pooled τ-b ranges from {tau_min:.3f} to {tau_max:.3f}.",
    ])
    labeled(doc, "Pooled test statistics:", "The pooled Kendall τ-b cells are:")
    bullets(doc, [
        f"{r.outcome} × {r.metric}: n = {int(r.n)}, τ-b = {r.tau_b:.3f}, "
        f"raw p = {fmt_p(r.p_raw)}, BH-adjusted p = {fmt_p(r.p_bh)}."
        for r in pooled.itertuples()
    ])
    labeled(doc, "Decision:", "Reject the no-association null for the BH-significant cells only.")
    labeled(doc, "Explanation:", "Across all 474 patch rows, larger syntactic patches tend to rank higher in "
            "semantic divergence. Per-source cells are weaker because each source has only 79 paired CVE rows.")
    labeled(doc, "Takeaway:", "Analysis A is exploratory evidence that patch size and semantic divergence are "
            "associated. Analysis B is the controlled model that accounts for bug identity and source.")

    doc.add_heading("A2. Multiple-testing correction", 2)
    doc.add_heading("Benjamini-Hochberg FDR", 3)
    labeled(doc, "Question:", "Which correlations remain significant after correcting the full family of "
            "pooled and per-source tests?")
    labeled(doc, "Null hypothesis:", "Each individual correlation has τ-b=0.")
    labeled(doc, "Numeric result:", "The multiple-testing correction produced these values:")
    bullets(doc, [
        f"{sig_a} of {valid_a} valid correlations remain significant after BH-FDR correction at q = 0.05.",
        f"Raw p-values range from {fmt_p(A['p_raw'].min())} to {fmt_p(A['p_raw'].max())}.",
        f"BH-adjusted p-values range from {fmt_p(A['p_bh'].min())} to {fmt_p(A['p_bh'].max())}.",
    ])
    labeled(doc, "Decision:", "Treat only BH-significant rows as statistically significant in Analysis A.")
    labeled(doc, "Explanation:", "The correction limits false discoveries across the full scan rather than "
            "treating every correlation as a standalone test.")
    labeled(doc, "Takeaway:", "The strongest signal is pooled. Per-source evidence is more selective.")

    doc.add_heading("A3. Size-metric collinearity", 2)
    doc.add_heading("Kendall tau-b among syntactic metrics", 3)
    labeled(doc, "Question:", "Are files, hunks, added lines, and removed lines independent enough to model together?")
    labeled(doc, "Null hypothesis:", "For each pair of syntactic metrics, τ-b=0. The size metrics are not "
            "monotonically associated.")
    labeled(doc, "Numeric result:", f"Off-diagonal τ-b values range from {min(off_diag):.3f} to "
            f"{max(off_diag):.3f}. Pairwise test statistics are:")
    bullets(doc, [
        f"{a} vs {b}: τ-b = {tau:.3f}, p = {fmt_p(p)}."
        for a, b, tau, p in collinearity_stats
    ])
    labeled(doc, "Decision:", "Treat the size metrics as meaningfully correlated.")
    labeled(doc, "Explanation:", "The size metrics overlap: larger patches tend to touch more files/hunks and "
            "add/remove more lines.")
    labeled(doc, "Takeaway:", "Analysis B models size metrics one at a time instead of putting all correlated "
            "size metrics into one regression.")

    rows = [(r.scope, r.outcome, r.metric, int(r.n), f"{r.tau_b:.3f}",
             f"{r.tau_lo:.3f}–{r.tau_hi:.3f}", fmt_p(r.p_raw), fmt_p(r.p_bh),
             "yes" if r.sig_bh else "no") for r in A.itertuples()]
    table(doc, ["Scope", "Outcome", "Size metric", "n", "τ-b", "95% CI", "raw p", "BH p", "reject"], rows,
          "Table A1. Full Kendall τ-b scan with raw and BH-adjusted p-values.")
    doc.add_heading("Figure explanation", 2)
    fig(doc, "fig2_corr_heatmap.png", 6.2,
        "Figure A. τ-b for each size metric × source (div_diversity). * = significant after BH-FDR.")
    doc.add_heading("Figure A. Correlation heatmap", 3)
    labeled(doc, "What it shows:", "Each cell is a Kendall τ-b rank correlation between a syntactic size metric "
            "and div_diversity for either all patches pooled or one source.")
    labeled(doc, "How to read it:", "Positive cells mean larger patches tend to have higher semantic divergence "
            "diversity. Asterisks mark BH-FDR-significant cells.")
    labeled(doc, "Interpretation:", "The pooled column is consistently positive and significant. Per-source cells "
            "are weaker and noisier because each source has only 79 observations.")
    labeled(doc, "Caveat:", "The pooled heatmap mixes within-source, between-source, and between-CVE comparisons, "
            "so it should be read as exploratory rather than controlled evidence.")

    # ----------------------------------------------------------------- ANALYSIS B
    doc.add_heading("Analysis B — Mixed-effects regression (does size predict divergence?)", 1)
    labeled(doc, "Question:", "Does patch size predict semantic divergence after controlling for CVE identity and source?")
    labeled(doc, "Method:", "Mixed-effects regression with a random intercept per CVE. The binary model estimates "
            "the probability of any divergence. The count model estimates expected div_diversity.")
    labeled(doc, "Predictors:", "Patch size is modeled as log(1+size). Source is categorical with developer as "
            "the reference. Size × source interactions test whether the size slope differs by source.")
    labeled(doc, "Interpretation:", "For div_binary, odds ratios (ORs) above 1 mean larger patches have higher odds "
            "of at least one divergence. For div_diversity, rate ratios (RRs) above 1 mean larger patches have "
            "more expected divergence categories.")
    eq(doc, r"$\mathrm{OR}=e^{\beta_{\mathrm{size}}}\qquad \mathrm{RR}=e^{\beta_{\mathrm{size}}}$", 3.3)
    sub(doc, "Results:")
    def reff(fname, term):
        r = pd.read_csv(os.path.join(OUT, fname))
        return r[r.term == term].iloc[0]
    b1_added = reff("R_B1_log_loc_added.csv", "log_loc_added")
    b1_removed = reff("R_B1_log_loc_removed.csv", "log_loc_removed")
    b1_churn = reff("R_B1_log_churn.csv", "log_churn")
    b2_added = reff("R_B2_poisson.csv", "log_loc_added")
    b_lrt = pd.read_csv(os.path.join(OUT, "R_B_interaction_lrt.csv"))
    b1_added_lrt = b_lrt[(b_lrt.outcome == "div_binary") & (b_lrt.model == "log_loc_added")].iloc[0]
    b1_removed_lrt = b_lrt[(b_lrt.outcome == "div_binary") & (b_lrt.model == "log_loc_removed")].iloc[0]
    b1_churn_lrt = b_lrt[(b_lrt.outcome == "div_binary") & (b_lrt.model == "log_churn")].iloc[0]
    b2_added_lrt = b_lrt[(b_lrt.outcome == "div_diversity") & (b_lrt.model == "log_loc_added")].iloc[0]

    doc.add_heading("B1. Binary outcome (div_binary)", 2)
    doc.add_heading("Mixed-effects logistic regression", 3)
    labeled(doc, "Question:", "Does patch size predict the probability of any divergence after controlling "
            "for bug identity and source?")
    labeled(doc, "Null hypothesis:", "The common size coefficient is zero. Equivalently, the odds ratio for size is 1.")
    eq(doc, r"$H_0:\mathrm{OR}=1$", 1.25)
    labeled(doc, "Numeric result:", "The binary GLMM estimates are:")
    bullets(doc, [
        f"log_loc_added: {effect_sentence(b1_added, 'OR')}",
        f"log_loc_removed: {effect_sentence(b1_removed, 'OR')}",
        f"log_churn: {effect_sentence(b1_churn, 'OR')}",
    ])
    labeled(doc, "Decision:", "Reject the no-size-effect null for all three binary size models.")
    labeled(doc, "Explanation:", "Larger patches have higher odds that div_diversity is greater than zero, even "
            "after controlling for bug identity and source.")
    labeled(doc, "Takeaway:", "Patch size is a confirmatory predictor of div_binary.")

    doc.add_heading("Size × source interaction", 3)
    labeled(doc, "Question:", "Does the size-divergence slope differ by source?")
    labeled(doc, "Null hypothesis:", "All source-specific size interaction terms are zero. The size slope is common "
            "across sources.")
    labeled(doc, "Numeric result:", "The binary GLMM size × source interaction LRT values are:")
    bullets(doc, [
        lrt_sentence(b1_added_lrt, "log_loc_added interaction"),
        lrt_sentence(b1_removed_lrt, "log_loc_removed interaction"),
        lrt_sentence(b1_churn_lrt, "log_churn interaction"),
    ])
    labeled(doc, "Decision:", "Do not reject the no-interaction null.")
    labeled(doc, "Explanation:", "The data do not show evidence that the size-divergence relationship differs by source.")
    labeled(doc, "Takeaway:", "Use a common size slope. Compare source levels separately in Analysis C.")

    doc.add_heading("B2. Count/diversity outcome (div_diversity)", 2)
    doc.add_heading("Mixed-effects count regression", 3)
    labeled(doc, "Question:", "Does patch size predict the expected number of distinct divergence categories?")
    labeled(doc, "Null hypothesis:", "The common size coefficient is zero. Equivalently, the rate ratio for size is 1.")
    eq(doc, r"$H_0:\mathrm{RR}=1$", 1.25)
    labeled(doc, "Numeric result:", "The count GLMM estimates are:")
    bullets(doc, [
        f"log_loc_added main effect: {effect_sentence(b2_added, 'RR')}",
        lrt_sentence(b2_added_lrt, "log_loc_added × source interaction"),
    ])
    labeled(doc, "Decision:", "Reject the no-size-effect null for div_diversity.")
    labeled(doc, "Explanation:", "Larger patches have a higher expected number of distinct semantic divergence categories.")
    labeled(doc, "Takeaway:", "The size effect appears in both the binary and diversity outcomes.")
    labeled(doc, "Model note:", "The negative-binomial model collapsed to Poisson because the counts are underdispersed. "
            "An ordinal mixed model agrees with the size-effect conclusion.")

    doc.add_heading("B3. Source-effect attenuation", 2)
    doc.add_heading("Source-only versus source-plus-size", 3)
    labeled(doc, "Question:", "Do source differences shrink after adding patch size to the model?")
    labeled(doc, "Null hypothesis:", "This is a descriptive attenuation check, not a formal null-hypothesis test.")
    labeled(doc, "Numeric result:", "The source odds ratios change as follows after adding log_loc_added:")
    bullets(doc, [
        "AR·5.2 source OR drops from 7.98 to 2.40.",
        "AR·mini source OR drops from 3.38 to 1.73.",
    ])
    labeled(doc, "Decision:", "Interpret as descriptive attenuation, not formal mediation.")
    labeled(doc, "Explanation:", "Some apparent source differences are explained by patch size because larger-patch "
            "sources also tend to diverge more.")
    labeled(doc, "Takeaway:", "Size accounts for part of the author/source gap. It does not by itself prove mediation.")

    eff = [
        ("div_binary ~ log(lines added)", "OR", f"{b1_added['estimate']:.3f}", f"{wald_z(b1_added):.3f}",
         f"{b1_added['ratio']:.2f}", f"{fmt_ci(b1_added['ci_lo'], b1_added['ci_hi'])}", fmt_p(b1_added["p"])),
        ("div_binary ~ log(lines removed)", "OR", f"{b1_removed['estimate']:.3f}", f"{wald_z(b1_removed):.3f}",
         f"{b1_removed['ratio']:.2f}", f"{fmt_ci(b1_removed['ci_lo'], b1_removed['ci_hi'])}", fmt_p(b1_removed["p"])),
        ("div_binary ~ log(total churn)", "OR", f"{b1_churn['estimate']:.3f}", f"{wald_z(b1_churn):.3f}",
         f"{b1_churn['ratio']:.2f}", f"{fmt_ci(b1_churn['ci_lo'], b1_churn['ci_hi'])}", fmt_p(b1_churn["p"])),
        ("div_diversity ~ log(lines added)", "RR (Poisson)", f"{b2_added['estimate']:.3f}", f"{wald_z(b2_added):.3f}",
         f"{b2_added['ratio']:.2f}", f"{fmt_ci(b2_added['ci_lo'], b2_added['ci_hi'])}", fmt_p(b2_added["p"])),
    ]
    table(doc, ["Model", "Type", "β", "Wald z", "Effect", "95% CI", "p"], eff,
          "Table B1. Size → divergence fixed effects from GLMMs.")
    lrt_rows = [
        ("div_binary", "log_loc_added × source", f"{b1_added_lrt.chi2:.3f}", int(b1_added_lrt.df),
         fmt_p(b1_added_lrt.p)),
        ("div_binary", "log_loc_removed × source", f"{b1_removed_lrt.chi2:.3f}", int(b1_removed_lrt.df),
         fmt_p(b1_removed_lrt.p)),
        ("div_binary", "log_churn × source", f"{b1_churn_lrt.chi2:.3f}", int(b1_churn_lrt.df),
         fmt_p(b1_churn_lrt.p)),
        ("div_diversity", "log_loc_added × source", f"{b2_added_lrt.chi2:.3f}", int(b2_added_lrt.df),
         fmt_p(b2_added_lrt.p)),
    ]
    table(doc, ["Outcome", "Interaction", "χ²", "df", "p"], lrt_rows,
          "Table B2. Source-interaction likelihood-ratio tests from GLMMs.")
    med = pd.read_csv(os.path.join(OUT, "R_B1_mediation.csv"))
    med = med[med.term != "(Intercept)"]
    rows = [(SHORT[r.term[6:]], f"{r.ratio_source_only:.2f}", f"{r.ratio_with_size:.2f}") for r in med.itertuples()]
    table(doc, ["Source (vs developer)", "OR (no size)", "OR (+ log lines added)"], rows,
          "Table B3. Source odds ratios attenuate after adjusting for size.")

    doc.add_heading("Figure explanation", 2)
    fig(doc, "fig1_headline.png", 6.0,
        "Figure B1. Aggregate dose-response for any semantic divergence, pooled over all 474 patches.")
    doc.add_heading("Figure B1. Aggregate dose-response", 3)
    labeled(doc, "What it shows:", "Black dots are observed any-divergence rates "
            "in eight equal-count size bins. The pink curve is a pooled logistic fit.")
    labeled(doc, "How to read it:", "The x-axis is log(1+lines added). Higher dots/curve values mean a larger "
            "share of patches with div_diversity > 0.")
    labeled(doc, "Interpretation:", "The upward curve visually matches the model result: larger patches are more "
            "likely to diverge.")
    labeled(doc, "Caveat:", "This figure is pooled and source-ignored. The controlled GLMM estimates in Table B1 "
            "are the inferential result.")
    labeled(doc, "Bin definition:", "The 474 patches are sorted by size and split into eight equal-count groups "
            "(about 59 patches each). Binning is needed because a single patch is only 0/1, so an observed rate "
            "requires a group.")
    fig(doc, os.path.join(OUT, "R_B_predicted_prob.png"), 5.8,
        "Figure B2. Predicted probability of any divergence vs patch size by source.")
    doc.add_heading("Figure B2. Source-specific predicted probability", 3)
    labeled(doc, "What it shows:", "Predicted probability of any divergence as patch size increases, "
            "with one line per source.")
    labeled(doc, "How to read it:", "Rising lines mean larger patches have higher predicted divergence probability. "
            "Ribbons are 95% uncertainty bands around the predicted probability.")
    labeled(doc, "Interpretation:", "All curves rise, while the interaction tests do not show reliable slope "
            "differences by source.")
    labeled(doc, "Caveat:", "Wide, overlapping ribbons mean source-level comparisons should be read from Analysis C, "
            "not from this plot alone.")

    # ----------------------------------------------------------------- ANALYSIS C
    doc.add_heading("Analysis C — Paired source comparison of divergence", 1)
    labeled(doc, "Question:", "Do the six sources differ in semantic divergence when compared on the same 79 CVEs?")
    labeled(doc, "Method:", "Use paired omnibus tests by CVE: Friedman for div_diversity and Cochran's Q for "
            "div_binary. If the omnibus test rejects, use pairwise Wilcoxon or McNemar tests with Holm correction.")
    labeled(doc, "Effect sizes:", "For div_diversity, report Cliff's delta for every source pair. For div_binary, "
            "report paired divergence-rate differences with 95% CIs.")
    div = df.pivot(index="cve_id", columns="source", values="div_diversity")[ORDER]
    binr = df.pivot(index="cve_id", columns="source", values="div_binary")[ORDER]
    friedman_chi, friedman_p = ss.friedmanchisquare(*[div[s] for s in ORDER])
    qres = cochrans_q(binr.values)
    c1 = pd.read_csv(os.path.join(OUT, "C1_diversity_pairs.csv"))
    c2 = pd.read_csv(os.path.join(OUT, "C2_binary_pairs.csv"))
    c1_example = c1[(c1.a == "agenticrepair_gpt-5.2") & (c1.b == "smola_gpt-5-mini")].iloc[0]
    c2_example = c2[(c2.a == "agenticrepair_gpt-5.2") & (c2.b == "smola_gpt-5-mini")].iloc[0]
    c1_sig = int(c1.sig.sum())
    c2_sig = int(c2.sig.sum())

    sub(doc, "Results:")
    doc.add_heading("C1. Count/diversity outcome (div_diversity)", 2)
    doc.add_heading("Friedman test (omnibus)", 3)
    labeled(doc, "Question:", "For the same 79 CVEs, do the six sources have different semantic divergence diversity?")
    labeled(doc, "Why this test:", "The same CVEs appear for every source, so rows are paired/blocked by CVE. "
            "div_diversity is a small count (0, 1, 2, 3), and Friedman compares within-CVE ranks across sources.")
    labeled(doc, "Null hypothesis:", "Developer, SEC-bench, AgenticRepair, smola, and the other source variants "
            "have the same div_diversity distribution.")
    labeled(doc, "Numeric result:", f"Friedman χ²={friedman_chi:.3f}, p={friedman_p:.3e}.")
    labeled(doc, "Decision:", "Reject the null hypothesis at α=0.05.")
    labeled(doc, "Explanation:", "Semantic divergence diversity differs by patch source. At least one source has "
            "systematically different div_diversity.")
    labeled(doc, "Takeaway:", "The omnibus result justifies paired post-hoc tests to identify which source pairs differ.")
    labeled(doc, "Descriptive ordering:", "Mean div_diversity values are:")
    bullets(doc, [
        "AR·5.2 = 0.582.",
        "AR·mini = 0.443.",
        "smola·5.2 = 0.316.",
        "developer = 0.291.",
        "SEC-bench = 0.253.",
        "smola·mini = 0.215.",
    ])

    doc.add_heading("Post-hoc: pairwise Wilcoxon signed-rank tests + Holm correction", 3)
    labeled(doc, "Null hypothesis:", "For each source pair, the paired within-CVE div_diversity difference has median zero.")
    labeled(doc, "Numeric result:", f"{c1_sig}/15 source pairs reject after Holm correction. Example:")
    bullets(doc, [
        "Pair: AR·5.2 vs smola·mini.",
        "Direction: AR·5.2 has higher divergence diversity.",
        f"Wilcoxon W = {c1_example.wilcoxon_W:.1f}.",
        f"Raw p = {c1_example.p_raw:.1e}.",
        f"Holm-adjusted p = {c1_example.p_holm:.1e}.",
    ])
    labeled(doc, "Decision:", "Reject the pairwise null only for the Holm-significant rows in Table C2.")
    labeled(doc, "Explanation:", "The post-hoc tests identify which source pairs account for the significant Friedman result.")
    labeled(doc, "Takeaway:", "Significant pairwise differences are concentrated around AgenticRepair, especially AR·5.2. "
            "Not every source pair differs.")

    doc.add_heading("C2. Binary outcome (div_binary)", 2)
    doc.add_heading("Cochran's Q (omnibus)", 3)
    labeled(doc, "Question:", "For the same 79 CVEs, do the six sources differ in whether they produce any semantic divergence?")
    labeled(doc, "Why this test:", "div_binary is binary (0 or 1), the same CVEs are measured under all six sources, "
            "and the rows are paired/blocked by CVE. Cochran's Q is the matched omnibus test for more than two "
            "binary treatments and is the k-source extension of McNemar's test.")
    labeled(doc, "Null hypothesis:", "All sources have the same probability of div_binary=1.")
    labeled(doc, "Numeric result:", f"Cochran's Q={qres.statistic:.3f}, p={qres.pvalue:.3e}.")
    labeled(doc, "Decision:", "Reject the null hypothesis at α=0.05.")
    labeled(doc, "Explanation:", "The probability of any semantic divergence differs by patch source.")
    labeled(doc, "Takeaway:", "The omnibus result justifies pairwise McNemar tests to identify which source pairs differ.")
    labeled(doc, "Descriptive ordering:", "Divergence rates are:")
    bullets(doc, [
        "AR·5.2 = 49.4%.",
        "AR·mini = 39.2%.",
        "smola·5.2 = 29.1%.",
        "developer = 26.6%.",
        "SEC-bench = 22.8%.",
        "smola·mini = 21.5%.",
    ])

    doc.add_heading("Post-hoc: pairwise McNemar tests + Holm correction", 3)
    labeled(doc, "Null hypothesis:", "For each source pair, the two discordant directions are equally likely, meaning "
            "both sources have the same paired probability of any divergence.")
    labeled(doc, "Numeric result:", f"{c2_sig}/15 source pairs reject after Holm correction. Example:")
    bullets(doc, [
        "Pair: AR·5.2 vs smola·mini.",
        "Direction: AR·5.2 produces any divergence more often.",
        f"Discordant pairs = {int(c2_example.discordant)}.",
        f"Raw p = {c2_example.p_raw:.1e}.",
        f"Holm-adjusted p = {c2_example.p_holm:.1e}.",
    ])
    labeled(doc, "Decision:", "Reject the pairwise null only for the Holm-significant rows in Table C3.")
    labeled(doc, "Explanation:", "The post-hoc tests identify which source pairs account for the significant Cochran's Q result.")
    labeled(doc, "Takeaway:", "AR·5.2 is significantly higher than several lower-divergence sources. Not every source pair differs.")

    doc.add_heading("C3. Effect sizes", 2)
    doc.add_heading("Cliff's delta for div_diversity", 3)
    labeled(doc, "Purpose:", "Report direction and magnitude for every pairwise comparison, regardless of p-value.")
    labeled(doc, "Thresholds:", "|δ| < 0.147 negligible, < 0.33 small, < 0.474 medium, otherwise large.")
    labeled(doc, "Numeric example:", f"AR·5.2 vs smola·mini has Cliff's δ={c1_example.cliffs_delta:.3f} with 95% CI "
            f"[{c1_example.d_lo:.3f}, {c1_example.d_hi:.3f}], a small effect.")
    labeled(doc, "Interpretation:", "Positive δ means the first source tends to have higher div_diversity. Negative δ means "
            "the second source tends to have higher div_diversity.")
    doc.add_heading("Divergence-rate difference for div_binary", 3)
    labeled(doc, "Purpose:", "Report the paired divergence-rate difference and 95% CI for every source pair.")
    labeled(doc, "Numeric example:", f"AR·5.2 vs smola·mini has a divergence-rate difference of "
            f"{c2_example.prop_diff*100:.1f} percentage points, 95% CI "
            f"[{c2_example.ci_lo*100:.1f}, {c2_example.ci_hi*100:.1f}], Holm-adjusted p={c2_example.p_holm:.1e}.")
    labeled(doc, "Takeaway:", "The source effect is statistically clear but modest in magnitude. Use the effect-size tables "
            "to distinguish statistical significance from practical size.")

    rows = [(SHORT[s], f"{df[df.source==s].div_binary.mean()*100:.0f}%",
             f"{df[df.source==s].div_diversity.mean():.2f}") for s in ORDER]
    table(doc, ["Source", "Divergence rate", "Mean # kinds"], rows, "Table C1. Per-source divergence (n=79).")
    rows = [(f"{SHORT[r.a]} vs {SHORT[r.b]}", f"{r.wilcoxon_W:.1f}", f"{r.p_raw:.3g}",
             f"{r.p_holm:.3g}", f"{r.cliffs_delta:+.3f}", f"{r.d_lo:+.3f}–{r.d_hi:+.3f}",
             r.mag, "yes" if r.sig else "no")
            for r in c1.itertuples()]
    table(doc, ["Pair", "W", "raw p", "Holm p", "Cliff's δ", "95% CI", "mag", "reject"], rows,
          "Table C2. Pairwise Wilcoxon-Holm results and effect sizes (div_diversity).")
    rows = [(f"{SHORT[r.a]} vs {SHORT[r.b]}", int(r.discordant), f"{r.p_raw:.3g}",
             f"{r.p_holm:.3g}", f"{r.prop_diff*100:+.1f} pp",
             f"{r.ci_lo*100:+.1f}–{r.ci_hi*100:+.1f} pp", "yes" if r.sig else "no")
            for r in c2.itertuples()]
    table(doc, ["Pair", "discordant", "raw p", "Holm p", "rate diff", "95% CI", "reject"], rows,
          "Table C3. Pairwise McNemar-Holm results and effect sizes (div_binary).")

    doc.add_heading("Figure explanation", 2)
    fig(doc, "fig5_diversity_mix.png", 5.6,
        "Figure C1. Composition of div_diversity (0/1/2/3 kinds) per source.")
    doc.add_heading("Figure C1. div_diversity composition", 3)
    labeled(doc, "What it shows:", "Each bar sums to the 79 CVEs for one source.")
    labeled(doc, "How to read it:", "The zero segment is patches with no counted semantic divergence. Nonzero segments "
            "are patches with one, two, or three divergence categories.")
    labeled(doc, "Interpretation:", "Taller nonzero segments mean that source more often produced semantic divergence "
            "categories. Higher-count segments indicate more diverse divergence, not just more frequent divergence.")
    labeled(doc, "Caveat:", "Read Figure C1 as a paired source comparison over the same CVEs, not as six independent samples.")
    fig(doc, "fig4_category_heat.png", 4.8,
        "Figure C2. Divergence category rates by source.")
    doc.add_heading("Figure C2. Divergence category heatmap", 3)
    labeled(doc, "What it shows:", "Which semantic categories drive the source differences in Figure C1.")
    labeled(doc, "How to read it:", "Each cell is a source-by-category rate, so darker cells identify the divergence "
            "type that is more common for that source.")
    labeled(doc, "Interpretation:", "The heatmap separates patched-only crashes, exit-code differences, and output "
            "differences. It should not be read as a single overall divergence score.")
    labeled(doc, "Caveat:", "Use the figure for direction and mechanism. Use the Holm-adjusted pairwise tables for "
            "statistical significance.")

    # ----------------------------------------------------------------- ANALYSIS D
    doc.add_heading("Analysis D — Paired source comparison of patch size", 1)
    labeled(doc, "Question:", "Do the six sources differ in patch size when compared on the same 79 CVEs?")
    labeled(doc, "Method:", "Pairwise Wilcoxon signed-rank tests with Holm correction within each syntactic metric.")
    labeled(doc, "Effect sizes:", "Report Cliff's delta for each source pair on files_edited, num_hunks, "
            "loc_added, and loc_removed.")
    d = pd.read_csv(os.path.join(OUT, "D_syntactic_pairs.csv"))
    d_sig = d.groupby("metric")["sig"].sum().to_dict()
    d_example = d[(d.metric == "loc_added") & (d.a == "developer") &
                  (d.b == "agenticrepair_gpt-5.2")].iloc[0]
    d_examples = []
    for metric in ["files_edited", "num_hunks", "loc_added", "loc_removed"]:
        row = d[d.metric == metric].sort_values("p_holm").iloc[0]
        d_examples.append((metric, row))
    sub(doc, "Results:")
    doc.add_heading("D1. Lines added outcome (loc_added)", 2)
    doc.add_heading("Pairwise Wilcoxon signed-rank tests + Holm correction", 3)
    labeled(doc, "Question:", "For the same 79 CVEs, do sources differ in added lines?")
    labeled(doc, "Null hypothesis:", "For each source pair, the paired within-CVE loc_added difference has median zero.")
    labeled(doc, "Numeric result:", "The loc_added pairwise results are:")
    bullets(doc, [
        f"{int(d_sig['loc_added'])}/15 source pairs reject after Holm correction.",
        f"Example pair: developer vs AR·5.2.",
        f"Wilcoxon W = {d_example.wilcoxon_W:.1f}.",
        f"Raw p = {d_example.p_raw:.1e}.",
        f"Holm-adjusted p = {d_example.p_holm:.1e}.",
        f"Cliff's δ = {d_example.cliffs_delta:.3f}, interpreted as {d_example.mag}.",
    ])
    labeled(doc, "Decision:", "Reject the pairwise null for the Holm-significant loc_added rows.")
    labeled(doc, "Explanation:", "Agent patches are usually larger than developer and SEC-bench patches on added lines.")
    labeled(doc, "Takeaway:", "Patch size differs by source. AR·5.2 is the largest source by median added lines.")
    labeled(doc, "Descriptive ordering:", "Median loc_added values are:")
    bullets(doc, [
        "AR·5.2 = 21 lines.",
        "AR·mini = 9 lines.",
        "smola·5.2 = 9 lines.",
        "smola·mini = 8 lines.",
        "developer = 4 lines.",
        "SEC-bench = 4 lines.",
    ])

    doc.add_heading("D2. All syntactic metrics", 2)
    doc.add_heading("Holm-corrected paired comparisons", 3)
    labeled(doc, "Numeric result:", "The number of significant source pairs by metric is:")
    bullets(doc, [
        f"files_edited: {int(d_sig['files_edited'])}/15 source pairs reject.",
        f"num_hunks: {int(d_sig['num_hunks'])}/15 source pairs reject.",
        f"loc_added: {int(d_sig['loc_added'])}/15 source pairs reject.",
        f"loc_removed: {int(d_sig['loc_removed'])}/15 source pairs reject.",
    ])
    labeled(doc, "Representative test statistics:", "The strongest Holm-adjusted result for each metric is:")
    bullets(doc, [
        f"{metric}: {SHORT[row.a]} vs {SHORT[row.b]}, W = {row.wilcoxon_W:.1f}, "
        f"raw p = {fmt_p(row.p_raw)}, Holm-adjusted p = {fmt_p(row.p_holm)}, "
        f"Cliff's δ = {row.cliffs_delta:.3f}."
        for metric, row in d_examples
    ])
    labeled(doc, "Explanation:", "The strongest and most consistent size differences occur for added lines and hunks.")
    labeled(doc, "Takeaway:", "Analysis D confirms that source is associated with syntactic patch size. "
            "Analysis B then tests whether size predicts semantic divergence after controlling for source and CVE.")

    doc.add_heading("Figure explanation", 2)
    fig(doc, "fig3_source_profile.png", 6.4,
        "Figure D. Patch-size distribution (left) and divergence rate (right) per source. "
        "All agents write larger patches. AR·5.2 is largest by median lines added.")
    doc.add_heading("Figure D. Source profile", 3)
    labeled(doc, "What it shows:", "The left panel compares patch size by source. The right panel compares divergence rate by source.")
    labeled(doc, "How to read it:", "Higher size distributions mean larger patches. Higher divergence rates mean more patches with div_binary=1.")
    labeled(doc, "Interpretation:", "Agent sources tend to write larger patches than developer and SEC-bench. "
            "Only AgenticRepair shows a clear increase in divergence rate.")
    labeled(doc, "Caveat:", "The figure summarizes distributions. Use the Holm-corrected tables for statistical decisions.")
    sub(doc, "Synthesis:")
    bullets(doc, [
        "All four agent configurations write larger patches than developer/SEC-bench.",
        "Developer and SEC-bench are statistically indistinguishable in size.",
        "Combined with Analysis C, agents write more code, but only AgenticRepair turns that into more divergence."])
    rows = [(SHORT[s], int(df[df.source == s].loc_added.median()),
             int(df[df.source == s].num_hunks.median())) for s in ORDER]
    table(doc, ["Source", "Median lines added", "Median hunks"], rows, "Table D1. Per-source patch size.")
    rows = [(r.metric, f"{SHORT[r.a]} vs {SHORT[r.b]}", f"{r.wilcoxon_W:.1f}",
             fmt_p(r.p_raw), fmt_p(r.p_holm), f"{r.cliffs_delta:+.3f}",
             f"{r.d_lo:+.3f}–{r.d_hi:+.3f}", r.mag, "yes" if r.sig else "no")
            for r in d.itertuples()]
    table(doc, ["Metric", "Pair", "W", "raw p", "Holm p", "Cliff's δ", "95% CI", "mag", "reject"], rows,
          "Table D2. All pairwise Wilcoxon-Holm results and effect sizes for syntactic metrics.")

    doc.add_paragraph("Caveats: association study, not causal. Analysis B uses the spec-conforming R GLMM "
                      "(lme4::glmer / glmmTMB, random intercept per bug), cross-checked by a Python "
                      "conditional model. The div_severity outcome is out of scope. Full numbers are in "
                      "rq3_1/out/*.csv.").runs[0].italic = True
    doc.save(DOCX)
    print("wrote", os.path.relpath(DOCX, os.path.dirname(HERE)))


def _eff(fname, term, ratio_col):
    r = pd.read_csv(os.path.join(OUT, fname))
    row = r[r.term == term].iloc[0]
    p = row["p"]
    return f"{row[ratio_col]:.2f}", f"{row.ci_lo:.2f}–{row.ci_hi:.2f}", f"{p:.3f}" if p >= 1e-3 else f"{p:.1e}"


if __name__ == "__main__":
    main()
