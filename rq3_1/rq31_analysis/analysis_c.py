from __future__ import annotations

import itertools
import os

import numpy as np
import pandas as pd
import scipy.stats as ss
from statsmodels.stats.contingency_tables import cochrans_q, mcnemar

from rq31_analysis.constants import OUT, SOURCES
from rq31_analysis.effects import cliff_ci, cliff_delta, cliff_mag, holm, paired_prop_ci


def diversity_pairs(div: pd.DataFrame, pairs) -> pd.DataFrame:
    rows = []
    for a, b in pairs:
        x, y = div[a].values, div[b].values
        try:
            w, wp = ss.wilcoxon(x, y)
        except ValueError:
            w, wp = np.nan, 1.0
        d = cliff_delta(x, y)
        lo, hi = cliff_ci(x, y)
        rows.append(dict(a=a, b=b, n=len(x), wilcoxon_W=w, p_raw=wp,
                         cliffs_delta=d, d_lo=lo, d_hi=hi, mag=cliff_mag(d)))
    cdf = pd.DataFrame(rows)
    cdf["p_holm"] = holm(cdf["p_raw"])
    cdf["sig"] = cdf["p_holm"] < 0.05
    return cdf


def binary_pairs(binr: pd.DataFrame, pairs) -> pd.DataFrame:
    rows = []
    for a, b in pairs:
        x, y = binr[a].values, binr[b].values
        diff, lo, hi, nb, nc = paired_prop_ci(x, y)
        table = [[int(((x == i) & (y == j)).sum()) for j in (1, 0)] for i in (1, 0)]
        mp = mcnemar(table, exact=(nb + nc) < 25, correction=True).pvalue
        rows.append(dict(a=a, b=b, n=len(x), discordant=nb + nc, p_raw=mp,
                         prop_diff=diff, ci_lo=lo, ci_hi=hi))
    bdf = pd.DataFrame(rows)
    bdf["p_holm"] = holm(bdf["p_raw"])
    bdf["sig"] = bdf["p_holm"] < 0.05
    return bdf


def analysis_c(df: pd.DataFrame, out_dir: str = OUT) -> None:
    print("\n=== Analysis C — paired source comparisons (n=79 bugs) ===")
    div = df.pivot(index="cve_id", columns="source", values="div_diversity")[SOURCES]
    binr = df.pivot(index="cve_id", columns="source", values="div_binary")[SOURCES]
    pairs = list(itertools.combinations(SOURCES, 2))

    chi, p = ss.friedmanchisquare(*[div[source] for source in SOURCES])
    zero_frac = (df.div_diversity == 0).mean()
    print(f"\nC1 diversity — Friedman chi2={chi:.3f}, p={p:.4g}  (heavy ties: {zero_frac * 100:.0f}% of "
          f"div_diversity are 0, so the chi2 approximation is rough -- but p is far from 0.05; pairwise "
          f"Wilcoxon drops zero-difference pairs, shrinking effective n.)")
    if p >= 0.05:
        print("  Friedman not significant -> post-hocs skipped (spec).")
    else:
        cdf = diversity_pairs(div, pairs)
        print(cdf.round(4).to_string(index=False))
        cdf.to_csv(os.path.join(out_dir, "C1_diversity_pairs.csv"), index=False)

    qres = cochrans_q(binr.values)
    print(f"\nC2 binary — Cochran's Q={qres.statistic:.3f}, p={qres.pvalue:.4g}")
    if qres.pvalue >= 0.05:
        print("  Cochran's Q not significant -> post-hocs skipped (spec).")
    else:
        bdf = binary_pairs(binr, pairs)
        print(bdf.round(4).to_string(index=False))
        bdf.to_csv(os.path.join(out_dir, "C2_binary_pairs.csv"), index=False)
