from __future__ import annotations

import itertools
import os

import numpy as np
import pandas as pd
import scipy.stats as ss
from statsmodels.stats.multitest import multipletests

from rq31_analysis.constants import OUT, OUTCOMES, SIZE_METRICS, SOURCES
from rq31_analysis.effects import tau_ci, tau_ci_cluster


def correlation_scopes(df: pd.DataFrame, sources=SOURCES):
    return [("pooled", df)] + [(source, df[df.source == source]) for source in sources]


def correlation_inputs(df: pd.DataFrame, outcomes=OUTCOMES, metrics=SIZE_METRICS, sources=SOURCES):
    metric_pairs = itertools.product(outcomes, metrics)
    return itertools.product(metric_pairs, correlation_scopes(df, sources))


def correlation_row(outcome: str, metric: str, scope: str, sub: pd.DataFrame) -> dict:
    tau, p = ss.kendalltau(sub[metric], sub[outcome])
    if np.isnan(tau):
        lo, hi = np.nan, np.nan
    elif scope == "pooled":
        lo, hi = tau_ci_cluster(sub, metric, outcome)
    else:
        lo, hi = tau_ci(sub[metric].values, sub[outcome].values)
    return dict(outcome=outcome, metric=metric, scope=scope, n=len(sub),
                tau_b=tau, tau_lo=lo, tau_hi=hi, p_raw=p)


def correlation_rows(df: pd.DataFrame, outcomes=OUTCOMES, metrics=SIZE_METRICS, sources=SOURCES) -> list[dict]:
    rows = []
    for (outcome, metric), (scope, sub) in correlation_inputs(df, outcomes, metrics, sources):
        rows.append(correlation_row(outcome, metric, scope, sub))
    return rows


def with_bh_correction(res: pd.DataFrame) -> pd.DataFrame:
    res = res.copy()
    valid = res["p_raw"].notna()
    res["p_bh"] = np.nan
    res.loc[valid, "p_bh"] = multipletests(res.loc[valid, "p_raw"], method="fdr_bh", alpha=0.05)[1]
    res["sig_bh"] = res["p_bh"] < 0.05
    return res


def collinearity_matrix(df: pd.DataFrame) -> pd.DataFrame:
    collin = pd.DataFrame(index=SIZE_METRICS, columns=SIZE_METRICS, dtype=float)
    for a, b in itertools.product(SIZE_METRICS, repeat=2):
        collin.loc[a, b] = ss.kendalltau(df[a], df[b])[0]
    return collin


def analysis_a(df: pd.DataFrame, out_dir: str = OUT) -> pd.DataFrame:
    res = with_bh_correction(pd.DataFrame(correlation_rows(df)))
    collin = collinearity_matrix(df)
    valid = res["p_raw"].notna()

    print("\n=== Analysis A — Kendall tau-b scan (one BH-FDR family, q=0.05) ===")
    print(res.round(4).to_string(index=False))
    print("\nA — tau-b collinearity among size metrics:")
    print(collin.round(3).to_string())
    res.to_csv(os.path.join(out_dir, "A_correlations.csv"), index=False)
    collin.to_csv(os.path.join(out_dir, "A_collinearity.csv"))
    print(f"\nA — {int(res['sig_bh'].sum())} of {int(valid.sum())} valid correlations significant after BH.")
    print("  NOTE: pooled tau CIs use a bug-cluster bootstrap; pooled analytic p-values do NOT model the "
          "6-rows-per-bug clustering and are exploratory (per-source tau and Analysis B are the "
          "clustering-aware inference). div_binary == 1{div_diversity>0}, so the two outcomes are one "
          "signal at two resolutions (positively dependent) -- not 56 independent tests (a per-outcome "
          "BH split yields the same significant set). BH controls FDR under positive dependence, not "
          "arbitrary dependence (BY would be stricter).")
    return res
