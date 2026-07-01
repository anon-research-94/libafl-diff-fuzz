from __future__ import annotations

import itertools
import os

import numpy as np
import pandas as pd
import scipy.stats as ss

from rq31_analysis.constants import OUT, SIZE_METRICS, SOURCES
from rq31_analysis.effects import cliff_ci, cliff_delta, cliff_mag, holm


def syntactic_pair_rows(piv: pd.DataFrame, metric: str, pairs) -> pd.DataFrame:
    rows = []
    for a, b in pairs:
        x, y = piv[a].values, piv[b].values
        try:
            w, wp = ss.wilcoxon(x, y)
        except ValueError:
            w, wp = np.nan, 1.0
        d = cliff_delta(x, y)
        lo, hi = cliff_ci(x, y)
        rows.append(dict(metric=metric, a=a, b=b, n=len(x), wilcoxon_W=w, p_raw=wp,
                         cliffs_delta=d, d_lo=lo, d_hi=hi, mag=cliff_mag(d)))
    mdf = pd.DataFrame(rows)
    mdf["p_holm"] = holm(mdf["p_raw"])
    mdf["sig"] = mdf["p_holm"] < 0.05
    return mdf


def analysis_d(df: pd.DataFrame, out_dir: str = OUT) -> None:
    print("\n=== Analysis D — paired re-run of syntactic source comparisons (n=79 bugs) ===")
    print("(Descriptive: within-metric Holm over 15 pairs, matching the prior syntactic analysis — "
          "no omnibus gate and no cross-metric correction.)")
    pairs = list(itertools.combinations(SOURCES, 2))
    out = []
    for metric in SIZE_METRICS:
        piv = df.pivot(index="cve_id", columns="source", values=metric)[SOURCES]
        mdf = syntactic_pair_rows(piv, metric, pairs)
        out.append(mdf)
        print(f"\nD — {metric} (paired Wilcoxon + Holm):")
        print(mdf.round(4).to_string(index=False))
    pd.concat(out, ignore_index=True).to_csv(os.path.join(out_dir, "D_syntactic_pairs.csv"), index=False)
