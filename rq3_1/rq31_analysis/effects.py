from __future__ import annotations

import numpy as np
import scipy.stats as ss
from statsmodels.stats.multitest import multipletests

from rq31_analysis.constants import N_BOOT, RNG


def cliff_delta(x, y) -> float:
    x, y = np.asarray(x), np.asarray(y)
    return float(np.sign(x[:, None] - y[None, :]).sum()) / (len(x) * len(y))


def cliff_mag(d: float) -> str:
    a = abs(d)
    return ("negligible" if a < 0.147 else "small" if a < 0.33
            else "medium" if a < 0.474 else "large")


def boot_ci(fn, n: int = N_BOOT):
    vals = [v for v in (fn() for _ in range(n)) if v is not None and not np.isnan(v)]
    if not vals:
        return np.nan, np.nan
    return float(np.percentile(vals, 2.5)), float(np.percentile(vals, 97.5))


def tau_ci(a, b):
    a, b = np.asarray(a), np.asarray(b)
    idx = np.arange(len(a))
    return boot_ci(lambda: ss.kendalltau(*(lambda s: (a[s], b[s]))(RNG.choice(idx, len(idx), True)))[0])


def tau_ci_cluster(sub, metric: str, outcome: str):
    g = sub.groupby("cve_id")
    ma = [v.values for _, v in g[metric]]
    oa = [v.values for _, v in g[outcome]]
    idx = np.arange(len(ma))

    def one():
        pick = RNG.choice(idx, len(idx), True)
        return ss.kendalltau(
            np.concatenate([ma[i] for i in pick]),
            np.concatenate([oa[i] for i in pick]),
        )[0]

    return boot_ci(one)


def cliff_ci(x, y):
    x, y = np.asarray(x), np.asarray(y)
    idx = np.arange(len(x))
    return boot_ci(lambda: cliff_delta(*(lambda s: (x[s], y[s]))(RNG.choice(idx, len(idx), True))))


def holm(p):
    return multipletests(p, method="holm")[1]


def paired_prop_ci(a, b):
    n = len(a)
    disc_b = int(((a == 1) & (b == 0)).sum())
    disc_c = int(((a == 0) & (b == 1)).sum())
    diff = (disc_b - disc_c) / n
    var = (disc_b + disc_c - (disc_b - disc_c) ** 2 / n) / n ** 2
    half = 1.96 * np.sqrt(max(var, 0))
    return diff, diff - half, diff + half, disc_b, disc_c
