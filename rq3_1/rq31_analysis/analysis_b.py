from __future__ import annotations

import os
import warnings

import numpy as np
import pandas as pd
import patsy
import scipy.stats as ss
import statsmodels.api as sm
import statsmodels.formula.api as smf
from statsmodels.discrete.conditional_models import ConditionalLogit, ConditionalPoisson
from statsmodels.genmod.bayes_mixed_glm import BinomialBayesMixedGLM, PoissonBayesMixedGLM

from rq31_analysis.constants import OUT, RNG, SIZE_TERMS, SOURCES, SRC


def cond_fit(cls, df: pd.DataFrame, formula: str):
    y, X = patsy.dmatrices(formula, df, return_type="dataframe")
    X = X.drop(columns="Intercept")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return cls(y.iloc[:, 0], X, groups=df["cve_id"].values).fit(disp=0)


def cond_table(res, ratio: str = "OR") -> pd.DataFrame:
    par, ci = res.params, res.conf_int()
    return pd.DataFrame({
        "term": par.index,
        "log_est": par.values,
        ratio: np.exp(par.values),
        "ci_lo": np.exp(ci.iloc[:, 0].values),
        "ci_hi": np.exp(ci.iloc[:, 1].values),
        "p": res.pvalues.values,
    })


def lrt(full, reduced):
    chi2 = 2 * (full.llf - reduced.llf)
    dfree = len(full.params) - len(reduced.params)
    return chi2, dfree, ss.chi2.sf(chi2, dfree)


def binom_vb(formula: str, df: pd.DataFrame):
    return BinomialBayesMixedGLM.from_formula(formula, {"bug": "0 + C(cve_id)"}, df).fit_vb()


def fit_capture(fit_fn):
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        res = fit_fn()
    return res, sorted({f"{w.category.__name__}: {w.message}" for w in caught})


def vb_size_effect(result, size: str):
    names = list(result.model.exog_names)
    i = names.index(size)
    m, sd = float(result.fe_mean[i]), float(result.fe_sd[i])
    return round(np.exp(m), 3), f"({np.exp(m - 1.96 * sd):.2f}, {np.exp(m + 1.96 * sd):.2f})"


def binary_models(df: pd.DataFrame, out_dir: str) -> None:
    for size in SIZE_TERMS:
        red = cond_fit(ConditionalLogit, df, f"div_binary ~ {size} + {SRC}")
        full = cond_fit(ConditionalLogit, df, f"div_binary ~ {size} * {SRC}")
        chi2, dfree, p = lrt(full, red)
        tab = cond_table(red)
        print(f"\nB1 div_binary ~ {size} + source | conditional on bug (main-effects model; OR, 95% CI, p):")
        print(tab.round(4).to_string(index=False))
        print(f"  interaction LRT (full vs no-interaction): chi2={chi2:.3f}, df={dfree}, p={p:.4g}")
        tab.to_csv(os.path.join(out_dir, f"B1_{size}.csv"), index=False)


def mediation_table(df: pd.DataFrame) -> pd.DataFrame:
    med = cond_table(cond_fit(ConditionalLogit, df, f"div_binary ~ {SRC}"))[["term", "OR"]] \
        .rename(columns={"OR": "OR_source_only"})
    for size in SIZE_TERMS:
        w = cond_table(cond_fit(ConditionalLogit, df, f"div_binary ~ {size} + {SRC}"))
        med = med.merge(w[["term", "OR"]].rename(columns={"OR": f"OR_+{size}"}), on="term")
    return med


def diversity_model(df: pd.DataFrame, inf_div: int, out_dir: str) -> None:
    redp = cond_fit(ConditionalPoisson, df, f"div_diversity ~ log_loc_added + {SRC}")
    fullp = cond_fit(ConditionalPoisson, df, f"div_diversity ~ log_loc_added * {SRC}")
    chi2, dfree, p = lrt(fullp, redp)
    t2 = cond_table(redp, ratio="rate_ratio")
    fe = fit_capture(lambda: smf.glm("div_diversity ~ log_loc_added + C(source) + C(cve_id)",
                                     df, family=sm.families.Poisson()).fit())[0]
    disp = fe.pearson_chi2 / fe.df_resid
    print("\nB2 div_diversity ~ log_loc_added + source | conditional Poisson on bug (rate ratios):")
    print(t2.round(4).to_string(index=False))
    print(f"  interaction LRT: chi2={chi2:.3f}, df={dfree}, p={p:.4g}")
    print(f"  NOTE: statsmodels ConditionalPoisson drops constant-count strata (uses {inf_div}/79 bugs), "
          f"including positive-constant ones that DO carry count information -- so this RR is a within-"
          f"varying-strata estimate. The VB Poisson cross-check (all 79) and R glmmTMB are the all-data "
          f"count models; they should be the reported estimate.")
    print(f"  dispersion: within-bug Pearson chi2/df (bug fixed-effects Poisson) = {disp:.3f} (<1 => no "
          f"overdispersion). NB only models OVERdispersion, so NB is not warranted; Poisson is "
          f"appropriate (SEs conservative under underdispersion). [marginal var/mean would be misleading "
          f"-- it conflates between-bug and within-bug variance.]")
    t2.to_csv(os.path.join(out_dir, "B2_diversity.csv"), index=False)


def vb_crosscheck(df: pd.DataFrame, out_dir: str) -> None:
    rows = []
    for size in SIZE_TERMS:
        r, warns = fit_capture(lambda s=size: binom_vb(f"div_binary ~ {s} + {SRC}", df))
        ratio, ci = vb_size_effect(r, size)
        rows.append(dict(outcome="div_binary", model=size, kind="OR", vb_size=ratio, vb_ci=ci,
                         warnings="; ".join(warns) if warns else "none"))
    rp, warns = fit_capture(lambda: PoissonBayesMixedGLM.from_formula(
        f"div_diversity ~ log_loc_added + {SRC}", {"bug": "0 + C(cve_id)"}, df).fit_vb())
    ratio, ci = vb_size_effect(rp, "log_loc_added")
    rows.append(dict(outcome="div_diversity", model="log_loc_added", kind="rate_ratio",
                     vb_size=ratio, vb_ci=ci, warnings="; ".join(warns) if warns else "none"))
    cc = pd.DataFrame(rows)
    print("\nB — secondary VB random-intercept GLMM cross-check (reduced/common-slope; uses ALL 79 bugs; "
          "should track the conditional models, and is the all-data count estimate for diversity):")
    print(cc.to_string(index=False))
    cc.to_csv(os.path.join(out_dir, "B_vb_crosscheck.csv"), index=False)


def headline_figure(df: pd.DataFrame, out_dir: str) -> None:
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception:                              # noqa: BLE001
        return
    full = binom_vb(f"div_binary ~ log_loc_added * {SRC}", df)
    names = full.model.exog_names
    mean = dict(zip(names, np.asarray(full.fe_mean)))
    sd = dict(zip(names, np.asarray(full.fe_sd)))
    grid = np.linspace(0, df["log_loc_added"].max(), 60)

    def draws(term, k):
        return RNG.normal(mean.get(term, 0.0), sd.get(term, 0.0), k) if term in mean else np.zeros(k)

    k = 1000
    fig, ax = plt.subplots(figsize=(8, 5))
    for source in SOURCES:
        s_term = next((name for name in names if name.endswith(f"[T.{source}]") and ":" not in name), "")
        i_term = next((name for name in names if name.endswith(f"[T.{source}]") and ":" in name), "")
        b0, bsz = draws("Intercept", k), draws("log_loc_added", k)
        bs, bi = draws(s_term, k), draws(i_term, k)
        lp = b0[:, None] + bsz[:, None] * grid + bs[:, None] + bi[:, None] * grid
        prob = 1 / (1 + np.exp(-lp))
        ax.plot(grid, prob.mean(0), label=source)
        ax.fill_between(grid, np.percentile(prob, 2.5, 0), np.percentile(prob, 97.5, 0), alpha=0.15)
    ax.set_xlabel("log(1 + loc_added)")
    ax.set_ylabel("predicted P(divergence)")
    ax.set_title("RQ3.1 B — predicted divergence probability vs patch size (VB GLMM; 95% ribbons)")
    ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(os.path.join(out_dir, "B_predicted_prob.png"), dpi=150)
    print("\nB — headline figure -> rq31_out/B_predicted_prob.png")


def analysis_b(df: pd.DataFrame, out_dir: str = OUT) -> None:
    print("\n=== Analysis B — confirmatory per-bug models (n=474; 79 bug strata) ===")
    print("Primary: conditional logistic / conditional Poisson stratified by bug (frequentist, "
          "exact-conditional analog of the spec's (1|bug) GLMM; gives REAL interaction LRTs). "
          "Secondary: VB random-intercept GLMM cross-check. Paper-grade R: analyze_rq31_B.R.")

    inf_bin = int((df.groupby("cve_id")["div_binary"].nunique() > 1).sum())
    inf_div = int((df.groupby("cve_id")["div_diversity"].nunique() > 1).sum())
    print(f"Effective strata (conditional models use discordant bugs only, like McNemar): "
          f"div_binary {inf_bin}/79 bugs, div_diversity {inf_div}/79 bugs. Concordant bugs carry "
          f"no within-bug information and are conditioned out; the (1|bug) GLMM (R script / VB "
          f"cross-check) instead uses all 79 under a Gaussian random-intercept assumption.")

    binary_models(df, out_dir)

    med = mediation_table(df)
    print("\nB1 source-effect attenuation when adjusting for size (NOT formal mediation — logistic ORs "
          "are non-collapsible): source ORs source-only vs + each size metric (shrinkage toward 1 "
          "suggests size accounts for much of the source gap):")
    print(med.round(3).to_string(index=False))
    med.to_csv(os.path.join(out_dir, "B1_mediation.csv"), index=False)

    diversity_model(df, inf_div, out_dir)
    vb_crosscheck(df, out_dir)
    headline_figure(df, out_dir)
