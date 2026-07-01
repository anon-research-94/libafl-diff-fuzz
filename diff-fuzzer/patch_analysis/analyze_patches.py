import itertools
import json
import numpy as np
import matplotlib.pyplot as plt
import os
import pandas as pd
import seaborn as sns
import statistics
import unidiff
from collections import defaultdict
from datasets import load_dataset
from scipy import stats
from statsmodels.stats.multitest import multipletests


def get_local_patch(instance_id: str, fname: str="model_patch.diff", config_dir: str="../configs", suppress: bool=False) -> str | None:
    """
    For SEC-bench instance `instance_id`, check local config dir for specified patch file.

    In instance config subdir, check for patch file with name `fname` and if present, load and return contents.
    If the file or instance config subdir does not exist, return None.
    Assume config subdir is in location `{config_dir}/{project_name}/{instance_nickname}`, so check for file `{config_dir}/{project_name}/{instance_nickname}/{fname}`
    """

    project_name, id_num = instance_id.split(".cve")
    id_nickname = project_name + id_num
    config_subdir = os.path.join(config_dir, project_name, id_nickname)

    if not os.path.isdir(config_subdir):
        if not suppress: print(f"get_local_patch: {config_subdir} is not a directory.")
        return None
    
    patch_f = os.path.join(config_subdir, fname)
    if not os.path.isfile(patch_f):
        if not suppress: print(f"get_local_patch: {patch_f} is not a local file.")
        return None
    with open(patch_f, "r") as f:
        patch_txt = f.read()
        return patch_txt

    return None


def compare_patches(patch1: str, patch2: str) -> bool:
    """compare two patches and return bool indicating if they are equivalent (ignoring comments and purely syntactic differences)"""

    norm_patches = []
    for patch in [patch1, patch2]:
        lines = patch.replace("\r\n", "\n").splitlines()
        lines = [ln.rstrip() for ln in lines]
        lines = [ln for ln in lines if not re.match(r'^index [0-9a-f]+\.\.[0-9a-f]+', ln)]
        while lines and not lines[0]:
            lines.pop(0)
        while lines and not lines[-1]:
            lines.pop()
        norm_patches.append("\n".join(lines))

    return norm_patches[0] == norm_patches[1]


def analyze_patch(patch: unidiff.PatchSet, data_d: dict) -> None:
    """Analyze a single patch and update the `full_data` dictionary with appropriate statistics"""

    updated_patch = unidiff.PatchSet("")
    for p_file in patch:
        new_file = unidiff.PatchedFile(source=f"a/{p_file.path}", target=f"b/{p_file.path}")
        for p_hunk in p_file:
            # process each hunk
            new_hunk = unidiff.Hunk()  # collect context lines and non-comment/non-whitespace patch lines
            for p_line in p_hunk:
                if p_line.is_context:
                    new_hunk.append(p_line)
                elif not(p_line.value.strip().startswith("/*") or p_line.value.strip().startswith("* ") or p_line.value.strip().startswith("//") or p_line.value.strip() == ""):
                        new_hunk.append(p_line)
            # check if edits are just changing whitespace
            if new_hunk.added or new_hunk.removed:
                removed_lines = [(l.value.strip(), l.source_line_no) for l in new_hunk.source_lines() if l.is_removed]
                added_lines = [(l.value.strip(), l.target_line_no) for l in new_hunk.target_lines() if l.is_added]
                if not removed_lines == added_lines:
                    new_file.append(new_hunk)
                
        if new_file.added or new_file.removed:
            updated_patch.append(new_file)

    data_d["files"].append(len(updated_patch))
    data_d["hunks"].append(sum([len(f) for f in updated_patch]))
    data_d["added"].append(updated_patch.added)
    data_d["removed"].append(updated_patch.removed)

    # if len(updated_patch) == 0:
    #     print(f"\n\nOriginal Patch:\n{patch}\n\nNormalized Patch:\n{updated_patch}\n")
    #     input("\nPress enter to continue > ")

    # print("Normalized Patch:")
    # print(updated_patch)

    return updated_patch


def test_analyze_patch():
    """Simple WIP testing for analyze_patch function"""

    # patch_f = "configs/mruby/mruby-2018-10199/dev_patch.diff"
    # patch_f = "configs/exiv2/exiv2-2017-14859/agenticrepair_gpt-5-mini.diff"
    # patch_f = "configs/exiv2/exiv2-2017-14859/dev_patch.diff"
    patch_f = "test_patch.diff"
    with open(patch_f, "r") as f:
        patch_txt = f.read()
    patchset = unidiff.PatchSet(patch_txt)
    analyze_patch(patchset, defaultdict(list))


def analyze_patches(patches: list[str]) -> dict:
    """Analyze sizes of patches given a list of patches."""
    
    assert len(patches) > 0, f"ERROR: analyze_patches: argument `patches` should be non-empty list, got length 0."
    full_data = defaultdict(list)
    for patch in patches:
        if not isinstance(patch, str):
            patchset = unidiff.PatchSet(patch, encoding=patch.headers.get_charsets()[0])
        else:
            patchset = unidiff.PatchSet(patch)
        analyze_patch(patchset, full_data)

    print(f"\naverage number of edited files:\t\t{round(statistics.mean(full_data['files']), 1)}")
    print(f"average number of hunks:\t\t{round(statistics.mean(full_data['hunks']), 1)}")
    print(f"average number of lines added:\t\t{round(statistics.mean(full_data['added']), 1)}")
    print(f"average number of lines removed:\t{round(statistics.mean(full_data['removed']), 1)}")

    print(f"\nmedian number of edited files:\t\t{round(statistics.median(full_data['files']))}")
    print(f"median number of hunks:\t\t\t{round(statistics.median(full_data['hunks']))}")
    print(f"median number of lines added:\t\t{round(statistics.median(full_data['added']))}")
    print(f"median number of lines removed:\t\t{round(statistics.median(full_data['removed']))}")

    return full_data


def analyze_all_patches(include_median: bool=False, full_dataset: bool=False, include_failed: bool=True, use_reported: bool=False, output_path: str|None=None, fig_output_path: str|None=None) -> None:
    """Analyze sizes of pathces for different sets of patches"""

    if full_dataset:
        with open("instance_subsets/instance_subsets.json") as f:
            instance_subsets = json.load(f)
        ids = instance_subsets["developer_validated"]
    else:
        with open("instance_subsets/fuzz_ids.txt") as f:
            ids = f.read().splitlines()
    print(f"\nINFO: analyze_all_patches: number CVEs to process N={len(ids)}")

    # get agent results (failed patches)
    ar_52_failed = get_agent_report("agenticrepair_gpt-5.2", verbose=False) if use_reported else get_agent_results("agenticrepair_gpt-5.2", verbose=False)
    ar_5mini_failed = get_agent_report("agenticrepair_gpt-5-mini", verbose=False) if use_reported else get_agent_results("agenticrepair_gpt-5-mini", verbose=False)
    smola_52_failed = get_agent_report("smola_gpt-5.2", verbose=False) if use_reported else get_agent_results("smola_gpt-5.2", verbose=False)
    smola_5mini_failed = get_agent_report("smola_gpt-5-mini", verbose=False) if use_reported else get_agent_results("smola_gpt-5-mini", verbose=False)
    if not full_dataset and use_reported:
        ids = [x for x in ids if x not in ar_52_failed+ar_5mini_failed+smola_52_failed+smola_5mini_failed]

    # developer patches (validated)
    #   example use of dataset maps: instance = dataset[id_map[instance_id]]
    devbench_ds = load_dataset("SongTonyLi/CVE_NVD", split="train")
    devbench_map = {id_val: i for i, id_val in enumerate(devbench_ds["instance_id"])}
    devbench_patches = [devbench_ds[v]["developers_patch"] for k, v in devbench_map.items() if k in ids]
    print("\ndeveloper patch counts:")
    dev_counts = analyze_patches(devbench_patches)

    # SEC-bench patches
    secbench_ds = load_dataset("SEC-bench/SEC-bench", split="eval")
    secbench_map =  {id_val: i for i, id_val in enumerate(secbench_ds["instance_id"])}
    secbench_patches = [secbench_ds[v]["patch"] for k, v in secbench_map.items() if k in ids]
    print("\n\nSEC-bench patch counts:")
    secb_counts = analyze_patches(secbench_patches)

    # collect patch info per instance
    agenticrepair_52_res, agenticrepair_5mini_res = [], []
    agenticrepair_52_fail_res, agenticrepair_5mini_fail_res = [], []
    smola_52_res, smola_52_fail_res = [], []
    smola_5mini_res, smola_5mini_fail_res = [], []
    for instance_id in ids:
        # agenticrepair + gpt-5.2 patch
        patch_52 = get_local_patch(instance_id, "agenticrepair_gpt-5.2.diff", suppress=True)
        if patch_52:
            if instance_id not in ar_52_failed:
                agenticrepair_52_res.append(patch_52)
            else:
                agenticrepair_52_fail_res.append(patch_52)

        # agenticrepair + gpt-5-mini patch
        patch_5mini = get_local_patch(instance_id, "agenticrepair_gpt-5-mini.diff", suppress=True)
        if patch_5mini:
            if instance_id not in ar_5mini_failed:
                agenticrepair_5mini_res.append(patch_5mini)
            else:
                agenticrepair_5mini_fail_res.append(patch_5mini)

        # smola + gpt-5.2 patch
        patch_smola_52 = get_local_patch(instance_id, "smola_gpt-5.2.diff", suppress=True)
        if patch_smola_52:
            if instance_id not in smola_52_failed:
                smola_52_res.append(patch_smola_52)
            else:
                smola_52_fail_res.append(patch_smola_52)

        # smola + gpt-5-mini patch
        patch_smola_5mini = get_local_patch(instance_id, "smola_gpt-5-mini.diff", suppress=True)
        if patch_smola_5mini:
            if instance_id not in smola_5mini_failed:
                smola_5mini_res.append(patch_smola_5mini)
            else:
                smola_5mini_fail_res.append(patch_smola_5mini)

    assert len(smola_5mini_res) > 0, f"ERROR: analyze_all_patches: expected at least one smola_5mini patch, found 0"
    assert len(smola_52_res) > 0, f"ERROR: analyze_all_patches: expected at least one smola_52 patch, found 0"
    assert len(agenticrepair_5mini_res) > 0, f"ERROR: analyze_all_patches: expected at least one agenticrepair_5mini patch, found 0"
    assert len(agenticrepair_52_res) > 0, f"ERROR: analyze_all_patches: expected at least one agenticrepair_52 patch, found 0"

    print("\n\nAgenticRepair_gpt-5.2 patch counts (successful patches only):")
    agenticrepair_52_counts = analyze_patches(agenticrepair_52_res)
    print("\n\nAgenticRepair_gpt-5-mini patch counts (successful patches only):")
    agenticrepair_5mini_counts = analyze_patches(agenticrepair_5mini_res)
    print("\nsmola_gpt-5.2 patch counts (successful patches only):")
    smola_52_counts = analyze_patches(smola_52_res)
    print("\nsmola_gpt-5-mini patch counts (successful patches only):")
    smola_5mini_counts = analyze_patches(smola_5mini_res)

    if full_dataset:
        print("\nAgenticRepair_gpt-5.2 patch counts (failed patches only):")
        agenticrepair_52_fail_counts = analyze_patches(agenticrepair_52_fail_res)
        print("\nAgenticRepair_gpt-5-mini patch counts (failed patches only):")
        agenticrepair_5mini_fail_counts = analyze_patches(agenticrepair_5mini_fail_res)
        print("\nsmola_gpt-5.2 patch counts (failed patches only):")
        smola_52_fail_counts = analyze_patches(smola_52_fail_res)
        print("\nsmola_gpt-5-mini patch counts (failed patches only):")
        smola_5mini_fail_counts = analyze_patches(smola_5mini_fail_res)

    # visualize data
    datasets = {
        f"Developer (N={len(devbench_patches)})": dev_counts,
        f"SEC-bench (N={len(secbench_patches)})": secb_counts,
    }
    if include_failed:
        datasets[f"AR + GPT-5.2 (N={len(agenticrepair_52_res)})"] = agenticrepair_52_counts
        datasets[f"AR + GPT-5.2 fail (N={len(agenticrepair_52_fail_res)})"] = agenticrepair_52_fail_counts
        datasets[f"AR + GPT-5-mini (N={len(agenticrepair_5mini_res)})"] = agenticrepair_5mini_counts
        datasets[f"AR + GPT-5-mini fail (N={len(agenticrepair_5mini_fail_res)})"] = agenticrepair_5mini_fail_counts
        datasets[f"smola + GPT-5.2 (N={len(smola_52_res)})"] = smola_52_counts
        datasets[f"smola + GPT-5.2 fail (N={len(smola_52_fail_res)})"] = smola_52_fail_counts
        datasets[f"smola + GPT-5-mini (N={len(smola_5mini_res)})"] = smola_5mini_counts
        datasets[f"smola + GPT-5-mini fail (N={len(smola_5mini_fail_res)})"] = smola_5mini_fail_counts
    else:
        datasets[f"AR + GPT-5.2 (N={len(agenticrepair_52_res)})"] = agenticrepair_52_counts
        datasets[f"AR + GPT-5-mini (N={len(agenticrepair_5mini_res)})"] = agenticrepair_5mini_counts
        datasets[f"smola + GPT-5.2 (N={len(smola_52_res)})"] = smola_52_counts
        datasets[f"smola + GPT-5-mini (N={len(smola_5mini_res)})"] = smola_5mini_counts

    stats_to_plot = [
        ("files",   "# Edited Files per Patch"),
        ("hunks",   "# Hunks per Patch"),
        ("added",   "# Lines Added per Patch"),
        ("removed", "# Lines Removed per Patch"),
    ]
    rows = []
    for dataset_name, counts in datasets.items():
        for stat_key, _ in stats_to_plot:
            for value in counts[stat_key]:
                rows.append({"dataset": dataset_name, "stat": stat_key, "value": value})
    df = pd.DataFrame(rows)
    all_results = report_all_metrics(df, stats_to_plot, correction="holm")
    export_all_latex_tables(all_results, stats_to_plot, output_path=output_path)

    sns.set_theme(style="whitegrid")
    plt.rcParams.update({"font.family": "serif",                # Times New Roman for paper figures
                         "font.serif": ["Times New Roman", "Times", "DejaVu Serif"]})
    fig, axes = plt.subplots(2, 2, figsize=(13, 11.5))
    palette = sns.color_palette("Set2", n_colors=len(datasets))

    for ax, (stat_key, stat_label) in zip(axes.flat, stats_to_plot):
        subset = df[df["stat"] == stat_key]
        sns.boxplot(
            data=subset,
            x="dataset",
            y="value",
            hue="dataset",
            palette=palette,
            linewidth=1.5,
            fliersize=3,
            legend=False,
            ax=ax,
        )
        ax.set_title(stat_label, fontsize=33, fontname='serif')
        ax.set_xlabel("")
        ax.set_ylabel("")
        ax.set_xticks([])
        ax.tick_params(axis="y", labelsize=26, labelfontfamily='serif')
        # ax.xticks(fontsize=16, fontname='serif')

        if stat_key == "files":
            ax.set_ylim(0, 4)
        elif stat_key == "hunks":
            ax.set_ylim(0, 10)
        elif stat_key == "added":
            ax.set_ylim(0, 80)
        elif stat_key == "removed":
            ax.set_ylim(0, 25)

        # annotate plots with median values
        if include_median:
            for i, dataset_name in enumerate(datasets.keys()):
                values = datasets[dataset_name][stat_key]
                med_val = statistics.median(values)
                ax.text(
                    i, max(values) * 1.15, f"med={int(med_val)}",
                    ha="center", va="bottom", fontsize=16, fontname='serif',
                    bbox=dict(boxstyle="round,pad=0.2", facecolor="white",
                            edgecolor="gray", alpha=0.8),
            )

    handles = [
        plt.matplotlib.patches.Patch(facecolor=color, edgecolor="black", label=name)
        for name, color in zip(datasets.keys(), palette)
    ]
    fig.legend(
        handles=handles,
        loc="lower center",
        ncol=2,
        bbox_to_anchor=(0.5, 0.02),
        frameon=False,
        # fontsize=26,
        prop={'family': 'serif', 'size': 29}
    )

    fig.tight_layout(rect=[0, 0.22, 1, 1], w_pad=5)  # bottom room for legend; w_pad spaces columns so y-ticks don't overlap
    if fig_output_path:
        plt.savefig(os.path.splitext(fig_output_path)[0] + ".pdf")   # vector PDF output
    plt.show()


def cliffs_delta(x: list[int], y: list[int]) -> tuple[list[int], str]:
    """Cliff's delta effect size for two independent samples. Returns delta in [-1, 1] and a magnitude label."""
    x, y = np.asarray(x), np.asarray(y)
    nx, ny = len(x), len(y)
    # Efficient O((nx+ny) log(nx+ny)) computation via ranks
    combined = np.concatenate([x, y])
    ranks = stats.rankdata(combined)
    rank_x_sum = ranks[:nx].sum()
    # U statistic (same as Mann-Whitney)
    u = rank_x_sum - nx * (nx + 1) / 2
    delta = (2 * u) / (nx * ny) - 1

    a = abs(delta)
    if a < 0.147:
        mag = "negligible"
    elif a < 0.33:
        mag = "small"
    elif a < 0.474:
        mag = "medium"
    else:
        mag = "large"
    return delta, mag


def pairwise_stats(df: pd.DataFrame, stat_key: str, correction: str="holm") -> dict:
    """
    Run pairwise t-test, Mann-Whitney U, and Cliff's delta for one metric.
    
    Args:
        df: long-format dataframe with columns 'dataset', 'stat', 'value'
        stat_key: one of 'files', 'hunks', 'added', 'removed'
        correction: multiple-comparison method passed to statsmodels
                    ('holm', 'bonferroni', 'fdr_bh', etc.)
    """
    subset = df[df["stat"] == stat_key]
    datasets = subset["dataset"].unique()
    groups = {d: subset.loc[subset["dataset"] == d, "value"].values for d in datasets}

    rows = []
    for a, b in itertools.combinations(datasets, 2):
        xa, xb = groups[a], groups[b]
        # Welch's t-test (does not assume equal variance — safer default)
        t_stat, t_p = stats.ttest_ind(xa, xb, equal_var=False)
        # Mann-Whitney U (two-sided)
        u_stat, u_p = stats.mannwhitneyu(xa, xb, alternative="two-sided")
        delta, mag = cliffs_delta(xa, xb)
        rows.append({
            "group_a": a, "group_b": b,
            "median_a": np.median(xa), "median_b": np.median(xb),
            "t_stat": t_stat, "t_p_raw": t_p,
            "u_stat": u_stat, "u_p_raw": u_p,
            "cliffs_delta": delta, "magnitude": mag,
        })

    results = pd.DataFrame(rows)
    # Apply multiple-comparison correction within this metric
    results["t_p_adj"] = multipletests(results["t_p_raw"], method=correction)[1]
    results["u_p_adj"] = multipletests(results["u_p_raw"], method=correction)[1]
    return results


def format_p(p: float) -> str:
    """Format p-values for display: scientific notation for very small, else 3 decimals."""
    if p < 0.001:
        return f"{p:.2e}"
    return f"{p:.3f}"


def significance_marker(p: float) -> str:
    """Standard significance stars."""
    if p < 0.001:
        return "***"
    elif p < 0.01:
        return "**"
    elif p < 0.05:
        return "*"
    return "ns"


def format_results_table(results: pd.DataFrame, alpha: float=0.05, sig_only: bool=False) -> str:
    """Pretty-print pairwise results for one metric.
    
    Args:
        results: dataframe returned by pairwise_stats()
        alpha: significance threshold (default 0.05)
        sig_only: if True, show only rows where Mann-Whitney is significant
    """
    df = results.copy()
    if sig_only:
        df = df[df["u_p_adj"] < alpha]
        if df.empty:
            return "(no significant differences)"

    display = pd.DataFrame({
        "Comparison": df["group_a"].str.split(" \\(").str[0]
                      + "  vs  "
                      + df["group_b"].str.split(" \\(").str[0],
        "Median A": df["median_a"].round(1),
        "Median B": df["median_b"].round(1),
        "t p-adj": df["t_p_adj"].apply(format_p) + " " + df["t_p_adj"].apply(significance_marker),
        "MWU p-adj": df["u_p_adj"].apply(format_p) + " " + df["u_p_adj"].apply(significance_marker),
        "Cliff's δ": df["cliffs_delta"].round(3),
        "Magnitude": df["magnitude"],
    })
    return display.to_string(index=False)


def interpret_comparison(row: dict, alpha: float=0.05) -> str:
    """Generate a one-sentence interpretation of a single pairwise comparison."""
    a = row["group_a"].split(" (")[0]
    b = row["group_b"].split(" (")[0]
    sig_t = row["t_p_adj"] < alpha
    sig_u = row["u_p_adj"] < alpha
    delta = row["cliffs_delta"]
    mag = row["magnitude"]

    # Direction: positive delta means group A tends to be larger than group B
    if delta > 0:
        direction = f"{a} > {b}"
    else:
        direction = f"{a} < {b}"

    if sig_u and mag != "negligible":
        return (f"{a} vs {b}: significant difference "
                f"(MWU p={format_p(row['u_p_adj'])}, "
                f"Cliff's δ={delta:.3f}, {mag}). {direction}.")
    elif sig_u and mag == "negligible":
        return (f"{a} vs {b}: statistically significant but negligible effect "
                f"(p={format_p(row['u_p_adj'])}, δ={delta:.3f}). "
                f"Likely driven by sample size, not practical importance.")
    elif not sig_u and mag in ("medium", "large"):
        return (f"{a} vs {b}: non-significant but {mag} effect "
                f"(p={format_p(row['u_p_adj'])}, δ={delta:.3f}). "
                f"Possible under-powered comparison; worth flagging.")
    else:
        return f"{a} vs {b}: no meaningful difference (p={format_p(row['u_p_adj'])}, δ={delta:.3f})."


def report_all_metrics(df: pd.DataFrame, stats_to_plot: dict, correction: str="holm", alpha: float=0.05) -> dict:
    """Full statistical report across all metrics with interpretation."""
    all_results = {}
    for stat_key, stat_label in stats_to_plot:
        print(f"\n{'=' * 70}")
        print(f"  {stat_label}")
        print(f"{'=' * 70}")
        results = pairwise_stats(df, stat_key, correction=correction)
        all_results[stat_key] = results

        print("\nResults table:")
        print(format_results_table(results, alpha=alpha))

        # print("\nInterpretation:")
        # for _, row in results.iterrows():
        #     print("  • " + interpret_comparison(row, alpha=alpha))

    return all_results


def results_to_latex(results: pd.DataFrame, metric_label: str, caption: str|None=None, label: str|None=None, alpha: float=0.05) -> str:
    """Export pairwise results for one metric as a LaTeX table.
    
    Args:
        results: pd.DataFrame: dataframe returned by pairwise_stats()
        metric_label: str: human-readable metric name (e.g., "Lines Added per Patch")
        caption: str|None: table caption; auto-generated if None
        label: str|None: LaTeX label for \\ref; auto-generated if None
        alpha: float: significance threshold for bolding
    """
    if caption is None:
        caption = f"Pairwise statistical comparisons for {metric_label}."
        caption += """ $\\tilde{x}_A$ and $\\tilde{x}_B$ are the means of Group A and B, respectively.
$t$-test~$p_{\text{adj}}$ is the p-value from Welch's pairwise t-test comparing the means of Group A and Group B, after Holm correction for multiple comparisons. 
MWU~$p_{\\text{adj}}$ is the p-value from the Mann-Whitney U test (independent-samples Wilcoxon test), also Holm-corrected. Bold values are statistically significant.
Cliff's~$\delta$ is the effect size ranging from -1 to 1 and corresponding label according to commonly used thresholds."""
    
    if label is None:
        # Make a safe label from the metric
        safe = metric_label.lower().replace(" ", "_").replace("#", "num")
        label = f"tab:stats_{safe}"

    def fmt_p(p):
        """Format p-value for LaTeX, bolding if significant."""
        if p < 0.001:
            s = f"$<$0.001"
        else:
            s = f"{p:.3f}"
        if p < alpha:
            s = f"\\textbf{{{s}}}"
        return s

    def fmt_delta(d, mag):
        """Format Cliff's delta with magnitude."""
        return f"({mag}) {d:+.3f}"

    def clean_name(name):
        """Strip N=... suffix and escape LaTeX special chars."""
        base = name.split(" (")[0]
        return base.replace("AgenticRepair", "AR").replace("success", "pass").replace("failed", "fail").replace("_", "\\_").replace("&", "\\&").replace("%", "\\%")

    # Build the table body
    lines = []
    lines.append("\\begin{table}[ht]")
    lines.append("\\centering")
    lines.append("\\small")
    lines.append("\\begin{tabular}{llrrrrr}")
    lines.append("\\toprule")
    lines.append("Group A & Group B & $\\tilde{x}_A$ & $\\tilde{x}_B$ & "
                 "$t$-test $p_{\\text{adj}}$ & MWU $p_{\\text{adj}}$ & "
                 "Cliff's $\\delta$ \\\\")
    lines.append("\\midrule")

    for _, row in results.iterrows():
        a = clean_name(row["group_a"])
        b = clean_name(row["group_b"])
        line = (f"{a} & {b} & "
                f"{row['median_a']:.1f} & {row['median_b']:.1f} & "
                f"{fmt_p(row['t_p_adj'])} & {fmt_p(row['u_p_adj'])} & "
                f"{fmt_delta(row['cliffs_delta'], row['magnitude'])} \\\\")
        lines.append(line)

    lines.append("\\bottomrule")
    lines.append("\\end{tabular}")
    lines.append(f"\\caption{{{caption}}}")
    lines.append(f"\\label{{{label}}}")
    lines.append("\\end{table}")

    return "\n".join(lines)


def export_all_latex_tables(all_results: dict, stats_to_plot: dict, output_path: str|None=None) -> str:
    """Export LaTeX tables for all metrics.
    
    Args:
        all_results: dict returned by report_all_metrics()
        stats_to_plot: same list passed to report_all_metrics
        output_path: if provided, write to this file; otherwise return as string
    """
    tables = []
    # Preamble note for the reader of the .tex file
    tables.append("% Requires \\usepackage{booktabs} in your preamble.")
    tables.append("% Bold values indicate p < alpha (default 0.05) after Holm correction.\n")

    for stat_key, stat_label in stats_to_plot:
        results = all_results[stat_key]
        tex = results_to_latex(results, stat_label)
        tables.append(tex)
        tables.append("")  # blank line between tables

    output = "\n".join(tables)
    if output_path:
        with open(output_path, "w") as f:
            f.write(output)
        print(f"LaTeX tables written to {output_path}")
    return output


def get_agent_results(agent: str="agenticrepair_gpt-5.2", verbose: bool=True) -> list[str]:
    """Return failed instances of agent"""

    local_res_f = f"patch_analysis/validation/{agent}_05_20.json"
    with open(local_res_f) as f:
        local_res = json.load(f)
    
    fail_ids = []
    fail_count, pass_count = 0, 0
    for k, v in local_res.items():
        if v["validate_patch"] == "fail":
            fail_ids.append(k)
            fail_count += 1
        else:
            pass_count += 1

    if verbose:
        print(f"\nAgent {agent} (local) results:\n * {pass_count} passed\n * {fail_count} failed")
    return fail_ids


def get_agent_report(agent: str="agenticrepair_gpt-5.2", verbose: bool=True) -> list[str]:
    """Return SEC-bench leaderboard-reported results of agent patches, specifically list of failed instances"""
    
    secbench_res_f = f"../../experiments/evaluation/Patch/{agent}/report.jsonl"
    with open(secbench_res_f) as f:
        res_lines = f.readlines()
    
    fail_ids = []
    pass_count, fail_count = 0, 0
    for line in res_lines:
        instance_res = json.loads(line)
        if not instance_res["success"]:
            fail_ids.append(instance_res["instance_id"])
            fail_count += 1
        else:
            pass_count += 1

    if verbose:
        print(f"\nAgent {agent} (leaderboard) results:\n * {pass_count} passed\n * {fail_count} failed")
    return fail_ids


if __name__ == "__main__":
    analyze_all_patches(
        full_dataset=True, include_failed=False,
        output_path="patch_analysis/out/table_full_06-15.tex",
        fig_output_path="patch_analysis/out/patchstats_box_full_06-15"
    )
    analyze_all_patches(
        full_dataset=True, include_failed=False, use_reported=True,
        output_path="patch_analysis/out/table_full_reported_06-15.tex",
        fig_output_path="patch_analysis/out/patchstats_box_full_reported_06-15"
    )
    analyze_all_patches(
        full_dataset=False, include_failed=False,
        output_path="patch_analysis/out/table_subset_06-15.tex",
        fig_output_path="patch_analysis/out/patchstats_box_subset_06-15"
    )
    analyze_all_patches(
        full_dataset=False, include_failed=False, use_reported=True,
        output_path="patch_analysis/out/table_subset_reported_06-15.tex",
        fig_output_path="patch_analysis/out/patchstats_box_subset_reported_06-15"
    )
