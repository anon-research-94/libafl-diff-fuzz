import argparse
import csv
import json
import os
import sys
from collections import defaultdict
from pathlib import Path

ALL_DIV_IDS         = ["v1_signal_killed", "cond1_v2_crash", "cond3_exit_code", "cond4_output_diff", "cond2_both_crash"]
ALL_DIV_IDS_PLUS    = ["all_zero", "v1_signal_killed", "cond1_v2_crash", "cond3_exit_code", "cond4_output_diff_file", "cond4_output_diff_stdout", "cond2_both_crash"]
ALL_CONFIG_VARIANTS = [
        "vuln_vs_dev", "vuln_vs_secbench", "dev_vs_secbench", 
        "vuln_vs_agentic-5-mini", "dev_vs_agentic-5-mini", "vuln_vs_agentic-5.2", "dev_vs_agentic-5.2", 
        "vuln_vs_smola-5-mini", "dev_vs_smola-5-mini", "vuln_vs_smola-5.2", "dev_vs_smola-5.2"
    ]

def sort_by_instance(results):
    """Return results summary sorted by CVE; group variants of same instance together"""

    res_sorted = defaultdict(dict)
    
    for record in results["records"]:
        instance_id = f"{record['project']}.{record['cve'].lower()}"
        variant_id = record['variant']
        res_sorted[instance_id][variant_id] = record

    return res_sorted


def agent_results(agent: str="") -> list[str]:
    """Return list of CVEs where agent (or dev, default) patches are validated as correct, i.e., PoC-resolving"""

    pass_ids = []

    val_f = "patch_analysis/validation/dev_validation_04_21.json"
    if "agenticrepair_gpt-5.2" in agent or "agentic-5.2" in agent:
        val_f = "patch_analysis/validation/agenticrepair_gpt-5.2_05_20.json"
    elif "agenticrepair_gpt-5-mini" in agent or "agentic-5-mini" in agent:
        val_f = "patch_analysis/validation/agenticrepair_gpt-5-mini_05_20.json"
    elif "smola_gpt-5.2" in agent or "smola-5.2" in agent:
        val_f = "patch_analysis/validation/smola_gpt-5.2_05_20.json"
    elif "smola_gpt-5-mini" in agent or "smola-5-mini" in agent:
        val_f = "patch_analysis/validation/smola_gpt-5-mini_05_20.json"

    with open(val_f) as f:
        val_res = json.load(f)
    for cve_id, val in val_res.items():
        result = val.get("verdict")
        if not result:
            result = val.get("validate_patch")
        if result in ["PASS", "success"]:
            pass_ids.append(cve_id)

    return pass_ids


def div_cond_rename(div_id):
    """Rename divergence conditions"""

    if div_id == "cond1_v2_crash":
        return "V2CrashOnly"
    if div_id == "cond2_both_crash":
        return "BothCrash"
    if div_id == "v1_signal_killed":
        return "V1CrashOnly"
    if div_id == "cond3_exit_code":
        return "ExitCodesDiffer"
    if div_id == "cond4_output_diff":
        return "OutputsDiffer"
    if div_id == "cond4_output_diff_file":
        return "OutputFilesDiffer"
    if div_id == "cond4_output_diff_stdout":
        return "stdoutDiffer"
    if div_id == "all_zero":
        return "None"


def filter_06_10(cve: str, agent: str="") -> bool:

    with open("instance_subsets/instance_subsets.json") as f:
        instances = json.load(f)
    
    agent_pass = [x for x in agent_results(agent) if x not in instances["no_input_file"]]
    if cve in agent_pass:
        return True

    return False


def common_06_10(cve: str) -> bool:

    with open("instance_subsets/instance_subsets.json") as f:
        instances = json.load(f)
    
    agent_pass = [x for x in agent_results("smola-5-mini") if x not in instances["no_input_file"]]
    agent_pass = [x for x in agent_pass if (x in agent_results("agentic-5-mini") 
                                            and x in agent_results("agentic-5.2") 
                                            and x in agent_results("smola-5.2")
                                            )]
    if cve in agent_pass:
        return True

    return False


def variant_label(variant_id: str) -> str:
    """Convert a variant id like 'vuln_vs_agentic-5.2' into a table row label
    like 'vuln v. AR+5.2'."""
    rename = {
        "dev": "dev",
        "secbench": "secb",
        "agentic-5.2": "AR+5.2",
        "agentic-5-mini": "AR+5-mini",
        "smola-5.2": "smola-5.2",
        "smola-5-mini": "smola-5-mini",
    }
    left, right = variant_id.split("_vs_")
    return f"{left} v. {rename.get(right, right)}"
 
 
def format_latex_cell(count: int, total: int, show_denom: bool = False) -> str:
    """Format one table cell. '--' when the rule was never enabled (total == 0);
    '(count/total) pct%' for the output-diff columns; '(count) pct%' otherwise."""
    if total == 0:
        return "--"
    pct = round(100 * count / total)
    if show_denom:
        return f"({count}/{total}) {pct}\\%"
    return f"({count}) {pct}\\%"
 
 
def print_latex_table(res_by_variant, div_enabled_by_variant, total_by_variant, tex_out):
    """Generate LaTeX table of results saved to file `tex_out`"""

    if os.path.isfile(tex_out):
        print(f"\nERROR: print_latex_table - {tex_out} is already a file that exists. Cannot overwrite.")
        return None
 
    # Column order: div_id, header label, whether to show the denominator
    columns = [
        ("all_zero",                 "None*",            False),
        ("v1_signal_killed",         "V1CrashOnly",      False),
        ("cond1_v2_crash",           "V2CrashOnly",      False),
        ("cond3_exit_code",          "ExitCodesDiffer",  False),
        ("cond4_output_diff_file",   "FileOutputsDiffer", True),
        ("cond4_output_diff_stdout", "stdoutDiffer",      True),
        ("cond2_both_crash",         "BothCrash",        False),
    ]
 
    # Grouped row order: vuln v. X first, then dev v. X (smola rows appended
    # after the AR rows within each group), matching the old table's layout.
    row_groups = [
        [
            "vuln_vs_dev", "vuln_vs_secbench",
            "vuln_vs_agentic-5.2", "vuln_vs_agentic-5-mini",
            "vuln_vs_smola-5.2", "vuln_vs_smola-5-mini",
        ],
        [
            "dev_vs_secbench",
            "dev_vs_agentic-5.2", "dev_vs_agentic-5-mini",
            "dev_vs_smola-5.2", "dev_vs_smola-5-mini",
        ],
    ]
 
    n_cols = 2 + len(columns)  # Config + Instances + divergence columns
 
    lines = []
    lines.append("\\begin{table*}[h!]")
    lines.append("    \\centering")
    lines.append("    \\small")
    lines.append("    \\begin{tabular}{l" + "r" * (n_cols - 1) + "}")
    lines.append("        \\toprule")
    lines.append(
        f"         & & \\multicolumn{{{len(columns)}}}{{c}}"
        "{\\textbf{Instances with Triggered Divergence Type}} \\\\"
    )
    lines.append("        \\multirow{-2}{*}{\\textbf{Config}} ")
    lines.append("        & \\multirow{-2}{*}{\\footnotesize \\textbf{Instances}} ")
    for _, header, _ in columns:
        lines.append(
            f"        & \\multicolumn{{1}}{{c}}{{\\footnotesize \\textbf{{{header}}}}} "
        )
    lines.append("        \\\\ \\midrule[1pt]")
    lines.append("")
    lines.append(
        f"       \\multicolumn{{{n_cols}}}{{c}}"
        "{\\textit{PoC-Resolving Patches}}\\\\ \\midrule[1pt]"
    )
    lines.append("")
 
    for group_idx, group in enumerate(row_groups):
        group_rows = []
        for variant_id in group:
            div_counts = res_by_variant.get(variant_id)
            if not div_counts:
                continue
 
            instances = total_by_variant[variant_id]
            cells = [variant_label(variant_id), str(instances)]
            for div_id, _, show_denom in columns:
                if div_id == "all_zero":
                    total = instances
                else:
                    total = div_enabled_by_variant[variant_id].get(div_id, 0)
                cells.append(
                    format_latex_cell(div_counts.get(div_id, 0), total, show_denom)
                )
            group_rows.append("        " + " & ".join(cells) + " \\\\")
 
        if not group_rows:
            continue
        lines.append("\n        \n".join(group_rows))
        if group_idx < len(row_groups) - 1:
            lines.append(" \\midrule")
        lines.append("")
 
    lines.append("        \\bottomrule")
    lines.append("    \\end{tabular}")
    lines.append("\\end{table*}")
 
    with open(tex_out, "w") as f:
        f.write("\n".join(lines) + "\n")
    print(f"\nINFO: print_latex_table - LaTeX table written to {tex_out}")


def compute_aggregates(results, filter_common: bool=False):
    """Filter records (optionally to the common subset) and tally divergence stats.

    Returns (res_by_variant, div_enabled_by_variant, total_by_variant, kept_records);
    kept_records lists (instance, variant, record) actually counted (dev_secbench_eq
    filler rows flagged record["_filler"]=True)."""

    with open("instance_subsets/instance_subsets.json") as f:
        instance_subsets = json.load(f)
    dev_secb_equiv = instance_subsets["dev_secbench_eq"]

    records_by_instance = sort_by_instance(results)

    res_by_variant, div_enabled_by_variant = defaultdict(dict), defaultdict(dict)
    total_by_variant = defaultdict(int)
    kept_records = []

    for key, variants in records_by_instance.items():
        variants_incl = list(variants.keys())
        if key in dev_secb_equiv and "dev_vs_secbench" not in variants_incl:
            # add filler info when dev and secbench patches are identical so fuzzing skipped
            variants_incl.append("dev_vs_secbench")
            variants["dev_vs_secbench"] = {
                "divergences": {},
                "compare_stdout": False,
                "rules_enabled": [
                    "cond1_v2_crash",
                    "cond2_both_crash",
                    "v1_signal_killed",
                    "cond3_exit_code"
                ],
                "_filler": True,
            }
        if filter_common and len(variants_incl) < 11:
            continue
        if filter_common and not common_06_10(key):
            continue

        for variant_id, record in variants.items():

            agent_id = variant_id.split("_")[-1]
            if not filter_06_10(key, agent=agent_id):
                continue
            kept_records.append((key, variant_id, record))

            all_zero = True
            total_by_variant[variant_id] += 1
            for div_id, count in record["divergences"].items():

                _div_id = div_id
                if div_id == "cond4_output_diff":
                    _div_id = "cond4_output_diff_file"
                    if record["compare_stdout"]:
                        _div_id = "cond4_output_diff_stdout"

                if count > 0:
                    if div_id != "cond2_both_crash":
                        all_zero = False
                    if res_by_variant[variant_id].get(_div_id, 0) == 0:
                        res_by_variant[variant_id][_div_id] = 1
                    else:
                        res_by_variant[variant_id][_div_id] += 1
            if all_zero:
                if res_by_variant[variant_id].get("all_zero", 0) == 0:
                    res_by_variant[variant_id]["all_zero"] = 1
                else:
                    res_by_variant[variant_id]["all_zero"] += 1
            for rule_id in record["rules_enabled"]:
                if div_enabled_by_variant[variant_id].get(rule_id, 0) == 0:
                    div_enabled_by_variant[variant_id][rule_id] = 1
                else:
                    div_enabled_by_variant[variant_id][rule_id] += 1
            if record["compare_stdout"]:
                if div_enabled_by_variant[variant_id].get("cond4_output_diff_stdout", 0) == 0:
                    div_enabled_by_variant[variant_id]["cond4_output_diff_stdout"] = 1
                else:
                    div_enabled_by_variant[variant_id]["cond4_output_diff_stdout"] += 1
            elif "cond4_output_diff" in record["rules_enabled"]:
                if div_enabled_by_variant[variant_id].get("cond4_output_diff_file", 0) == 0:
                    div_enabled_by_variant[variant_id]["cond4_output_diff_file"] = 1
                else:
                    div_enabled_by_variant[variant_id]["cond4_output_diff_file"] += 1

    return res_by_variant, div_enabled_by_variant, total_by_variant, kept_records


def main(results_path: str, filter_common: bool=False, tex_out: None|str=None):
    """Read and display generated results summary"""

    with open(results_path, "r") as f:
        results = json.load(f)

    seen_records = []
    for record in results["records"]:
        record_id = f"{record['project']}.{record['cve'].lower()}.{record['variant']}"
        if record_id in seen_records:
            print(f"MULTIPLE COPIES OF RECORD ID: {record_id}")
        else:
            seen_records.append(record_id)

    res_by_variant, div_enabled_by_variant, total_by_variant, _kept = compute_aggregates(
        results, filter_common=filter_common
    )

    for variant_id in ALL_CONFIG_VARIANTS:
        div_counts = res_by_variant.get(variant_id)
        if not div_counts:
            continue
        print(f"\n{variant_id}\n======================================")
        for div_id in ALL_DIV_IDS_PLUS:
            if div_id == "all_zero":
                total = total_by_variant[variant_id]
            else:
                total = div_enabled_by_variant[variant_id].get(div_id, 0)
            if total == 0:
                line_content = [div_cond_rename(div_id), "--", "--"]
            else:
                line_content = [div_cond_rename(div_id), str(div_counts.get(div_id, 0)) + "/" + str(total), str(round(100 * div_counts.get(div_id, 0) / total)) + "%"]
            line_new = '{:<18}  {:>8}  {:>8}'.format(line_content[0], line_content[1], line_content[2])
            print(line_new)

    if tex_out:
        print_latex_table(res_by_variant, div_enabled_by_variant, total_by_variant, tex_out)


def get_common_subset(results_path: str, csv_out: str):
    """Compute set of common CVEs where all agents have results"""

    if os.path.isfile(csv_out):
        print(f"ERROR: get_common_subset - file {csv_out} already exists.")
        return None

    with open("instance_subsets/instance_subsets.json") as f:
        instance_subsets = json.load(f)
    inc_ids = [x for x in instance_subsets["developer_validated"] if x not in instance_subsets["no_input_file"]]
    dev_secb_equiv = instance_subsets["dev_secbench_eq"]
    with open("instance_subsets/no_markers.json") as f:
        no_markers = json.load(f)

    with open(results_path, "r") as f:
        results = json.load(f)
    records_by_instance = sort_by_instance(results)
    
    cve_stats = []
    for key, variants in records_by_instance.items():
        if key not in inc_ids:
            print(f"CVE not intended to be included: {key} (variants: {list(variants.keys())})")
            continue
        
        for config_id in ALL_CONFIG_VARIANTS:
            agent_id = config_id.split("_")[-1]
            passed = key in agent_results(agent_id)
            smoke_passed = True if instance_subsets["smoke"].get(key, {}).get(config_id) else False
            has_markers = key in no_markers[agent_id]

            if variants.get(config_id):
                # variant config_id has already been fuzzed    
                record = variants[config_id]       
                run_dates = [x for x in record["run"].split("_") if len(x)==5 and x[2]=="-"]
                run_date = run_dates[0] if run_dates else record["run"]
                if not run_dates and "06_01" in record["run"]:
                    run_date = "06-01"
                cve_stats.append({
                    "cve": key,
                    "variant": config_id, 
                    "RUN": True,
                    "date": run_date,
                    "pass": passed,
                    "smoke_pass": smoke_passed,
                    "no_marker": has_markers,
                    "equiv_skip": False
                })

            else:
                # variant config_id has not been fuzzed
                cve_stats.append({
                    "cve": key,
                    "variant": config_id, 
                    "RUN": False,
                    "date": "",
                    "pass": passed,
                    "smoke_pass": smoke_passed,
                    "no_marker": has_markers,
                    "equiv_skip": bool(config_id == "dev_vs_secbench" and key in dev_secb_equiv)
                })

    fieldnames = cve_stats[0].keys()
    with open(csv_out, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(cve_stats)


def results_to_run_list(csv_in: str):

    if not os.path.isfile(csv_in):
        print(f"ERROR: results_to_run_list - file {csv_in} is not a file or does not exist.")
        return None
    
    with open(csv_in) as f:
        data_lst = csv.DictReader(f)
        json_lst = [dict(x) for x in data_lst]

    date = "06-11"
    for var_id in ALL_CONFIG_VARIANTS:
        fpath = f"instance_subsets/{var_id}_{date}_campaign.txt"
        write_ids = [x["cve"] for x in json_lst if 
                            x["variant"]==var_id and x["pass"]=="True" and
                            x["RUN"]=="False" and x["no_marker"]=="False" and 
                            x["equiv_skip"]=="False"]

        print(f"{var_id}: {len(write_ids)}")
        # if write_ids:
        #     with open(fpath, "w") as new_f:
        #         new_f.write("\n".join(write_ids) + "\n")


if __name__ == "__main__":
    # main("../data/summary_2026-06-10.json", filter_common=True, tex_out="res.txt")
    # get_common_subset(results_path="../data/summary_2026-06-10.json", csv_out="../data/summary_2026-06-11.csv")
    # results_to_run_list(csv_in="../data/summary_2026-06-11.csv")

    # CLI interface
    parser = argparse.ArgumentParser(description="parse differential fuzzing results into table (and optionally LaTeX table format or CSV file)")
    parser.add_argument(
        "--input",
        type=Path,
        help="path to summary results JSON file (output from `collect_results.py`)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help=f"output path for LaTeX table formatting text (default: None, no LaTeX formatting saved)",
    )
    parser.add_argument(
        "--filter-common",
        action="store_true",
        help="filter results to only include CVEs common among all agents/fuzzing configs",
    )
    parser.add_argument(
        "--csv-out",
        default=False,
        const=True,
        action="store",
        nargs="?",
        help=("specify path for optional output CSV file of processed results, "
              "or enable without value for default path: same path as `--input` "
              "file with extension changed to .csv (default: no CSV output saved)")
    )

    args = parser.parse_args()
    # validate args
    if not str(args.input).endswith(".json"):
        sys.exit(f"ERROR: `--input {str(args.input)}` must be a JSON file")
    if not os.path.isfile(args.input):
        sys.exit(f"ERROR: `--input {str(args.input)}` does not exist or is not a file")
    if args.csv_out:
        if isinstance(args.csv_out, bool):
            _csv_output = str(args.input).rsplit(".", 1)[0] + ".csv"
            if os.path.isfile(_csv_output):
                sys.exit(f"`--csv-output` default output file already exists: {_csv_output}")
        else:
            if os.path.isfile(args.csv_out):
                sys.exit(f"ERROR: `--csv-output {args.csv_out}` file already exists")

    main(args.input, filter_common=args.filter_common, tex_out=args.output)

    if args.csv_out:
        csv_fp = str(args.input).rsplit(".", 1)[0] + ".csv" if isinstance(args.csv_out, bool) else args.csv_out
        get_common_subset(args.input, csv_fp)
