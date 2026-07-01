# result_analysis

Tooling to turn LibAFL differential-fuzzing campaign results into tables, CSVs, and
figures.

## Pipeline

`collect_results.py` summarizes a fuzz-results tree into a **summary JSON**, which both
`parse_results.py` and `vis_results.py` then consume:

| Script | Input | Output |
|--------|-------|--------|
| `collect_results.py` | fuzz-results tree | summary JSON (one record per project/cve/variant run) |
| `parse_results.py` | summary JSON | console table, LaTeX table, and/or CSV |
| `vis_results.py` | summary JSON | publication-quality PDF figures |
| `prune_solutions.py` | — | maintenance helper for raw findings (not part of the figure pipeline) |

## Setup

- Use the `diff-fuzzer` conda env. Required packages: `matplotlib`, `seaborn`, `pandas`,
  `numpy`, `venn` / pyvenn (the 4- and 5-set Venns).
- **Run every command from the `diff-fuzzer/` directory.** The scripts resolve
  `instance_subsets/` and `patch_analysis/validation/` via relative paths, so a different
  CWD will fail the common-subset filtering.
- Input is a summary JSON produced by `collect_results.py`, e.g.
  `../data/summary_2026-06-11.json`.

```bash
# (re)generate the summary JSON from a results tree
conda run -n diff-fuzzer python result_analysis/collect_results.py \
    --input <fuzz-results-root> --output ../data/summary_2026-06-11.json
```

## Data scope

All figures use the **common subset** (`parse_results.filter_common`): the **79 CVEs**
validated across all **11 fuzzing configs**. A config is `<baseline>_vs_<patch source>`:

- **baseline** — `vuln` (the vulnerable program) or `dev` (the developer-patched program).
  In the figures these are the two **families**.
- **patch source** — `dev` (developer), `secbench` (SEC-bench), `agentic-5.2` /
  `agentic-5-mini` (AgenticRepair + GPT-5.2 / GPT-5-mini), `smola-5.2` / `smola-5-mini`
  (Smola + GPT-5.2 / GPT-5-mini). `vuln_vs_*` has 6 sources (incl. `dev`); `dev_vs_*` has 5.
- 30 of the 79 CVEs have `dev == secbench`, so their `dev_vs_secbench` cell is a **filler**
  (never fuzzed) — shown hatched in heatmaps, excluded from means/rates.

**Divergence types** (a campaign can trigger several):

| Rule id | Label | Meaning |
|---------|-------|---------|
| `v1_signal_killed` | V1CrashOnly | baseline crashes, patched exits normally (`dev_vs_*` only) |
| `cond1_v2_crash` | V2CrashOnly | patched crashes, baseline exits normally |
| `cond2_both_crash` | BothCrash | both crash |
| `cond3_exit_code` | ExitCodesDiffer | neither crashes; exit codes differ |
| `cond4_output_diff` | OutputsDiffer | both exit 0; outputs differ |

A **meaningful** divergence is any finding *other than* BothCrash (matches
`parse_results`); BothCrash still counts toward finding *volume*.

## vis_results.py

```bash
conda run -n diff-fuzzer python result_analysis/vis_results.py \
    [--input ../data/summary_2026-06-11.json] \
    [--output result_analysis/out] \
    [--only overview,heatmap,...] \
    [--results-root ~/fuzz-data/fuzz-results] \
    [--dpi 160]
```

- `--input` — summary JSON (default `../data/summary_2026-06-11.json`).
- `--output` — directory for PDFs (default `result_analysis/out`, which is **gitignored**).
- `--only` — comma list of figure groups to generate (default: all). Keys below.
- `--results-root` — raw 1-hr fuzz-results tree, **required for the `ttf` figures**
  (default `~/fuzz-data/fuzz-results`).
- `--ttf-refresh` — rescan crash mtimes instead of using the cached `out/ttf_cache.json`.
- `--dpi` — output resolution (default 160).

Each family (`vuln`, `dev`) gets its own figure where applicable.

| `--only` key | Output PDF(s) | Shows |
|--------------|---------------|-------|
| `overview` | `vis_overview_rule_distribution.pdf` | Stacked bars: # of the 79 CVEs triggering each divergence type, per config; plus a donut of overall finding-**volume** share by type. |
| `heatmap` | `vis_heatmap_{vuln,dev}.pdf` | CVE × config heatmap of **total divergences** (log color). Gray = 0 findings; hatched = not-fuzzed filler. |
| `project` | `vis_heatmap_project_{vuln,dev}.pdf` | Project × config heatmap of **mean divergences per CVE** (log color). |
| `model` | `vis_model_comparison.pdf` | (a) grouped bars of # CVEs meaningfully diverging per patch source, vuln-side vs dev-side; (b) symlog boxplots of divergence volume per source. |
| `productivity` | `vis_productivity_{vuln,dev}.pdf` | (a) per-CVE total findings (sorted, log x); (b) scatter of final corpus size vs total divergences (symlog y). |
| `venn` | `vis_venn4_vuln.pdf` (4-set: dev + combined agents); `vis_venn5_{vuln,dev}.pdf` (5-set: agents separated, no dev) | Overlap of CVEs that meaningfully diverge from each patch source. |
| `ttf` | `ttf-divergence/vis_ttf_aggregate_{vuln,dev}.pdf`; `ttf-divergence/vis_ttf_perconfig_{vuln,dev}.pdf` | Per divergence type, the **cumulative % of the CVEs that ever show that type which have shown it by time `t`** (log x, <1s→1h; every line ends at 100%). Aggregate = any config of the family; per-config = small multiples. Each plot also has a bold dashed **"Any divergence"** line — the union across all types (time a CVE first shows *any* divergence), normalized to its own total. All TTF outputs land in the `out/ttf-divergence/` subfolder. **Needs `--results-root`.** |
| `cwe` | `vis_cwe_{each,primary}.pdf` (the 79 fuzzed CVEs, counts); `vis_cwe_compare_{each,primary}.pdf` (fuzzed 79 vs. full dataset 200, %) | CWE-type distribution of the fuzzed CVEs, with the CWE pulled from the **`SongTonyLi/CVE_NVD`** HF dataset (matched on `instance_id`). `each` counts every listed CWE; `primary` uses the first-listed only. 75 of 79 fuzzed CVEs are classified (the other 4 have no CWE in the dataset → **Unknown** bucket). Data is fetched once and cached to `out/cwe_cache.json` (`--cwe-refresh` to re-fetch). |

### TTF notes

The summary JSON has no timing, so the `ttf` figures derive time-to-first per rule from
**crash-file mtimes** in the raw tree (earliest crash mtime − run start). The first run
scans every run's `crashes/` (~4 min) and caches results to `out/ttf-divergence/ttf_cache.json`;
later runs reuse the cache (use `--ttf-refresh` to rescan). The per-rule CVE counts are
validated to match the JSON `divergences` exactly. The y-axis normalizes each rule's curve
to its own total (the CVEs that ever show that rule), so every line reaches 100% by 1h.

### Examples

```bash
# everything
conda run -n diff-fuzzer python result_analysis/vis_results.py

# just the heatmaps and model comparison, higher DPI
conda run -n diff-fuzzer python result_analysis/vis_results.py --only heatmap,model --dpi 200

# only the time-to-first figures, from a specific raw tree
conda run -n diff-fuzzer python result_analysis/vis_results.py \
    --only ttf --results-root ~/fuzz-data/fuzz-results
```

## parse_results.py

```bash
# console table over the common subset
conda run -n diff-fuzzer python result_analysis/parse_results.py \
    --input ../data/summary_2026-06-11.json --filter-common

# also write a LaTeX table and the per-CVE CSV
conda run -n diff-fuzzer python result_analysis/parse_results.py \
    --input ../data/summary_2026-06-11.json --filter-common \
    --output table.tex --csv-out subset.csv
```

- `--filter-common` — restrict to the 79-CVE common subset (same scope as the figures).
- `--output PATH` — write the LaTeX table (refuses to overwrite an existing file).
- `--csv-out [PATH]` — write the per-CVE CSV (defaults to `<input>.csv` when no path given).

`vis_results.py` reuses `parse_results.compute_aggregates()` so the two share one exact
definition of the common subset.
