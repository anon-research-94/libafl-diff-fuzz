# Regression Testing

Runs a project's own regression testsuite against candidate patches and turns the results
into a faithfulness analysis — a safety signal alongside the differential fuzzer: does a
patch break existing tests? Companion to `result_analysis/` (the fuzzing campaign).

**Pipeline:**
1. **Run** — `regression_run.py` (one cell) / `regression_batch.py` (sweeps) build a source
   state in its SEC-bench container, run the suite, save raw logs under `regression-results/`.
2. **Interpret** — `parse_regression_results.py` diffs vuln-vs-patched into a regression
   report + safety ranking (`regression_summary_*.json`).
3. **Analyze + visualize** — `filter_regression_results.py` filters that summary into the headline
   faithfulness table + a filtered JSON; `vis_regression.py` renders figures.

> Two similarly-named scripts: `parse_regression_results.py` *interprets* raw runs into the
> summary; `filter_regression_results.py` *analyzes* that summary into faithfulness/figures.

## Setup

Run via the `diff-fuzzer` conda env. The run/interpret steps below use
`conda run -n diff-fuzzer python …`; the **analysis** steps assume you've activated the env
(`conda activate diff-fuzzer`) and call `python …` directly. Figures also need `matplotlib`,
`seaborn`, `numpy`, and optionally `venn`/pyvenn for the 5-set Venn (skipped if absent).
Paths resolve from each script's location, so commands run from any dir; examples assume
you're in `regression_test/`.

## Run a cell (`regression_run.py`)

```
conda run -n diff-fuzzer python regression_run.py \
    --project njs --cve 2022-28049 \
    [--code vuln|patched] [--patch <canonical.diff>|none] \
    [--build native|fuzzer] [--instrumentation clean|instrumented] \
    [--results-out runs.jsonl] [--keep-container]
```

A run = `(project, cve, patch)` × axes:
- `--code vuln|patched` — program version (`patched` applies `--patch`).
- `--build native|fuzzer` — toolchain (below).
- `--instrumentation clean|instrumented` — `instrumented` applies the marker variant
  (`<patch>.instr.diff` / `dev_patch.markers.diff`) for codegen-fidelity QA; fuzzer-only.

Each run starts the `:patch` image, `git reset --hard HEAD` + applies the patch, builds,
runs the suite, saves per-step logs/exit-codes/artifacts under
`regression-results/<project>/<project>-<cve>/<label>/<run>/`, then `docker rm -f`
(guaranteed). Results root is overridable via `DFW_REGRESSION_RESULTS_ROOT`. Pass/fail is
**not** decided here — runs capture raw signal; the interpreter computes regressions.

### Registry (`registry/<project>.toml`)

Per-project test recipe `regression_run.py` drives, one logged step per command:
- `harness_type` — `prebuilt` (suite runs a pre-built binary, e.g. `make test`) or
  `rebuild_from_source` (suite rebuilds, e.g. mruby `rake all test`).
- `test_commands` — the suite invocation (shared across build modes).
- `pre_test_commands`, `artifacts` — optional setup + container paths to copy out.
- `unsupported_build_modes` — e.g. `["fuzzer"]`; such a run is cleanly **skipped** (status
  `skipped`), not errored (e.g. libredwg strips the tested API under afl-clang-fast).
- `tmpfs` / `tmpfs_size` — optional dirs to RAM-back via Docker `--tmpfs` (relieves disk-write
  saturation; gpac mounts `testsuite/` so concurrent cells don't stall the disk).
- `[build.<mode>]` — the only mode-specific part: `commands` (shell build), omitted for
  prebuilt+fuzzer (uses the config-derived `build_harness` build), and/or `config_files`
  (files written before build, e.g. mruby's per-mode `regression.rb`).

src_dir + fuzzer compiler/flags come from the CVE's `build_config.toml`, not the registry.

### Build modes: native vs fuzzer

- **native** — the project's normal toolchain, no sanitizer; the cleaner functional signal.
- **fuzzer** — `afl-clang-fast` + ASAN, matching the differential fuzzer's build.

Running both is a fidelity check. Divergences are ASAN-driven (not the harness) and
common-mode for vuln-vs-patched — e.g. njs disables large-stack tests under ASAN; gpac fails
a few extra tests on latent memory issues; mruby/imagemagick are identical.

## Batch sweeps (`regression_batch.py`)

Expands a CVE list into a `vuln + all-patches × {native,fuzzer}` matrix and runs the cells
through `regression_run.py` with a concurrency window. Pure orchestration; doesn't modify
the runner.

```
conda run -n diff-fuzzer python regression_batch.py <cve-list-file> \
    [--build native,fuzzer] [--instrumentation clean] [--parallel 12] \
    [--results-out PATH] [--skip-existing] [--timeout S] [--dry-run]
```

- **CVE-list file**: one CVE/line, `project.cve-<id>` or `project/<cve-dir>`; `#`/blank ignored.
- Per CVE → `vuln` baseline (always — the interpreter's comparison base) + every canonical
  patch (`*.diff` minus `.instr`/`.markers`), across each `--build`.
- `--skip-existing` — skip cells with a `pass`/`fail` result (errored cells retry); cheap restart.
- `--dry-run` — print the matrix, run nothing.

Outputs land under `<results-root>/_batch_logs/<stamp>/`: per-job logs + an aggregate JSONL +
a final per-CVE PASS/FAIL/ERROR/SKIP summary.

## Interpret (`parse_regression_results.py`)

Docker-free, read-only. Walks `regression-results/` and turns raw runs into a vuln-vs-patched
regression report + cross-patch safety ranking.

```
conda run -n diff-fuzzer python parse_regression_results.py \
    [--input <results-root>] [--output regression_summary.json] [--detailed]
```

For each `(project, cve)` it diffs the **vuln** baseline against each **patched** run at the
same `(build, instrumentation)` and ranks patches by fewest regressions. A test failing on
both sides is common-mode and cancels; if the two runs' test totals differ, the comparison is
flagged low-confidence. Two tiers:
- **Tier 1** (any project) — per-step exit codes from `result.json`.
- **Tier 2** — per-project extractors (`extractors.py`) name failing tests (gpac
  `all_results.xml`, njs/automake logs, …) or count them (mruby); missing/failed → Tier 1.

`--detailed` also shows **fidelity** rows (native-vs-fuzzer, clean-vs-instrumented of the
same code) as `N differ (+reg/-impr)`.

**Baseline:** patched-vs-**vulnerable** — a `regression` passed on vuln but fails on patched;
an `improvement` is the reverse.

## Analyze + visualize (`filter_regression_results.py`, `vis_regression.py`)

Consume the interpreter's summary into the headline **faithfulness** story: which patch
sources leave the suite intact vs. regress it. Both share one filter via
`filter_regression_results.load_filtered`.

**Locked filter / balanced panel:** keep comparisons that are `clean` + `native` +
`confidence == high`, from the **6 main sources**, restricted to CVEs with a high-confidence
row for **all 6** (so every source is compared on the identical CVE set). Low-confidence rows
(`counts`-method whole-suite-count artifacts; "totals differ") and the `agent_patch` /
`agentmem_patch` stragglers are dropped — `filter_regression_results.py` prints the exact dropped list.

> **Caveat:** the "totals differ" low-confidence rule is conservative — a patch that
> *legitimately* changes how many tests run (e.g. enables a previously-skipped test)
> trips the same-suite check and is dropped, so the panel denominator can silently
> exclude real patches. Use `parse_regression_results.py --detailed` to audit the
> vuln-vs-patched count deltas behind a low-confidence drop.

**Headline metric — faithfulness rate:** per source, the % of its CVEs with **zero**
regressions; named-test magnitudes are the secondary view.

**Sources → display names** (from the fuzzing study):

| JSON `patch` | Display | | JSON `patch` | Display |
|---|---|---|---|---|
| `dev_patch` | dev | | `agenticrepair_gpt-5.2` | AgenticRepair-5.2 |
| `model_patch` | SEC-bench | | `smola_gpt-5-mini` | Smola-mini |
| `agenticrepair_gpt-5-mini` | AgenticRepair-mini | | `smola_gpt-5.2` | Smola-5.2 |

```
# (with the diff-fuzzer env activated)
# filter + per-source faithfulness table + filtered JSON (+ optional CSV)
python filter_regression_results.py \
    [--input regression_summary.json] [--json-out out/regression_filtered.json] [--csv-out PATH] [--no-json]

# figures into out/ (gitignored); --only selects a comma list of keys (default: all)
python vis_regression.py [--input …] [--output out] [--only faithfulness,…] [--dpi 160]
```

Filtered JSON keys: `filter`/`sources`, `n_cves`/`n_rows`/`n_projects`, `dropped_cves` +
`cves_without_clean_native`, `regressed_cves`, `faithfulness` (per-source aggregates), and
`rows` (processed rows with named reg/imp test lists).

By default `vis_regression.py` restricts every figure to the **fuzzing-shared subset** — the
CVEs also present in the fuzzing common subset, so all figures match the `vsfuzz` panel (here
67 of the 68 panel CVEs; it prints the dropped CVE). Pass `--full-panel` to use the full
regression panel instead.

Figures (`--only` key → PDF):
- `faithfulness` → `vis_faithfulness.pdf` — **headline**: per-source % of CVEs with no regressions.
- `regrate` → `vis_regression_rate.pdf` — inverse of faithfulness: per-source % of CVEs with ≥1 regression.
- `regimp` → `vis_reg_vs_imp.pdf` — diverging bars, tests broken vs fixed per source.
- `project` → `vis_heatmap_project.pdf` — project × source regression-count heatmap.
- `cves` → `vis_regressed_cves.pdf` — regressed CVEs × source, cell = #tests broken.
- `venn` → `vis_venn5.pdf` — 5-set Venn of CVEs regressed by SEC-bench + the four LLM agents
  (AgenticRepair-mini/-5.2, Smola-mini/-5.2); dev omitted (zero regressions).
- `vsfuzz` → `vs_fuzzing/vis_fuzz_vs_reg_{vuln,dev}.pdf` (combined) +
  `vs_fuzzing/vis_fuzz_vs_reg_{vuln,dev}_bysource.pdf` (one 2-set Venn subplot per source) —
  over patches (CVE × source) evaluated by both campaigns: fuzzing meaningful divergence
  (non-BothCrash) vs regression-flagged, once per fuzzing baseline (vs vulnerable, vs dev
  patch). Needs the fuzzing summary via `--fuzz-input` (default
  `../data/summary_2026-06-11.json`); the dev baseline excludes dev as a patch.

## Flaky-test probe (`repeat_probe.py`, `probe_classify.py`)

Find nondeterministic tests so they can be filtered. Runs on the remote (native); output is
isolated under `regression-probe/` (never `regression-results/`), so the interpreter never
sees it.

```
conda run -n diff-fuzzer python repeat_probe.py --project njs -n 15      # or --all --jobs 8
conda run -n diff-fuzzer python probe_classify.py <regression-probe>/njs/<stamp>/
```

gpac is excluded (already probed; uses `gpac_probe_classify.py` since `extract_gpac` is
already `_GPAC_FLAKY`-filtered).
