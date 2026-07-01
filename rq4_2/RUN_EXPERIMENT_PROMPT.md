# RUN EXPERIMENT PROMPT — RQ4.2 3-Set Venn (portable)

Give this file to an agent (Claude Code) on the target machine, or follow it as a runbook.
It runs the agent-generated-tests experiment end-to-end and produces the paper-style 3-set
Venn that extends Figure 5. Background and rationale: `rq4_2/HANDOFF_3set_venn.md`,
`rq4_2/RESULTS_3set_venn_DRAFT.md`, paper `rq4_2/reference/ICSE_differential_fuzzing.pdf`
(Fig 5 p9, Table III p8).

## Goal (one paragraph)

Over the **402 patch evaluations** (67 CVEs × 6 patch sources) extend the paper's 2-set Figure 5
(A = DiffFuzzer divergence, B = existing-regression failure) into a 3-set Venn by adding
**C = agent-generated-test failure**: an LLM agent (OpenHands, GPT-5.2) generates functional
regression tests once per CVE against the *vulnerable* baseline (before any patch); a patch ∈ C
iff a retained test passes on vulnerable and fails on that patch. The headline is **A ∖ (B ∪ C)** —
divergences differential fuzzing catches that neither test set does.

## Prerequisites (set up first; the run will fail loudly if any are missing)

1. **This repo** checked out; run all commands from its root.
2. **No external data repo needed — the branch is self-contained.** The 402-row panel, the 67
   SEC-bench fixture JSONs (`rq4_2/fixtures/`, the default `--fixture-dir`), the 6×67 candidate
   `.diff` patches, and the PoC inputs are all committed. The harness resolves `patch_path`
   against the repo root. The only thing fetched at runtime is each project's source, cloned from
   GitHub into `--work-root` on first run.
3. **OpenAI key**, one of:
   - `export LLM_API_KEY=<key>`, OR
   - Bitwarden: unlocked vault so the script fetches item `OPENAI_API_KEY (arise-sec-lion)`
     itself (`export BW_SESSION=$(bw unlock --raw)`; for a self-hosted vault also
     `export NODE_EXTRA_CA_CERTS=<root-ca.pem>`). Override the item with `--bw-item`.
4. **Python env** via `uv` (resolves the OpenHands SDK and deps). For the figure also:
   `uv pip install matplotlib matplotlib-venn` (matplotlib-venn is optional — `draw_venn.py`
   falls back to plain matplotlib).
5. **Build toolchains** for the 13 projects' variants: `cmake`, `make`, `gcc`/`clang`,
   autotools (`autoconf automake libtool pkg-config`), plus whatever OpenHands' runtime needs.
6. **Network** to GitHub — the first run clones each source project into `--work-root`
   (this machine has no `/private/tmp` cache from the dev box).

## Paths — override the macOS defaults (do NOT use `run_pilot.sh`; it is dev-box specific)

| flag | value |
|---|---|
| `--panel` | defaults to the in-repo panel; no need to set it |
| `--fixture-dir` | defaults to the bundled `rq4_2/fixtures/`; no need to set it |
| `--work-root` | **set this** to a writable scratch dir, e.g. `/var/tmp/rq42_work` (holds the source clones) |
| `--test-timeout-sec` | `1800` (heavy projects rebuild per variant) |

`bootstrap_autotools` auto-detects `libtoolize` vs `glibtoolize`, so Linux works unchanged.

---

## Step 0 — smoke first (cheap; catches a degenerate setup before the full spend)

```bash
uv run python rq4_2/scripts/run_agent_generated_tests_experiment.py all \
  --run-id smoke_$(date +%Y%m%d_%H%M%S) \
  --work-root /var/tmp/rq42_work --test-timeout-sec 1800 \
  --only exiv2-2017-14859 libplist-2017-5545 gpac-2023-0770
uv run python rq4_2/scripts/sanity_checks.py rq4_2/agent_generated_tests_runs/smoke_<stamp>
```
Proceed only if the gates PASS (esp. "vuln-baseline pass not degenerate" — the old broken prompt
sat at 3.5%; healthy is a clear majority). If they FAIL, stop and diagnose; do not run the full 67.

## Step 1 — trigger the full experiment

```bash
uv run python rq4_2/scripts/run_agent_generated_tests_experiment.py all \
  --run-id ag_func_$(date +%Y%m%d_%H%M%S) \
  --work-root /var/tmp/rq42_work --test-timeout-sec 1800
```
`all` = generate (67 CVEs) → evaluate (402 patch-evals, mechanical) → analyze. Runs hours; use
`nohup ... &` or `tmux`. Note the printed `run_id`; let `RUN=rq4_2/agent_generated_tests_runs/<run_id>`.
Re-running `evaluate`/`analyze` alone reuses the generation (mechanical, no key) — but to re-eval
after any harness change, delete `$RUN/patch_evaluation_results.csv` and `$RUN/evaluation/` first
(keep `$RUN/generation/`).

## Step 2 — check nothing is wrong (degenerate + hypothesis)

```bash
uv run python rq4_2/scripts/sanity_checks.py "$RUN"          # gates exit 1 if untrustworthy
uv run python rq4_2/scripts/audit_agent_set.py "$RUN"        # no build-failure false positives in C
```
Gates (must PASS): panel reproduces paper (fuzz=128/reg=22); vuln-baseline pass >30% (not
degenerate); agent-evaluable >50% (set C actually scorable); no build-fail false positives in C.
Hypothesis line (interpret, not a gate): HAPPY = fuzz-only is the majority of fuzz divergences →
test-based validation (even LLM-augmented) is insufficient; DiffFuzzer catches the rest. A small
C is an honest result — **do not loosen the criterion to inflate it.**

## Step 3 — analyze (already produced by `all`; re-run if you changed anything)

```bash
uv run python rq4_2/scripts/run_agent_generated_tests_experiment.py analyze --run-id <run_id>
cat "$RUN/analysis/venn_counts.json"; cat "$RUN/analysis/report.md"
```
Key numbers: `fuzz_total` (≈128), `regression_total` (≈22), `agent_generated_total` (= |C|),
`fuzz_only` (= A∖(B∪C), the headline), `agent_generated_only` (= C∖A, the spurious-test caveat),
`agent_evaluable_total` (the universe C is scored over).

## Step 4 — draw the paper-style Venn

```bash
uv run python rq4_2/scripts/draw_venn.py "$RUN"
# -> $RUN/analysis/figure5_3set_venn.pdf and .png
```

## Guardrails (do not violate)

- The generation prompt is **frozen** and proven; do not edit it.
- Set-C criterion is deliberately conservative (built + baseline-passed + real test failure;
  build failures / timeouts / ambiguous → excluded). Never count those to make C bigger.
- Report C against `agent_evaluable_total`, not 402; the figure is annotated accordingly.
- If results look off, diagnose with `sanity_checks.py` + `audit_agent_set.py` and the per-row
  CSV/`logs_dir`; never fake or hand-edit counts.
