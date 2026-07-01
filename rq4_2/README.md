# RQ4.2: OpenHands Repair From DiffFuzz Artifacts

This directory targets only RQ4.2: can OpenHands repair existing
agent-generated security patches that pass the original PoC but diverge under
differential fuzzing?

RQ4.2 is split into two phases that never run together:

1. **Generation (`run`)** — start from the vulnerable repo, apply the existing
   AgenticRepair-5.2 patch, run an eligibility preflight, run OpenHands from that
   already-patched state, and **freeze every artifact**. No evaluation happens
   here. No correctness verdict is written.
2. **Post-evaluation (`post-evaluate`)** — **human-triggered**, run only after
   all generation runs are complete. It collects objective machine evidence on
   *copies* of the frozen workspace and writes a blank human-adjudication record.
   It never decides whether a divergence is harmful and never sets
   `successful_repair`.

The final repair-success decision is a **human judgment**. It is not inferred
from machine evidence and not based solely on a raw divergence-count reduction.

The input fuzzing data is the extracted dataset described in the repository root
README:

```bash
mkdir fuzz-data
hf download anon-research-94/fuzz-results --repo-type=dataset --local-dir ./fuzz-data
cd fuzz-data
for f in *.tar.zst; do zstd -d -c "$f" | tar -xf -; done
```

The runner also needs a small JSON config because the downloaded fuzzing results
do not contain local vulnerable repo paths, original agent patch paths, or the
commands needed to rebuild and replay an instance.

## Files

- `rq4_2_openhands_repair.py` - CLI, OpenHands SDK adapter, prompt builder,
  generation orchestration, and post-evaluation orchestration.
- `rq4_2_support.py` - generation primitives: config loading, workspace setup,
  immutable git refs, command execution, preflight, feedback selection/copying,
  divergence discovery, and the run-record / artifact-manifest / environment
  writers.
- `rq4_2_eval.py` - *post-evaluation* helpers: machine-evidence collection on
  copies, the human-evaluation template, and run summarization.
- `rq4_2_config.example.json` - minimal config template.
- `tests/test_rq4_2_openhands_repair.py` - fake-agent / fake-Conversation tests.

## Campaign Lock

| role | program |
| --- | --- |
| baseline feedback campaign | `vuln_vs_agentic-5.2` (V1 = vulnerable, V2 = AgenticRepair-5.2) |
| fresh post-evaluation campaign | `vuln_vs_repaired` (V1 = vulnerable, V2 = the repaired patch) |

`dev_vs_agentic` and `dev_vs_repaired` are never used for the primary RQ4.2
experiment. `with_fuzzing` refuses to run unless the configured baseline campaign
is exactly `vuln_vs_agentic-5.2`.

## Generation: Run One Instance

`run` performs generation only — it never evaluates, fresh-fuzzes, replays
known divergences, runs regression, or summarizes.

```bash
python rq4_2/rq4_2_openhands_repair.py run \
  --config rq4_2/rq4_2_config.example.json \
  --instance-id CVE-XXXX-YYYY__AgenticRepair-5.2 \
  --mode with_fuzzing \
  --run-id 20260625_120000
```

Baseline arm without fuzzing evidence (run under the **same** `--run-id`):

```bash
python rq4_2/rq4_2_openhands_repair.py run \
  --config path/to/rq4_2_config.json \
  --instance-id CVE-XXXX-YYYY__AgenticRepair-5.2 \
  --mode without_fuzzing \
  --run-id 20260625_120000
```

Print the prompt without running OpenHands:

```bash
python rq4_2/rq4_2_openhands_repair.py prompt \
  --config path/to/rq4_2_config.json \
  --instance-id CVE-XXXX-YYYY__AgenticRepair-5.2 \
  --mode with_fuzzing
```

The eligibility preflight runs only **build** and **original PoC replay** (PoC
only when the build succeeds). It does **not** run regression tests, fresh
fuzzing, or known-divergence replay. A preflight failure still produces a frozen
`run_result.json` with `generation_status = "preflight_failed"`.

## Post-evaluation (human-triggered)

Run this only after **all** generation runs are complete, and only by a human.
It refuses to operate unless `run_result.json` reports
`generation_status = "completed"`. It copies the frozen workspace to a repaired
copy and reconstructs an original-agent-patch copy from the recorded git ref,
then runs build, PoC replay, known-divergence replay, fresh `vuln_vs_repaired`
fuzzing, and the optional regression delta **on those copies**. The frozen
generation workspace is never mutated.

```bash
python rq4_2/rq4_2_openhands_repair.py post-evaluate \
  --run-dir runs/20260625_120000/CVE-XXXX-YYYY__AgenticRepair-5.2/with_fuzzing
```

It writes `post_evaluation/machine_evidence.json` (objective evidence only) and,
if absent, a blank `post_evaluation/human_evaluation.json` for a reviewer to
fill. Post-evaluation sets these absolute environment variables for the
evaluation commands (so `fresh_fuzz` does not rely on a relative
`./repaired_full.patch`):

- `RQ42_RUN_DIR`
- `RQ42_REPAIRED_FULL_PATCH`
- `RQ42_REPAIRED_DELTA_PATCH`
- `RQ42_FEEDBACK_MANIFEST` (when feedback exists)
- `RQ42_FRESH_FUZZ_OUTPUT_DIR`

## Summarize

```bash
python rq4_2/rq4_2_openhands_repair.py summarize \
  --run-dir runs/20260625_120000
```

The summary distinguishes four states per run — generation completed, machine
evidence collected, human evaluation pending, human evaluation complete — and
reports repair success **only** from completed human adjudication. A missing
human evaluation is treated as pending, never as failure or success.

## Config Inputs

Each instance config supplies:

- vulnerable `repo_path`;
- existing PoC-passing `original_patch_path`;
- vulnerability description, sanitizer report, and PoC input paths;
- `diff_fuzz_run_dir`, pointing into the extracted README dataset or local
  `fuzz-results` tree under the locked baseline variant, e.g.
  `~/fuzz-data/fuzz-results/<project>/<cve>/vuln_vs_agentic-5.2/<label>`;
- `variant_config_dir`, the per-CVE `configs/<project>/<cve>/vuln_vs_agentic-5.2/`
  directory holding `runtime_config.toml`. Both prompts include a normalized
  **Target Invocation Recipe** parsed from it (executable name,
  `v2_setup_args`/`v2_args`, `asan_options`, `timeout_ms`, output
  comparison/extension — not the full TOML, not the archived `v1_bin`/`v2_bin`
  paths);
- generation commands (`build`, `poc`) and post-evaluation commands
  (`known_divergence_replay`, `fresh_fuzz`, optional `regression`). A config
  carrying all of them stays valid; generation requires only `build` and `poc`,
  while post-evaluation requires `known_divergence_replay` and `fresh_fuzz`.

No developer patch path is accepted.

The OpenHands prompt is identical between the two arms except for the
differential-fuzzing section. The base prompt describes `secb build` / `secb
repro` and the normalized recipe. The `with_fuzzing` arm additionally lists each
selected divergent input copied into the run-local `feedback/` directory, labeled
`rule=<rule-id>: <run-local-path>` (`cond2_both_crash` excluded from both the
counts and the selected inputs, since both builds crash). The `without_fuzzing`
arm sees none of the divergent inputs, counts, manifest, or dataset paths.

### `fresh_fuzz` command contract

Post-evaluation sets `RQ42_FRESH_FUZZ_OUTPUT_DIR` and `RQ42_REPAIRED_FULL_PATCH`
(absolute) in the environment of the `fresh_fuzz` command and, after it returns,
counts the divergences it deposited there (any `libafl-findings*/crashes/<rule>/`
tree). The command must run a fresh `vuln_vs_repaired` differential campaign
(v1 = vulnerable, v2 = the repaired patch at `"$RQ42_REPAIRED_FULL_PATCH"`) and
copy its findings into that directory. Post-evaluation refuses to run unless the
configured `fresh_fuzz` command references `RQ42_REPAIRED_FULL_PATCH`, so the
campaign cannot silently fuzz a stale `./repaired_full.patch` or the baseline
agentic patch and then be mislabeled `vuln_vs_repaired`.

`scripts/fresh_fuzz_repaired.sh` is a reference implementation: it derives a
`vuln_vs_repaired` variant from the `vuln_vs_agentic-5.2` base with
`create_variant.py` (which recomputes the patch-marker `gate.marker_count` from
the repaired patch), runs `diff-fuzzer/run_campaign.sh`, and copies the results
into `RQ42_FRESH_FUZZ_OUTPUT_DIR`. It is Docker-bound and assumes the fuzzer
binary and secbench image from the repo README are already present.

### `regression` command contract

To measure the regression *delta* (not a binary pass/fail), post-evaluation sets
`RQ42_REGRESSION_RESULTS` in the regression command's environment; the command
must write the **ids of currently-failing tests**, one per line, to that path.
Post-evaluation runs it twice — on the original-agent-patch copy (baseline) and
on the repaired copy — and reports `regression_new` (tests the repair broke) and
`regression_fixed` (previously introduced regressions the repair fixed). If the
command writes no results file, the delta is reported as unavailable.

## Generation Outputs (all frozen)

Every attempted generation run writes a self-contained, relocatable directory:

```text
runs/<run_id>/<instance_id>/<mode>/
  run_result.json                       # standalone generation record (no successful_repair)
  artifact_manifest.json                # relative paths + SHA-256 + sizes
  config_snapshot.json
  openhands_config.json                 # redacted (no API keys/tokens)
  environment.json                      # python/platform/SDK/git/model/iterations
  prompt.md
  original.patch
  inputs/
    vulnerability_description.txt
    sanitizer_report.txt
    poc/<original-name>                 # bytes + filename preserved
    runtime_config.toml
  feedback/                             # with_fuzzing only
    manifest.json                       # rule, source, copied path, SHA-256, size
    input_000, input_001, ...           # byte-for-byte copies, neutral names
  baseline_divergence_counts.json       # raw + eligible (post-cond2) counts; BOTH arms
  openhands_transcript.jsonl
  openhands_state/                      # persisted conversation (survives close)
  logs/
  workspace/                            # frozen final workspace (primary output)
  final_git_status.txt
  repaired_delta_from_original.patch    # vs rq42_original_agent_patch ref
  repaired_full.patch                   # vs rq42_vulnerable_base ref
```

`run_result.json` records the schema version, phase (`generation`), run/instance
ids, source, mode, timestamps, `generation_status`
(`completed` / `preflight_failed` / `setup_failed` / `agent_failed`), preflight
command records, the serialized AgentResult, the conversation execution status,
the immutable git refs (`rq42_vulnerable_base`, `rq42_original_agent_patch`), the
baseline fuzzing variant, eligible divergence counts, the feedback manifest path
(when applicable), relative artifact paths, and any patch-extraction error. It
deliberately contains **no** `successful_repair`: a run is generation-complete
when its artifacts were frozen, which is separate from whether OpenHands produced
a correct repair.

Patch extraction uses the recorded immutable refs (never `HEAD`/`HEAD~1`) and is
correct whether OpenHands leaves uncommitted edits, stages edits, commits,
deletes files, creates files, or makes no change. For a valid no-op,
`repaired_delta_from_original.patch` is empty and `repaired_full.patch` still
represents the original AgenticRepair patch relative to the vulnerable base.

To keep fuzzing evidence out of the `without_fuzzing` arm, the artifacts that
carry dataset/variant paths — `config_snapshot.json`, `inputs/` (including
`runtime_config.toml`), `baseline_divergence_counts.json`, and the feedback
`manifest.json` — are written **after** OpenHands exits, so they are not present
in the workspace's parent directory while the agent runs. During the run the
`with_fuzzing` agent sees only its workspace plus the neutral `feedback/input_*`
copies; the `without_fuzzing` agent sees neither. `baseline_divergence_counts.json`
is recorded for **both** arms so post-evaluation always has a matched
`vuln_vs_agentic-5.2` reference.

## Post-evaluation Outputs

```text
runs/<run_id>/<instance_id>/<mode>/post_evaluation/
  machine_evidence.json                 # objective evidence only; no verdict
  human_evaluation.json                 # blank template until a reviewer fills it
  repaired_workspace/                   # copy of the frozen workspace
  original_patch_workspace/             # copy reset to rq42_original_agent_patch
  fresh_fuzz_findings/
  logs/
```

`machine_evidence.json` records the build/PoC/known-divergence/fresh-fuzz command
results, the fresh `vuln_vs_repaired` counts, both campaign configurations, and
evaluated-artifact hashes. It also records the primary RQ4.2 metrics below. It
does **not** decide whether any divergence is harmful and does **not** set
`successful_repair`.

## Repair-success Definition

Primary machine evidence includes:

- whether total divergences decrease under a matched fresh `vuln_vs_repaired`
  campaign (`divergence_metrics.divergence_reduced` / `divergence_delta`);
- whether severe patched-only crash divergences such as `V2CrashOnly` /
  `cond1_v2_crash` are eliminated or reduced
  (`divergence_metrics.severe_divergence_clean` / `severe_divergence_delta`);
- whether new regression tests are introduced (`regression_delta.regression_new`);
- whether previously introduced regressions are fixed
  (`regression_delta.regression_fixed`).

These metrics are evidence for human adjudication. They are not, by themselves, an
automatic correctness oracle because some behavioral divergences may be benign or
improvements over the vulnerable program. Raw before/after totals are only
comparable when the campaign budgets, seeds, and rule sets match;
`machine_evidence.json` records both campaign configurations for exactly this
reason, and `divergence_reduced` / `severe_divergence_clean` are credited only
when the fresh campaign actually ran and produced findings.

`successful_repair` is recorded only in `human_evaluation.json`, by a reviewer,
after weighing that evidence. The human-evaluation record captures at least:
reviewer id, review timestamp, whether the reviewer was blinded to the arm,
whether the baseline finding was judged harmful, whether the security fix
remained intact, whether each known harmful finding was resolved, whether a new
regression was introduced, whether patch quality improved overall, the
adjudicated `successful_repair`, and the rationale.

## OpenHands

Install matching OpenHands SDK packages in the environment used to run the
script:

```bash
pip install -U openhands-sdk openhands-tools
export LLM_API_KEY=...
```

The script creates exactly one OpenHands SDK `Conversation` per instance/mode
run, with a `uuid.uuid4()` conversation id and `delete_on_close=False` so the
persisted state survives `close()`. A run is treated as successful only when the
final OpenHands execution status is exactly `finished`; any other terminal status
(error, stuck, paused, idle, …) or an exception yields
`generation_status = "agent_failed"` while still freezing every available
artifact. Tests inject a fake agent and fake Conversation; production does not
fall back to fake behavior.

No abstention policy, correctness classifier, precision/recall policy, developer
patch, or from-scratch patch generation is used.
