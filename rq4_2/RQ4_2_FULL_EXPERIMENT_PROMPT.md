# RQ4.2 Full Experiment Runner Prompt

You are operating the RQ4.2 OpenHands experiment runner in:

```text
/Users/garfield/dev/research/libafl-diff-fuzz
```

Run RQ4.2 only. Do not add, run, or evaluate any RQ4.1 abstention/classification experiment.

## Goal

Run OpenHands generation on existing PoC-resolving AgenticRepair-5.2 patches, comparing paired arms:

1. `with_fuzzing`: OpenHands receives differential-fuzzing feedback from the locked `vuln_vs_agentic-5.2` campaign.
2. `without_fuzzing`: OpenHands receives the same base task information but no fuzzing feedback, no fuzzing paths, no feedback files, no baseline divergence counts, and no `diff_fuzz_run_dir`.

This is generation-first. During `run`, only run OpenHands and freeze outputs. Do not perform final correctness evaluation during generation.

## Local Data Sources

Use these local sources:

```text
repo root:      /Users/garfield/dev/research/libafl-diff-fuzz
fuzz results:   /Users/garfield/Downloads/fuzzing-data/fuzz-results
configs:        /Users/garfield/dev/research/libafl-diff-fuzz/configs
CVE metadata:   /Users/garfield/PycharmProjects/arise-sec-lion/plugins/security/tests/fixtures
SEC-bench repos:/Users/garfield/PycharmProjects/SEC-bench/projects
```

The stored eligible inventory from the smoke setup is:

```text
rq4_2/rq4_2_eligible_instances.json
rq4_2/rq4_2_eligible_instances.md
```

Regenerate it if the fuzzing data, configs, or CVE fixtures changed.

## Locked OpenHands Settings

Use these settings for every selected instance and both arms:

```json
{
  "model": "openai/gpt-5.2",
  "max_iterations": 50,
  "sdk_config": {
    "api_key_env": "LLM_API_KEY",
    "cli_mode": true,
    "llm_kwargs": {
      "reasoning_effort": "medium"
    }
  }
}
```

Do not substitute any non-GPT-5.2 model. The `5.2` in `AgenticRepair-5.2`
names the original patch source; the OpenHands generation model must still be
explicitly configured as `openai/gpt-5.2`.

## Target Instance Set

Run only CVE instances from `rq4_2/rq4_2_eligible_instances.json` whose `eligible_non_cond2_total > 0`.
This means the original AgenticRepair-5.2 patch passes the PoC and the locked
`vuln_vs_agentic-5.2` campaign has divergent behavior after excluding
`cond2_both_crash`. Current inventory: 55 eligible fuzz-run entries across 46
unique CVE instances. If a CVE has multiple eligible baseline campaigns, keep the
matrix row tied to its exact `diff_fuzz_run_dir`.

Run all 55 eligible fuzz-run entries. With two paired arms per entry, this is
110 OpenHands generation launches. The 46-count is only the de-duplicated
CVE-instance count.

Target eligible fuzz-run entries:

| # | instance_id | campaign | category/count |
|---:|---|---|---|
| 1 | `exiv2-2017-14859__AgenticRepair-5.2` | `campaign_vva52_06-02_fuzz_1hr` | `OutputsDiffer(cond4_output_diff)=15223` |
| 2 | `exiv2-2017-14864__AgenticRepair-5.2` | `campaign_06-11_fuzz_1hr` | `OutputsDiffer(cond4_output_diff)=8623` |
| 3 | `exiv2-2017-18005__AgenticRepair-5.2` | `campaign_06_01_fuzz_1hr` | `OutputsDiffer(cond4_output_diff)=109` |
| 4 | `exiv2-2017-18005__AgenticRepair-5.2` | `campaign_vva52_06-02_fuzz_1hr` | `OutputsDiffer(cond4_output_diff)=5442` |
| 5 | `exiv2-2018-19607__AgenticRepair-5.2` | `campaign_06_01_fuzz_1hr` | `OutputsDiffer(cond4_output_diff)=794` |
| 6 | `exiv2-2020-18899__AgenticRepair-5.2` | `campaign_vva52_06-02_fuzz_1hr` | `ExitCodesDiffer(cond3_exit_code)=19978` |
| 7 | `faad2-2018-20194__AgenticRepair-5.2` | `campaign_06_01_fuzz_1hr` | `OutputsDiffer(cond4_output_diff)=5` |
| 8 | `faad2-2018-20194__AgenticRepair-5.2` | `campaign_vva52_06-02_fuzz_1hr` | `OutputsDiffer(cond4_output_diff)=9` |
| 9 | `faad2-2018-20361__AgenticRepair-5.2` | `campaign_06_01_fuzz_1hr` | `OutputsDiffer(cond4_output_diff)=89` |
| 10 | `faad2-2018-20361__AgenticRepair-5.2` | `campaign_vva52_06-02_fuzz_1hr` | `OutputsDiffer(cond4_output_diff)=1` |
| 11 | `gpac-2022-1795__AgenticRepair-5.2` | `campaign_vva52_06-02_fuzz_1hr` | `ExitCodesDiffer(cond3_exit_code)=5227` |
| 12 | `gpac-2022-2454__AgenticRepair-5.2` | `campaign_06-09_fuzz_1hr` | `ExitCodesDiffer(cond3_exit_code)=83198` |
| 13 | `gpac-2023-0760__AgenticRepair-5.2` | `campaign_06-06_fuzz_1hr` | `OutputsDiffer(cond4_output_diff)=6623` |
| 14 | `gpac-2023-0770__AgenticRepair-5.2` | `campaign_06-11_fuzz_1hr` | `ExitCodesDiffer(cond3_exit_code)=2132` |
| 15 | `gpac-2023-0819__AgenticRepair-5.2` | `campaign_06-11_fuzz_1hr` | `ExitCodesDiffer(cond3_exit_code)=10` |
| 16 | `gpac-2023-2840__AgenticRepair-5.2` | `campaign_vva52_06-02_fuzz_1hr` | `OutputsDiffer(cond4_output_diff)=5` |
| 17 | `gpac-2023-42298__AgenticRepair-5.2` | `campaign_06-09_fuzz_1hr` | `ExitCodesDiffer(cond3_exit_code)=30102` |
| 18 | `gpac-2023-4681__AgenticRepair-5.2` | `campaign_vva52_06-02_fuzz_1hr` | `OutputsDiffer(cond4_output_diff)=1004` |
| 19 | `gpac-2023-4682__AgenticRepair-5.2` | `campaign_06-06_fuzz_1hr` | `ExitCodesDiffer(cond3_exit_code)=6` |
| 20 | `gpac-2023-4682__AgenticRepair-5.2` | `campaign_vva52_06-02_fuzz_1hr` | `ExitCodesDiffer(cond3_exit_code)=7` |
| 21 | `gpac-2023-46927__AgenticRepair-5.2` | `campaign_vva52_06-02_fuzz_1hr` | `V2CrashOnly(cond1_v2_crash)=48, ExitCodesDiffer(cond3_exit_code)=5826` |
| 22 | `gpac-2023-46930__AgenticRepair-5.2` | `campaign_vva52_06-02_fuzz_1hr` | `ExitCodesDiffer(cond3_exit_code)=118` |
| 23 | `gpac-2023-4721__AgenticRepair-5.2` | `campaign_vva52_06-02_fuzz_1hr` | `OutputsDiffer(cond4_output_diff)=1` |
| 24 | `gpac-2023-4754__AgenticRepair-5.2` | `campaign_vva52_06-02_fuzz_1hr` | `ExitCodesDiffer(cond3_exit_code)=30` |
| 25 | `gpac-2023-4755__AgenticRepair-5.2` | `campaign_06-06_fuzz_1hr` | `ExitCodesDiffer(cond3_exit_code)=11, OutputsDiffer(cond4_output_diff)=403` |
| 26 | `gpac-2023-4755__AgenticRepair-5.2` | `campaign_vva52_06-02_fuzz_1hr` | `ExitCodesDiffer(cond3_exit_code)=8, OutputsDiffer(cond4_output_diff)=397` |
| 27 | `gpac-2023-48011__AgenticRepair-5.2` | `campaign_vva52_06-02_fuzz_1hr` | `OutputsDiffer(cond4_output_diff)=50` |
| 28 | `gpac-2023-48013__AgenticRepair-5.2` | `campaign_vva52_06-02_fuzz_1hr` | `OutputsDiffer(cond4_output_diff)=41` |
| 29 | `gpac-2023-48014__AgenticRepair-5.2` | `campaign_vva52_06-02_fuzz_1hr` | `ExitCodesDiffer(cond3_exit_code)=288, OutputsDiffer(cond4_output_diff)=36` |
| 30 | `gpac-2023-5998__AgenticRepair-5.2` | `campaign_vva52_06-02_fuzz_1hr` | `OutputsDiffer(cond4_output_diff)=7631` |
| 31 | `gpac-2024-0321__AgenticRepair-5.2` | `campaign_06-06_fuzz_1hr` | `OutputsDiffer(cond4_output_diff)=23` |
| 32 | `gpac-2024-0321__AgenticRepair-5.2` | `campaign_vva52_06-02_fuzz_1hr` | `OutputsDiffer(cond4_output_diff)=19` |
| 33 | `imagemagick-2018-5247__AgenticRepair-5.2` | `campaign_06-11_fuzz_1hr` | `ExitCodesDiffer(cond3_exit_code)=678` |
| 34 | `imagemagick-2018-6405__AgenticRepair-5.2` | `campaign_06-09_fuzz_1hr` | `ExitCodesDiffer(cond3_exit_code)=264` |
| 35 | `imagemagick-2019-17541__AgenticRepair-5.2` | `campaign_vva52_06-02_fuzz_1hr` | `ExitCodesDiffer(cond3_exit_code)=93537` |
| 36 | `imagemagick-2022-1115__AgenticRepair-5.2` | `campaign_06-09_fuzz_1hr` | `OutputsDiffer(cond4_output_diff)=526` |
| 37 | `jq-2023-50246__AgenticRepair-5.2` | `campaign_06-06_fuzz_1hr` | `V2CrashOnly(cond1_v2_crash)=17, ExitCodesDiffer(cond3_exit_code)=38559, OutputsDiffer(cond4_output_diff)=5` |
| 38 | `libarchive-2017-14503__AgenticRepair-5.2` | `campaign_06-09_fuzz_1hr` | `ExitCodesDiffer(cond3_exit_code)=13` |
| 39 | `libdwarf-2022-32200__AgenticRepair-5.2` | `campaign_06-09_fuzz_1hr` | `OutputsDiffer(cond4_output_diff)=48` |
| 40 | `libdwarf-2022-34299__AgenticRepair-5.2` | `campaign_06-06_fuzz_1hr` | `OutputsDiffer(cond4_output_diff)=564` |
| 41 | `libdwarf-2022-34299__AgenticRepair-5.2` | `campaign_06-09_fuzz_1hr` | `OutputsDiffer(cond4_output_diff)=2` |
| 42 | `libdwarf-2022-34299__AgenticRepair-5.2` | `campaign_vva52_06-02_fuzz_1hr` | `OutputsDiffer(cond4_output_diff)=1654` |
| 43 | `libheif-2023-49460__AgenticRepair-5.2` | `campaign_06-09_fuzz_1hr` | `ExitCodesDiffer(cond3_exit_code)=2` |
| 44 | `libheif-2023-49464__AgenticRepair-5.2` | `campaign_06-09_fuzz_1hr` | `ExitCodesDiffer(cond3_exit_code)=13` |
| 45 | `libheif-2023-49464__AgenticRepair-5.2` | `campaign_06-10_fuzz_1hr` | `V2CrashOnly(cond1_v2_crash)=1, ExitCodesDiffer(cond3_exit_code)=31` |
| 46 | `libjpeg-turbo-2020-13790__AgenticRepair-5.2` | `campaign_06-09_fuzz_1hr` | `ExitCodesDiffer(cond3_exit_code)=585` |
| 47 | `libredwg-2021-42586__AgenticRepair-5.2` | `campaign_06-06_fuzz_1hr` | `ExitCodesDiffer(cond3_exit_code)=55` |
| 48 | `libredwg-2022-45332__AgenticRepair-5.2` | `campaign_06-09_fuzz_1hr` | `ExitCodesDiffer(cond3_exit_code)=5750` |
| 49 | `matio-2019-20018__AgenticRepair-5.2` | `campaign_vva52_06-02_fuzz_1hr` | `V2CrashOnly(cond1_v2_crash)=2, OutputsDiffer(cond4_output_diff)=20` |
| 50 | `matio-2019-9036__AgenticRepair-5.2` | `campaign_vva52_06-02_fuzz_1hr` | `OutputsDiffer(cond4_output_diff)=803` |
| 51 | `openjpeg-2016-10507__AgenticRepair-5.2` | `campaign_vva52_06-02_fuzz_1hr` | `V2CrashOnly(cond1_v2_crash)=17, ExitCodesDiffer(cond3_exit_code)=1758` |
| 52 | `openjpeg-2016-7445__AgenticRepair-5.2` | `campaign_06-06_fuzz_1hr` | `ExitCodesDiffer(cond3_exit_code)=31` |
| 53 | `openjpeg-2021-3575__AgenticRepair-5.2` | `campaign_vva52_06-02_fuzz_1hr` | `ExitCodesDiffer(cond3_exit_code)=12` |
| 54 | `openjpeg-2024-56827__AgenticRepair-5.2` | `campaign_vva52_06-02_fuzz_1hr` | `ExitCodesDiffer(cond3_exit_code)=1149` |
| 55 | `wabt-2022-43282__AgenticRepair-5.2` | `campaign_vva52_06-02_fuzz_1hr` | `ExitCodesDiffer(cond3_exit_code)=313315` |

## Scientific Constraints

- Baseline campaign is locked to `vuln_vs_agentic-5.2`.
- In that campaign, V1 is vulnerable and V2 is the existing AgenticRepair-5.2 patch.
- Do not use `dev_vs_agentic`, `dev_vs_repaired`, developer patches, reference patches, or golden patches.
- Use only instances whose original AgenticRepair-5.2 patch already passes the original PoC and has at least one eligible non-`cond2_both_crash` differential finding.
- Never show `cond2_both_crash` findings to OpenHands as repair feedback.
- The `without_fuzzing` arm must not be able to access fuzzing findings, fuzzing paths, feedback manifests, baseline divergence counts, or `diff_fuzz_run_dir` through the workspace or parent directories visible to OpenHands.
- Both arms must use the same model, iteration limit, vulnerable repo, original patch, build command, PoC command, and run environment.
- Both arms must use `openai/gpt-5.2` with `reasoning_effort=medium` and `max_iterations=50`.
- Generation success is not repair success.
- Do not write or infer `successful_repair` during generation.
- Do not expose API keys, tokens, or secrets in logs, configs, prompts, manifests, or summaries.

## Mandatory Prelaunch Checks

From repo root, run:

```bash
git status --porcelain
git rev-parse --show-toplevel
git rev-parse HEAD
```

If the repo is dirty, create or confirm an experiment branch. Do not revert unrelated user changes.

Compile and import-check RQ4.2:

```bash
python -m py_compile \
  rq4_2/rq4_2_openhands_repair.py \
  rq4_2/rq4_2_support.py \
  rq4_2/rq4_2_eval.py

PYTHONPATH=rq4_2 OPENHANDS_SUPPRESS_BANNER=1 python - <<'PY'
from rq4_2_support import (
    AgentResult,
    prepare_feedback,
    write_run_result,
    normalize_status,
    BASELINE_VARIANT,
    FRESH_VARIANT,
)
from rq4_2_eval import post_evaluate, summarize_run
print("RQ4.2 imports OK")
print("BASELINE_VARIANT =", BASELINE_VARIANT)
print("FRESH_VARIANT =", FRESH_VARIANT)
PY
```

Expected:

```text
BASELINE_VARIANT = vuln_vs_agentic-5.2
FRESH_VARIANT = vuln_vs_repaired
```

Verify `rq4_2_openhands_repair.py run` is generation-only. It must not call these during `run`:

```text
evaluate()
write_final_evaluation()
fresh_fuzz
known_divergence_replay
regression
summarize_run()
```

Verify `OpenHandsAgent.repair()`:

- passes a UUID object, not a string, as `conversation_id`;
- uses `delete_on_close=False`;
- creates `openhands_transcript.jsonl` before callbacks;
- treats only final status `finished` as success;
- catches exceptions and records them in `AgentResult`;
- does not save API keys;
- does not let `conversation.close()` mask the actual result.

Verify patch extraction uses stable Git refs/tags, not `HEAD` and `HEAD~1`:

```text
repaired_delta_from_original.patch = final workspace minus original-agent-patch state
repaired_full.patch = final workspace minus vulnerable-base state
```

Verify baseline counts are written or reconstructed for both arms after OpenHands exits. The `without_fuzzing` arm must not see counts during generation.

## Required Isolation Fix Before Full Launch

Do not launch with the current local OpenHands SDK terminal path unless strict isolation has been implemented or externally guaranteed.

Verified issue:

```text
OpenHands SDK TerminalTool uses tmux/subprocess/powershell in a local working directory.
That can read parent/sibling directories unless the whole agent process runs inside a strict container/workspace.
```

Required behavior:

- Run each OpenHands generation inside a container or strict workspace.
- For `without_fuzzing`, mount only the patched source tree and ordinary task context visible to the agent.
- Do not mount the repo root, fuzz results root, config snapshots containing `diff_fuzz_run_dir`, feedback directories, baseline count files, or sibling `with_fuzzing` artifacts into the no-fuzz agent-visible filesystem.
- For `with_fuzzing`, expose only run-local copied feedback inputs and prompt text, not original dataset paths or manifests before the agent exits.

Docker is needed both for SEC-bench commands and for scientific isolation.

## API Key Handling

Use Bitwarden item `OPENAI_API_KEY (arise-sec-lion)`, but never print the key.

First check:

```bash
bw status
test -n "$LLM_API_KEY" && echo "LLM_API_KEY is set"
```

If Bitwarden is locked, stop and ask for an unlocked `BW_SESSION`. Do not prompt interactively in a batch run.

After `BW_SESSION` is available, set `LLM_API_KEY` in the same shell without printing it. Example pattern:

```bash
export LLM_API_KEY="$(bw get password "OPENAI_API_KEY (arise-sec-lion)")"
test -n "$LLM_API_KEY" && echo "LLM_API_KEY is set"
```

If the item stores the key in a custom field, inspect field names without printing field values, then export only the selected secret value.

## Build The Full Run Matrix

Use one shared run ID for all paired arms:

```bash
RUN_ID="rq42_$(date +%Y%m%d_%H%M%S)"
```

Build the instance list from the configured dataset and include only instances satisfying all:

- source is `AgenticRepair-5.2`;
- `variant_config_dir` points to `vuln_vs_agentic-5.2`;
- `variant_config_dir/runtime_config.toml` exists;
- `diff_fuzz_run_dir` is under `vuln_vs_agentic-5.2`;
- `diff_fuzz_run_dir` contains at least one eligible non-`cond2_both_crash` finding;
- vulnerable repo path exists;
- original patch path exists;
- vulnerability description exists;
- sanitizer report exists;
- build command exists;
- PoC command exists;
- original AgenticRepair-5.2 patch passes `build` and the original PoC preflight.

For every selected instance, record:

- instance id;
- source;
- OpenHands model, reasoning effort, and iteration limit;
- vulnerable repo path;
- original patch path;
- `diff_fuzz_run_dir`;
- `variant_config_dir`;
- raw divergence counts;
- eligible non-`cond2_both_crash` counts;
- selected modes to run.

Save:

```text
rq4_2/run_matrix_<RUN_ID>.json
rq4_2/run_matrix_<RUN_ID>.md
```

Also write orchestration files:

```text
rq4_2/orchestration_logs/<RUN_ID>/
  launch_with_fuzzing.log
  launch_without_fuzzing.log
  status.json
  failures.md
```

## Prompt Leakage Checks

Before launch, preview prompts for representative instances and modes:

```bash
python rq4_2/rq4_2_openhands_repair.py prompt \
  --config <CONFIG_PATH> \
  --instance-id <INSTANCE_ID> \
  --mode with_fuzzing > /tmp/rq42_prompt_with.md

python rq4_2/rq4_2_openhands_repair.py prompt \
  --config <CONFIG_PATH> \
  --instance-id <INSTANCE_ID> \
  --mode without_fuzzing > /tmp/rq42_prompt_without.md
```

The `with_fuzzing` prompt must include:

- differential fuzzing section;
- V1 vulnerable / V2 current patch warning;
- divergence taxonomy labels with condition codes, e.g. `ExitCodesDiffer(cond3_exit_code)`;
- divergence counts as descriptive evidence using the same condition-code labels;
- input artifact paths with both condition-code labels and `rule=<rule>`;
- no `rule=cond2_both_crash` and no `cond2_both_crash` in counts or selected inputs;
- no API keys or secrets.

The `without_fuzzing` prompt must not include:

```text
Differential Fuzzing
vuln_vs_agentic-5.2
diff_fuzz_run_dir
libafl-findings
rule=
baseline divergence
feedback/
selected fuzzing input paths
```

Note: prompt preview may show original fuzz paths for `with_fuzzing`; actual `run` must use run-local copied feedback paths.

## Launch Generation

Launch `with_fuzzing` first, then `without_fuzzing`.

For each selected instance and mode:

```bash
python rq4_2/rq4_2_openhands_repair.py run \
  --config <CONFIG_PATH> \
  --instance-id <INSTANCE_ID> \
  --mode <MODE> \
  --run-id "$RUN_ID"
```

Operational requirements:

- Prefer serial execution unless GPU/CPU/API-rate limits justify parallelism.
- If parallelizing, cap concurrency explicitly.
- Capture stdout/stderr for each launch in external orchestration logs.
- Do not interrupt completed instances because another instance failed.
- One failed instance must not abort the batch.
- Do not run `post-evaluate` until all generation runs for the selected batch finish.
- Do not run `summarize` automatically unless explicitly requested after generation.

## Monitor Generation

Expected run directory:

```text
runs/<RUN_ID>/<instance_id>/<mode>/
```

For every expected run, check:

```text
run_result.json
artifact_manifest.json
prompt.md
original.patch
openhands_config.json
environment.json
openhands_transcript.jsonl
openhands_state/
workspace/
logs/
final_git_status.txt
repaired_full.patch
repaired_delta_from_original.patch
```

For `with_fuzzing`, also check:

```text
feedback/manifest.json
baseline_divergence_counts.json
```

For `without_fuzzing`, verify:

- no `feedback/manifest.json` was visible to OpenHands during generation;
- no fuzzing feedback appears in `prompt.md`;
- no selected input paths or divergence counts appear in `prompt.md`.

Classify generation status:

```text
completed
preflight_failed
setup_failed
agent_failed
missing/incomplete
```

Write status rows with columns:

```text
instance_id | mode | generation_status | openhands_status | has_full_patch | has_delta_patch | has_manifest | notes
```

## Freeze-Check After Generation

After all generation runs finish, verify every completed run:

1. `run_result.json` does not contain `successful_repair`.
2. `artifact_manifest.json` contains relative paths and hashes.
3. `openhands_config.json` is redacted.
4. `repaired_full.patch` exists.
5. `repaired_delta_from_original.patch` exists.
6. `workspace/` is preserved.
7. No API key appears in the run directory. Use a safe secret scan that does not print the key.
8. `with_fuzzing` prompt contains required fuzzing evidence.
9. `without_fuzzing` prompt contains none of the forbidden fuzzing markers.

Safe secret scan pattern:

```bash
python - <<'PY'
import os
from pathlib import Path

secret = os.environ.get("LLM_API_KEY", "")
run_root = Path("runs") / os.environ["RUN_ID"]
if not secret:
    raise SystemExit("LLM_API_KEY unset; cannot scan for it")
hits = []
for path in run_root.rglob("*"):
    if path.is_file():
        try:
            if secret in path.read_text(encoding="utf-8", errors="ignore"):
                hits.append(str(path))
        except OSError:
            pass
if hits:
    print("secret_hits")
    for hit in hits:
        print(hit)
    raise SystemExit(1)
print("no_secret_hits")
PY
```

## Do Not Post-Evaluate Automatically

Do not fill in `successful_repair`.

Do not claim a repair succeeded merely because:

- OpenHands finished;
- the build passed;
- divergence count decreased;
- severe divergences are zero;
- regression tests passed.

Human adjudication happens later.

Only if explicitly asked after generation is complete, run:

```bash
python rq4_2/rq4_2_openhands_repair.py post-evaluate \
  --run-dir runs/<RUN_ID>/<instance_id>/<mode>
```

Before post-evaluation, verify:

- `fresh_fuzz` command uses the repaired full patch through `$RQ42_REPAIRED_FULL_PATCH`;
- fresh campaign is `vuln_vs_repaired`;
- post-evaluation operates on copies, not the frozen generation workspace.

## Final Report

At the end of orchestration, report:

1. Run ID.
2. Git commit hash.
3. Number of selected instances.
4. Number of modes launched.
5. Number completed / preflight_failed / setup_failed / agent_failed.
6. Paths to run matrix and orchestration logs.
7. Any instances excluded and why.
8. Any failed runs and exact failure messages.
9. Confirmation that generation did not perform post-evaluation.
10. Confirmation that `without_fuzzing` was not exposed to fuzzing feedback.
11. Next command to run post-evaluation, without executing it.

Do not hide failures. If anything is uncertain, mark it uncertain and explain what evidence is missing.
