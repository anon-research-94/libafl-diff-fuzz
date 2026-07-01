# Agent-Generated Tests Experiment

- output: `/Users/cheshire/dev/libafl-diff-fuzz/rq4_2/agent_generated_tests_runs/ag_func_20260630_105119`
- patch evaluations: `402`
- DiffFuzzer total: `128`
- existing regression total: `22`
- agent-generated total: `0`
- agent-evaluable (built+baseline-passed): `163`

## Claim region

- fuzz-only (DiffFuzzer ∖ existing ∖ agent) = `112` of `128` fuzzing divergences caught by neither test set

## Agent-test evaluability (why rows fell out of set C)

| bucket | count |
| --- | ---: |
| `patched_build_failed` | 15 |
| `patched_unknown` | 0 |
| `patched_timeout` | 0 |
| `vuln_baseline_failed` | 110 |
| `patch_failed` | 0 |
| `missing_generated_tests` | 114 |

## 3-set Venn

| region | count |
| --- | ---: |
| `fuzz_only` | 112 |
| `regression_only` | 6 |
| `agent_generated_only` | 0 |
| `fuzz_and_regression_only` | 16 |
| `fuzz_and_agent_generated_only` | 0 |
| `regression_and_agent_generated_only` | 0 |
| `all_three` | 0 |
| `none` | 268 |

## By Source

| source | fuzz | regression | agent | all_three |
| --- | ---: | ---: | ---: | ---: |
| Developer | 18 | 0 | 0 | 0 |
| SEC-bench | 15 | 1 | 0 | 0 |
| AgenticRepair+5-mini | 27 | 6 | 0 | 0 |
| AgenticRepair+5.2 | 34 | 10 | 0 | 0 |
| smola+5-mini | 15 | 3 | 0 | 0 |
| smola+5.2 | 19 | 2 | 0 | 0 |
