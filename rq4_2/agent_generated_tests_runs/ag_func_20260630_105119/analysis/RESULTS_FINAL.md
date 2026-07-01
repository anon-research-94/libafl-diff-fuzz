# RQ4.2 — 3-set Venn results (ag_func_20260630_105119)

Evaluated **402/402** patch evaluations. Agent-evaluable universe: **163** (40% of evaluated).

## Headline

| metric | over 402 (generous) | over evaluable (defensible) |
| --- | ---: | ---: |
| A — DiffFuzzer divergence | 128 | 45 |
| B — existing regression | 22 | 6 |
| C — agent-generated failure | 0 | 0 |
| **A∖(B∪C) — fuzz-only** | **112** | **42** |
| C∖A — agent finds, fuzz misses | 0 | 0 |
| A∩B∩C | 0 | 0 |

## Generation (agent test production)

- CVEs: 67 | with usable tests: 48 | status: {'finished': 37, 'error': 25, 'runner_failed': 5}

## Eval status breakdown

- completed: 163
- missing_generated_tests: 114
- vuln_baseline_failed: 110
- patched_build_failed: 15

## Evaluable coverage by project

| project | evaluable / rows |
| --- | ---: |
| exiv2 | 9/24 |
| gpac | 52/138 |
| imagemagick | 12/36 |
| jq | 6/6 |
| libarchive | 6/6 |
| libdwarf | 0/12 |
| libheif | 0/12 |
| libplist | 6/6 |
| libredwg | 18/30 |
| matio | 6/12 |
| mruby | 12/78 |
| njs | 30/36 |
| wabt | 6/6 |

## Captured tool output

### sanity_checks
```
== Correctness / degeneracy gates ==
[PASS] panel reproduces paper Fig5 (fuzz=128, reg=22): fuzz=128 reg=22
[PASS] vuln-baseline pass not degenerate (>30%): 178/402 = 44%  (old degenerate run was 3.5%)
[FAIL] agent-evaluable coverage reasonable (>50%): evaluable=163/402
[PASS] no build-fail false positives in C: 0 C members without patched_build_status=built

== Hypothesis (happy path) ==
[HAPPY] happy path: fuzz-only is the majority of fuzz divergences: fuzz_only(A∖(B∪C))=112/128 = 88%; agent C total=0, C∖A=0

VERDICT: INVESTIGATE — do not publish these numbers
```

### audit_agent_set
```
set C members (agent_generated_failure=True): 0
suspected false positives (definitive build marker in patched log): 0
note: C is empty — nothing to audit (and nothing to overclaim).
```

## Figures

- `analysis/figure5_3set_venn.pdf` — over 402 (annotated with evaluable-N)
- `analysis/figure5_3set_venn_evaluable.pdf` — dropout-corrected (the honest figure)

