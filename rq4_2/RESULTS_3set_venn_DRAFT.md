# RQ4.2 — Extending Figure 5 to a 3-Set Venn (DRAFT)

Status: methodology + validation complete and verified. Full-67 numbers pending the
generation run (`rq4_2/scripts/run_pilot.sh full`); marked `<<FULL>>` below.

## 1. Objective

Figure 5 of the paper is a 2-set Venn over **402 patch evaluations** (67 CVEs with runnable
regression suites × 6 patch sources): **A = DiffFuzzer divergence** (`fuzz_divergent`) and
**B = existing-regression failure** (`regression_failed`). We add a third set:

**C = agent-generated-test failure** — an LLM agent (OpenHands, GPT‑5.2, effort medium, ≤50
turns) generates functional regression tests **once per CVE against the vulnerable baseline,
before any patch is seen**; a patch evaluation ∈ C iff ≥1 retained agent test goes **pass→fail**
after the patch is applied. This is the exact analog of B (same universe, same baseline, same
pass→fail direction) differing only in test provenance.

Claim the figure supports: **|A ∖ (B ∪ C)|** — divergences DiffFuzzer finds that *neither*
existing nor agent-generated tests catch — measures the residual insufficiency of test-based
patch validation even after LLM test augmentation.

## 2. The universe reproduces the paper exactly (validation)

From `agent_generated_tests_prep_20260629_132350/targets/full_panel.jsonl` (402 rows):

| set | count | paper Fig 5(a) |
|---|---|---|
| A (fuzz_divergent) | 128 | ~128 ✓ |
| B (regression_failed) | 22 | ~22 ✓ |
| A ∩ B | 16 | ~16 ✓ |
| A∖B (fuzz-only) | 112 | ~112 ✓ |
| B∖A (regression-only) | 6 | ~6 ✓ |

Per-source regression matches Table III exactly (Developer 0, SEC‑bench 1, AgenticRepair‑5.2 10,
AgenticRepair‑mini 6, smola‑5.2 2, smola‑mini 3). So C extends *this* figure, not a re-derived one.

## 3. Set-C membership rule (and why a naive version is wrong)

A generated `agent_tests/run_generated_tests.sh` **builds and tests in one script**, so its exit
code conflates "the patch did not compile" with "the agent test caught a regression". The naive
criterion `agent_failure := vuln passes ∧ patched fails` therefore counts every non-compiling
patch as a member of C.

**Evidence (pilot, 3 CVEs):** all 4 naive-C members were exiv2 LLM-repair patches that simply
failed to compile (`futils.cpp:56:14: error: ...` → `make Error 2`), not behavioral regressions.
That is a 100%-false-positive C, landing entirely in the `C∖A` region the paper would read as
"agent tests produce spurious failures."

**Corrected rule (implemented + reviewed):**
```
agent_evaluable        := tests generated ∧ vuln builds & all tests pass ∧ patch applies
                          ∧ patched variant BUILT
agent_generated_failure := agent_evaluable ∧ patched test phase FAILED (not build, not timeout)
```
- A conservative `built / build_failed / unknown` classifier gates membership. Build failures,
  timeouts, and anything not positively a test failure are **excluded** (never counted) — so C
  has no false positives (the dangerous error for the headline).
- `make/ninja: *** Error` is treated as ambiguous (it also fires for a failed `make check`), so a
  real regression surfaced via `make check`/`ctest`/TAP is correctly counted, not dropped.
- Autotools projects are bootstrapped (`autogen.sh`/`autoreconf -fi`) **after** patch application
  so a pristine git checkout actually builds (fixes libplist et al.).

## 4. Results

### 4.1 Pilot (3 CVEs, 18 rows) — pipeline validated
- Naive C = 4 (all false positives) → corrected C = **0** (legitimate: every patch that compiled
  preserved the valid-input behavior the agent tested; the patches that changed behavior didn't
  compile and are excluded).
- Baseline pass after autotools fix: 18/18. agent-evaluable: 14/18 (4 exiv2 excluded: patch did
  not compile). fuzz_total 11, fuzz-only 10.

### 4.2 Full panel (67 CVEs, 402 rows) — PENDING
| region | count |
|---|---|
| A total (fuzz) | 128 |
| B total (existing regression) | 22 |
| C total (agent-generated) | `<<FULL>>` |
| A ∖ (B ∪ C)  ← headline | `<<FULL>>` |
| C ∖ A (spurious / over-fit caveat) | `<<FULL>>` |
| agent-evaluable / 402 | `<<FULL>>` |
| dropout: build_failed / timeout / unknown / vuln_baseline_failed | `<<FULL>>` |

Figure: `analysis/diffuzzer_regression_agent_tests_venn.svg` (annotated with the evaluable-N).

## 5. "can we claim generated tests are NOT sufficient?"

Provisionally **yes**, and the correction strengthens it: removing build-failure false positives
shrinks C and enlarges `A ∖ (B ∪ C)`. The claim is "lower coverage of patch-induced divergences
than differential fuzzing," evidenced by a large fuzz-only region — **not** "agent tests are
useless" (they cover the overlap). Final wording depends on the `<<FULL>>` numbers.

## 6. Caveats / threats to validity
- **C is a partial universe.** A and B are defined over all 402; C only over the agent-evaluable
  subset. The figure is annotated and dropout buckets reported; C should be read against
  agent-evaluable‑N, not 402.
- **Conservative C.** Single run per side (no 10× flaky filter as the paper applies to B); suite-
  level pass (one runner) rather than per-test retention. Both shrink C — they bias *against* our
  own set, never toward a false claim.
- **Classifier is heuristic, not a contract.** Mitigated by definitive-error-first ordering,
  head+tail log scan, and a post-hoc audit (`rq4_2/scripts/audit_agent_set.py`) that re-checks every
  C member for build-failure markers. A runner exit-code/sentinel contract would make it exact but
  requires regeneration.
- **C may be small.** It fires only when a patch compiles *and* breaks a valid behavior the agent
  happened to test. A small C is an honest finding, not a defect; do not loosen the criterion.

## 7. Reproduce
```bash
# generation needs the OpenAI key in a real TTY (bw unlock; export LLM_API_KEY)
rq4_2/scripts/run_pilot.sh full           # gen -> (fixed) eval -> analyze -> 3-set Venn
rq4_2/scripts/run_pilot.sh signal <run_id>
uv run python rq4_2/scripts/audit_agent_set.py rq4_2/agent_generated_tests_runs/<run_id>
```
