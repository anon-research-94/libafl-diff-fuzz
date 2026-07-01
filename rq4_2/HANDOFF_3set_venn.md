# HANDOFF — RQ4.2 3-Set Venn (Figure 5 extension)

Captures the full context for extending the paper's Figure 5 from a 2-set to a 3-set Venn by
adding an agent-generated-test-failure set. Self-contained for a fresh agent.

# Goal

## Problem
Figure 5 is a 2-set Venn (DiffFuzzer divergence ∩ existing-regression). A reviewer noted the
paper cites LLM/mutation test-augmentation work but never compares to it empirically. The first
attempt at a third set was degenerate: the old prompt asked for PoC/crash tests (fail on
vulnerable), so the set could never fire (agent_generated_total = 0 — a forced artifact, not a
finding).

## Target State
A correct, defensible **3-set Venn over the 402 patch evaluations**: A = DiffFuzzer divergence,
B = existing-regression failure, **C = agent-generated-test failure**. C = an LLM agent generates
functional regression tests once per CVE against the vulnerable baseline (before any patch); a
patch ∈ C iff a retained test goes pass→fail after the patch.

## Success Criteria
- C has **no false positives** (a non-compiling/timed-out patch must NOT count as C).
- Universe and sets A,B stay identical to the paper (128 / 22 / 16).
- Headline region **A ∖ (B ∪ C)** (divergences neither test set catches) computed honestly.
- Reproducible end-to-end via `rq4_2/scripts/run_pilot.sh full`.

# Research

- **Universe = 402 = 67 CVEs (with runnable regression suites) × 6 sources**: dev_patch=Developer,
  model_patch=SEC-bench, agenticrepair_gpt-5.2/-mini, smola_gpt-5.2/-mini.
- **Panel reproduces paper Fig 5(a) exactly** (`agent_generated_tests_prep_20260629_132350/targets/full_panel.jsonl`):
  fuzz_divergent=128, regression_failed=22, A∩B=16, fuzz-only=112, reg-only=6. Per-source regression
  matches Table III (dev 0, SEC-bench 1, AR-5.2 10, AR-mini 6, smola-5.2 2, smola-mini 3).
- **Set C spec** (paper-analog of B): generate vs vulnerable baseline; retain only tests that PASS
  on baseline (= `vulnerable_success`); exclude PoC-asserting tests (= the functional prompt);
  pass→fail after patch. Paper flaky-filters B with a 10× rerun; our harness runs once.
- **Code architecture** (`rq4_2/scripts/run_agent_generated_tests_experiment.py`): subcommands
  `prepare|generate|evaluate|analyze|all`. `generate` (OpenHands/GPT-5.2, ≤50 turns) and
  `evaluate` (mechanical: build vuln + each patched variant, run `agent_tests/run_generated_tests.sh`,
  compare) are decoupled — eval is re-runnable on existing generation with NO key. A generated
  runner does **build + test in one script**, so a nonzero exit alone cannot distinguish
  "patch didn't compile" from "test caught a regression".
- **Secret handling:** the key never touches code or disk. `generate_command` calls
  `resolve_api_key(args)` which uses `LLM_API_KEY` if already exported, else fetches the bw item
  `OPENAI_API_KEY (arise-sec-lion)` (`bw get password`) into the process env at point of use —
  never logged, never written to a file. Requires an unlocked vault (`export BW_SESSION=$(bw unlock --raw)`).
  `container_openhands_agent.py:44` consumes it via `os.getenv(api_key_env)`; the experiment passes
  only the env-var NAME. Override the item with `--bw-item`.
- **Caches:** `--existing-repo-root` default `/private/tmp/rq42_input_repos/rq42_full_gpt52_20260627_040001`
  (pre-checked-out vuln repos for non-mirror projects); work-root `/private/tmp/rq42_agent_generated_tests`
  (source_cache/checkouts + git mirrors). Persistent snapshot `~/rq42_cache_persist/`; `run_pilot.sh`
  auto-restores after a `/private/tmp` wipe.
- **Toolchain:** macOS, `env bash` = 5.3 (empty-array `"${arr[@]}"` under `set -u` is safe);
  `autoreconf/autoconf/automake/glibtoolize` present, `libtoolize` is `glibtoolize`.
- **The blocker:** generation needs `LLM_API_KEY`; `bw` unlock needs a real TTY and the Claude
  Bash/`!` shells are non-TTY, and env does not persist across tool calls — so ONLY the user can
  launch generation, from a real terminal.

# Plan

## Decisions
- **C criterion (conservative, no false positives):**
  `agent_evaluable := tests generated ∧ vuln builds & all tests pass ∧ patch applies ∧ patched BUILT`;
  `agent_generated_failure := agent_evaluable ∧ patched test phase FAILED (not build_failed, not timed_out)`.
  Build failures / timeouts / anything not positively a test failure are EXCLUDED (`unknown`), never counted.
- **Build/test classifier** from saved logs: DEFINITIVE build errors (compiler/linker/cmake/configure;
  line-only col ok; broad extensions) → build_failed; else TEST-reached markers (`FAIL:`, `not ok`,
  `tests failed`, AssertionError…) → built; else AMBIGUOUS bare `make/ninja *** Error` → build_failed;
  else unknown. Ordering matters: a `make check` test failure must NOT be read as a build failure
  (that would inflate the headline). Logs read HEAD+TAIL (terminal `make Error` not truncated).
- **Autotools bootstrap** runs AFTER patch application, per variant (`autogen.sh` NOCONFIGURE →
  `autoreconf -fi`, `LIBTOOLIZE=glibtoolize` on macOS); no-op for cmake / committed-configure.
- **Universe stays 402**; non-evaluable rows resolve to C=False but are reported via
  `agent_evaluable_total` + dropout buckets; SVG annotated "agent set scored over N evaluable of 402".
- **Do NOT change the generation prompt.** A prompt change can't be tested without the key and
  generation is one-shot; keep the proven functional prompt. (Codex recommended an exit-code/sentinel
  contract for exact classification — deferred; would require regeneration.)
- **Do NOT inflate C.** A small C with a large A∖(B∪C) IS the paper's thesis (even LLM-augmented
  tests are insufficient; differential fuzzing catches the rest). Honest result either way.
- **`run_pilot.sh full`** passes `--test-timeout-sec 1800` (heavy projects rebuild per variant under load).

## Remaining Steps
- **USER (only they can): launch generation** in a real terminal — unlock the vault, then run:
  `export BW_SESSION=$(bw unlock --raw); cd /Users/garfield/dev/research/libafl-diff-fuzz && rq4_2/scripts/run_pilot.sh full`.
  The script fetches the OpenAI key from bw itself; the fixed harness makes `all`
  (generate→evaluate→analyze) produce the correct 3-set Venn directly.
- On completion: run `rq4_2/scripts/audit_agent_set.py <run_dir>` (no-false-positive safety net);
  convene a fresh 3-subagent verdict on the numbers; fill the `<<FULL>>` placeholders in
  `rq4_2/RESULTS_3set_venn_DRAFT.md`; deliver final Venn + analysis.
- Optional rigor (needs regeneration / more eval): runner exit-code+sentinel contract for exact
  build/test split; 10×-rerun flaky filter for C to match B.

# Progress

- Verified the panel reproduces the paper exactly (128/22/16; per-source matches Table III).
- Confirmed the contamination bug with evidence: in the pilot all 4 `agent_generated_failure=True`
  rows were exiv2 LLM-repair patches that failed to compile (`futils.cpp:56:14: error: ...` →
  `make Error 2` → `exiv2 binary not found`) — 100% false-positive C.
- Confirmed the autotools bug: libplist runner calls `$ROOT_DIR/configure` but a pristine checkout
  has no generated `configure` → exit 127 on all 6 rows.
- Implemented eval-phase fixes in `run_agent_generated_tests_experiment.py`: `classify_build_status`
  (DEFINITIVE/AMBIGUOUS/TEST patterns, head+tail read), `bootstrap_autotools` (post-patch, per
  variant), new criterion + `agent_evaluable`, `truthy()` on panel fields, new CSV columns,
  evaluability diagnostics in `set_counts`, completeness/duplicate checks in `analyze`, removed the
  `materialize` `build/` strip (was deleting checked-in source, e.g. libarchive), SVG annotation.
- Validated: `py_compile` OK; classifier unit tests 15/15 incl. the reviewer's adversarial cases
  (compiler-line-only+ninja → build_failed; `make check` FAILED → built; TAP `not ok` → built;
  segfault → unknown) + all real exiv2 pilot logs.
- Pilot re-eval (`evaluate`+`analyze` on existing 3-CVE generation, no key): C 4→**0** (legitimate),
  baseline pass 18/18 after autotools fix, agent-evaluable 14/18 (4 exiv2 excluded: patch didn't
  compile), fuzz_total 11, fuzz-only 10. Backup of the old contaminated CSV kept.
- Consulted Codex (independent RCA + classifier design) and an independent diff reviewer
  (verdict SOUND-WITH-NITS); resolved every finding (false-positive ordering, make/ctest test-failure
  misclassification, log truncation, partial-C reporting) and re-validated.
- Added `rq4_2/scripts/audit_agent_set.py`; tuned `run_pilot.sh full`; drafted
  `rq4_2/RESULTS_3set_venn_DRAFT.md`.
- Added `resolve_api_key` so generation fetches the key from the bw item
  `OPENAI_API_KEY (arise-sec-lion)` at point of use (env-var override preserved); updated
  `run_pilot.sh` to require an unlocked vault (`BW_SESSION`) rather than a manual `LLM_API_KEY`
  export. Tested no-op (env set) and locked-vault (clear error, no leak) paths.

# Others

## File map
| What | Path |
|---|---|
| Experiment script (generation unchanged; eval/analyze fixed) | `rq4_2/scripts/run_agent_generated_tests_experiment.py` |
| Launch helper | `rq4_2/scripts/run_pilot.sh` (`full` / `signal <id>` / `snapshot`) |
| Post-hoc C false-positive audit | `rq4_2/scripts/audit_agent_set.py` |
| Result analysis (draft, `<<FULL>>` pending) | `rq4_2/RESULTS_3set_venn_DRAFT.md` |
| Dataset (402 evals over 67 CVEs) | `rq4_2/agent_generated_tests_prep_20260629_132350/targets/full_panel.jsonl` |
| Pilot run (corrected, proof) | `rq4_2/agent_generated_tests_runs/ag_func_pilot/` (`analysis/` has Venn SVG + report) |
| Paper | `~/Downloads/ICSE_differential_fuzzing.pdf` (Fig 5 p9, Table III p8) |

## Run-time facts
- Codex diagnosis thread: `019f170b-c9c6-7e70-bca4-513ef3e8a303`.
- Pilot corrected Venn: fuzz=11, reg=1, agent=0, evaluable=14/18, fuzz-only=10.
- Expected full-run shape: A=128, B=22; C modest; headline A∖(B∪C) ≤ 112.
