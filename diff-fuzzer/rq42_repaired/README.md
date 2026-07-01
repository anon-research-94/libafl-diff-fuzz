# RQ4.2 Repaired-Patch Fuzzing Configs

Turns the OpenHands RQ4.2 repaired patches into `vuln_vs_repaired` differential-fuzzer
variant configs and fuzzes them. Two arms per CVE:

- `rq4-oh-5.2-fuzz`   — repair generated WITH differential-fuzzing feedback (arm A)
- `rq4-oh-5.2-nofuzz` — repair generated WITHOUT it (arm B)

v1 = unpatched vulnerable, v2 = repaired patch. 1 hour per job.

## What was generated

From the `rq42_full_gpt52_20260627_040001` experiment: 42 instances → **35 CVEs**
after deduping recurring CVEs to their newest campaign by date (see
`dedup_manifest.json`). Each CVE × 2 arms = **70 variants**, all derived from the
CVE's existing `vuln_vs_agentic-5.2` base via `configs/create_variant.py`.

- All 70 created; **0 markerless**, 0 missing patches, 0 errors.
- `validate_configs.py`: 0 errors on the new variants.
- **9 CVEs have byte-identical arms** (repair was the same with/without fuzzing
  feedback): gpac-2022-1795, gpac-2023-46927, gpac-2023-46930, gpac-2023-48011,
  gpac-2023-48014, gpac-2024-0321, libdwarf-2022-32200, libdwarf-2022-34299,
  matio-2019-9036. Both arms are still fuzzed (kept for experimental symmetry); see
  the `identical_arms` flag in `generation_report.{md,jsonl}`.

Per-CVE results, marker counts, and kept-campaign provenance are in
`generation_report.md` / `generation_report.jsonl`.

## Regenerate the configs

    conda run -n diff-fuzzer python diff-fuzzer/rq42_repaired/make_repaired_configs.py \
        --instances /path/to/rq42_full_gpt52_20260627_040001/instances

Idempotent. Writes patch files + `vuln_vs_rq4-oh-5.2-{fuzz,nofuzz}/` variant dirs under
`configs/<proj>/<proj>-<cve>/`, plus `subset_rq42_repaired.txt`,
`dedup_manifest.json`, and `generation_report.{md,jsonl}` here.

## Batch smoke test first (recommended before the full campaign)

The shared `diff-fuzzer/smoke_test/smoke_batch.sh` has a hardcoded variant allowlist
that excludes these new variants, so this folder ships its own copy scoped to them:
`smoke_batch_rq42.sh`. Each (CVE, variant) runs `smoke_driver.py` — fresh container,
build v1/v2, ~60s fuzz, 7 checks (build, PoC behavior, marker-firing, corpus growth).

    bash diff-fuzzer/rq42_repaired/smoke_batch_rq42.sh --dry-run     # list jobs (expect 70)
    bash diff-fuzzer/rq42_repaired/smoke_batch_rq42.sh               # all 35 CVEs (default subset)
    bash diff-fuzzer/rq42_repaired/smoke_batch_rq42.sh --parallel 4  # tune concurrency

Defaults to `subset_rq42_repaired.txt`; pass a different CVE-list file as the first
arg to smoke a subset. Per-variant logs + a JSONL results file land under
`${DFW_SMOKE_LOG_ROOT:-/tmp/rq42_smoke_<MM-DD>}`; the run ends with a PASS/FAIL/ERROR
summary per CVE. Same run-machine prereqs as the campaign (bash 4+, Docker, fuzzer
binary). Override `FUZZER_BIN`, `DFW_CONFIGS_DIR`, `DFW_SMOKE_DRIVER`, `PYTHON_CMD`
if the run-machine layout differs.

## Run the campaign (on the bash-4 + Docker machine)

The campaign script needs bash 4+ (it uses `wait -n` and associative arrays) and a
Docker host with the prebuilt fuzzer and the secb images — it does NOT run on a
bash-3.2 macOS host. Validate the job list first:

    bash diff-fuzzer/rq42_repaired/run_2026-06-27_rq42_repaired_campaign.sh --dry-run

Expected: **70 jobs** (35 CVEs × 2 variants). Then run it for real:

    bash diff-fuzzer/rq42_repaired/run_2026-06-27_rq42_repaired_campaign.sh

Each job runs the existing `diff-fuzzer/run_campaign.sh` (fresh container → build
v1/v2 → fuzz `max_seconds=3600` → collect findings). Results land at
`${DFW_RESULTS_ROOT}/<proj>/<proj>-<cve>/<variant>/06_27_fuzz_1h/`.

### Run-machine knobs (env overrides)

- `MAX_CONCURRENT` — parallel jobs (default 6); tune to RAM/cores (each job builds +
  runs two ASAN processes). ~70 jobs × 1h ÷ concurrency, plus build/setup overhead.
- `DFW_RESULTS_ROOT` — where findings land (default `<repo>/../fuzz-results`).
- `DFW_CONFIGS_DIR`, `DFW_RUN_CAMPAIGN`, `DFW_SUBSET_FILE` — override the resolved
  paths if the run-machine checkout layout differs from this repo's nested layout.

The orchestrator aborts launching new jobs after 2 consecutive failures (drains
in-flight) so a systemic problem surfaces early. Per-job logs:
`/tmp/rq42_repaired_job-<idx>.log`.
