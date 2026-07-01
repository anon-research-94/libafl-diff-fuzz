# LibAFL Differential Fuzzing Pipeline

A general-purpose differential fuzzer built on [LibAFL](https://github.com/AFLplusplus/LibAFL) that detects behavioral divergences between two versions of a binary (typically an unpatched v1 and a patched v2). Adding a new CVE requires two TOML configuration files.

---

## Table of Contents

1. [Overview](#overview)
2. [Repository Layout](#repository-layout)
3. [Downloading DiffFuzz Results](#downloading-difffuzz-results)
4. [How It Works](#how-it-works)
5. [Prerequisites](#prerequisites)
6. [Building the Fuzzer Binary](#building-the-fuzzer-binary)
7. [Setting Up a Container](#setting-up-a-container)
8. [Running the Fuzzer](#running-the-fuzzer)
9. [Understanding the Output](#understanding-the-output)
10. [Configuration Reference](#configuration-reference)
11. [Adding a New CVE](#adding-a-new-cve)
12. [Development](#development)
13. [Troubleshooting](#troubleshooting)

---

## Overview

The pipeline has two components, both driven entirely by TOML configuration files:

| Tool | Purpose |
|------|---------|
| `diff-fuzzer/build_harness.py` | Builds instrumented v1 and v2 target binaries inside a Docker container |
| `fuzzer` (Rust binary, built from `diff-fuzzer/harness/`) | Runs the differential fuzzing loop |

Adding a new CVE only requires writing a `build_config.toml` and a `runtime_config.toml` — no Rust, C, or shell code changes.

---

## Repository Layout

```
libafl-diff-fuzz/
├── README.md
├── configs/                    ← per-CVE TOML configs (repo root), by target project
│   ├── CONFIG_GUIDE.md         ← field-by-field config walkthrough
│   ├── create_variant.py       ← derives a new variant's build/runtime configs
│   ├── generate_instrumented_patches.py, patch_hunks.py, validate_configs.py, …
│   └── <project>/              ← gpac/, mruby/, faad2/, imagemagick/, …
│       └── <project>-<cve>/    ← one dir per CVE, e.g. gpac-2023-2840/
│           ├── model_patch.diff, dev_patch.diff   ← canonical patches (CVE level)
│           ├── *.instr.diff, *.markers.diff       ← auto-derived by build_harness
│           └── <variant>/      ← vuln_vs_secbench, vuln_vs_dev, dev_vs_secbench, …
│               ├── build_config.toml
│               └── runtime_config.toml
├── diff-fuzzer/                ← fuzzer + orchestration
│   ├── build_harness.py        ← generic build driver (runs inside the container)
│   ├── setup_container.sh      ← one-shot deploy + build + optional smoke test
│   ├── provision_runtime.sh    ← installs the stdout-capture AFL++ fork in a container
│   ├── run_campaign.sh         ← full campaign lifecycle (container → fuzz → collect)
│   ├── harness/                ← Rust workspace (cross-compiled to x86_64-musl)
│   │   ├── Cargo.toml
│   │   ├── common/             ← shared types (divergence, hash)
│   │   │   └── src/{divergence.rs, hash.rs, lib.rs}
│   │   └── fuzzer/             ← fuzzer binary
│   │       └── src/{main.rs, config.rs, coverage.rs, dedup.rs, executor.rs,
│   │                 forkserver_executor.rs, feedback.rs, observer.rs,
│   │                 output_diff.rs, scheduler.rs}
│   ├── smoke_test/             ← smoke driver + pytest suite
│   ├── tests/                  ← Python integration tests
│   ├── patch_analysis/         ← patch extraction / validation tooling
│   ├── result_analysis/        ← collect / parse / visualise campaign results
│   └── instance_subsets/       ← CVE instance lists for targeted campaigns
└── logs/                       ← run logs (gitignored)
```

Campaign run outputs are written **outside** the repo to `../fuzz-results/` (a sibling of
`libafl-diff-fuzz/`), mirroring the config layout as `<project>/<cve>/<variant>/<label>/`.
Override the location with the `DFW_RESULTS_ROOT` environment variable.

---

## Downloading DiffFuzz Results

### Downloading HuggingFace Dataset

Results of DiffFuzz are available in a HuggingFace dataset [here](https://huggingface.co/datasets/anon-research-94/fuzz-results). 
To download all of the fuzzing results, follow these steps:

```
mkdir fuzz-data
hf download anon-research-94/fuzz-results --repo-type=dataset --local-dir ./fuzz-data
```

If you only want to get fuzzing results for specific projects (e.g., njs and libheif), you can name specific files instead:

```
mkdir fuzz-data
hf download anon-research-94/fuzz-results njs.tar.zst libheif.tar.zst --repo-type=dataset --local-dir ./fuzz-data
```

You can verify the integrity of the download before viewing the results with the file SHA256SUMS.txt:
```shell
cd fuzz-data
sha256sum -c SHA256SUMS.txt
```
### Extract Compressed Data

Finally, extract compressed results.

To extract all compressed results:
```shell
for f in *.tar.zst; do zstd -d -c "$f" | tar -xf -; done
```

To extract a single compressed file (e.g., `libheif.tar.zst`):
```shell
zstd -d -c libheif.tar.zst | tar -xf -
```

You can also validate the extracted data using the `manifest.csv` file, which is a small inventory of the data. Each row describes one target (project) with these columns:
- `target`: library name
- `published_files`: the number of files contained in the target's archive
- `packed_bytes`: the compressed size of the target's shard in bytes

As a note, lock files from the fuzzing results (`*.lock`, `*.lafl_lock`) were excluded as runtime artifacts.

After extracting a target, to verify the extracted shard against the manifest, count the files extracted from the target and compare to the `published_files` value for that target in `manifest.csv`. For example, for `libheif`:
```shell
find libheif -type f | wc -l    # count extracted files
awk -F, '$1 == "libheif" { print $2 }' manifest.csv     # compare against the manifest
```

---

## How It Works

### Build phase (`build_harness.py`)

For each CVE, the build script:

1. Starts from the unpatched source (via `git checkout .`)
2. Derives two instrumented forms of each canonical patch (the primary `patch_file`, and the optional v1-specific `patch_file_v1`): an **`.instr.diff`** (the real code edit **plus** patch-marker writes) and a **`.markers.diff`** (the marker writes only, no code change). A marker is an `if (__dfw_bitmap) __dfw_bitmap[<offset>] = 1;` statement auto-placed at each of the patch's edit sites, accompanied by a `__dfw_init` constructor that maps the shared-memory bitmap. The marker sets its reserved bitmap byte when that patched code region executes — there is no `fprintf` and nothing is written to stderr. (build_harness generates these via `generate_instrumented_patches.py`; markers in braceless single-line `if` bodies are auto-braced, and a few hunk shapes are skipped with a warning.)
3. Builds **v1** from clean source with the **markers-only** patch applied — v1 carries the markers at the patch's edit sites but *not* the code change (if `patch_file_v1` is set, v1 instead gets its own `.instr.diff` plus the primary patch's markers)
4. Compiles with `afl-clang-fast` + ASAN → saves binary as `v1`
5. Resets to clean source (`git checkout .`), builds **v2** with the primary patch's full `.instr.diff` (code edit + markers), recompiles → saves as `v2`
6. Restores the source tree

Both versions carry markers at the **same** source locations, so a marker firing means "the input exercised the patched region" regardless of which version ran. The two patches are always applied independently from a clean source tree — they are not cumulative.

Both binaries are compiled with `afl-clang-fast`, so they write AFL++ coverage data into a shared-memory bitmap when executed. The fuzzer allocates two independent bitmaps (one for v1, one for v2) and passes the correct `__AFL_SHM_ID` to each child process.

### Fuzzing phase (`fuzzer`)

For each input, the fuzzer:

1. Writes the mutated input to a temp file
2. Clears the **v1** coverage bitmap, forks and execs **v1** with `__AFL_SHM_ID` pointing to that bitmap; waits for exit (with SIGKILL timeout)
3. Clears the **v2** coverage bitmap, forks and execs **v2** with `__AFL_SHM_ID` pointing to its bitmap; same treatment
4. Optionally compares output files or directories using **format-aware comparison** (for CVEs whose output matters) — MP4/M4S files are compared with timestamps normalized, PNG files are compared by essential image chunks only, PPM files are compared with header comments stripped, and unknown formats fall back to byte-for-byte
5. Evaluates divergence conditions:
   - **`v2_signal_killed`**: v1 exited normally, v2 was killed by a signal
   - **`v1_signal_killed`**: v2 exited normally, v1 was killed by a signal
   - **`both_signal_killed`**: both killed by signals
   - **`exit_codes_differ`**: neither signaled; exit codes differ (most common)
   - **`output_differs`**: both exited 0; output files/dirs differ
6. Evaluates `MaxMapFeedback` on **both** bitmaps independently. An input enters the **corpus** if it finds new coverage in v1 OR v2 — PATCH_REACHED is not required. This lets the fuzzer explore the full program and discover paths that eventually lead to the patch site through mutation. Hit counts are bucketed using AFL++ power-of-2 bucketing before comparison.
7. **Patch-site tagging**: `PatchTagFeedback` silently labels each new corpus entry with `PatchReachedMeta` when either version sets its reserved patch-marker bitmap byte. This tag does not affect corpus admission.
8. **Prioritised scheduling**: `PatchPriorityScheduler` picks from "hot" (patch-reaching) entries 75% of the time and from the full corpus 25% of the time. Hot entries are sorted by input size so smaller, faster inputs get more mutations. When no hot entries exist, all picks fall through to full-queue rotation.
9. Matches against the configured `[[divergence.rules]]` in order (first match wins). A divergence is only recorded if the input passed the PATCH_REACHED gate.
10. Deduplicates via a content hash (or region-based hash) and saves unique findings to `output_dir/crashes/<rule_id>/`

### Execution modes

Each version runs in one of two modes, selected per config by `[target] forkserver`:

- **Forkserver (`forkserver = true`, the default).** Each binary's AFL++ forkserver is spawned once at startup (with the AFL handshake); every iteration then forks a fresh child from it instead of paying a full `execvp()`, which is substantially faster. The per-iteration flow above is identical — coverage bitmaps, patch markers, and output file/dir comparison are all forkserver-safe.
- **Fork+exec (`forkserver = false`, the `DiffProcessExecutor`).** Each iteration forks and execs the binary fresh.

A config **must** set `forkserver = false` when it captures stdout (`compare_stdout = true`, or a `v1_stdout`/`v2_stdout` predicate) — the persistent forkserver pipe has no per-child EOF, so per-iteration stdout capture is timing-racy — or when it uses `setup_args` (a two-step invocation the forkserver protocol can't drive). `validate_configs.py` enforces this statically, and a runtime guard refuses to start a mis-set config.

---

## Prerequisites

### Host machine (Mac or Linux)

- Docker (with Rosetta/x86_64 emulation on Apple Silicon)
- `rust:1.85-slim` image (pulled automatically on first build)

### Inside each target container

- `afl-clang-fast` (AFL++ compiler wrapper)
- A git-tracked source tree at `/src/<target>/` (so `build_harness.py` can reset it between v1 and v2 builds — see [Troubleshooting](#troubleshooting) if you need to initialise one)
- Python 3.11+, or Python 3.x with `pip install tomli`

Seed files and `model_patch.diff` are copied in by `setup_container.sh`; they do not need to be pre-staged.

---

## Building the Fuzzer Binary

The fuzzer is built as a static x86_64 musl binary so it runs in any x86_64 container regardless of the container's glibc version. Run from the repository root:

```bash
rm -rf /tmp/dfw-harness-build
cp -r libafl-diff-fuzz/diff-fuzzer/harness /tmp/dfw-harness-build

docker run --platform linux/amd64 --rm \
  -v /tmp/dfw-harness-build:/workspace \
  rust:1.85-slim \
  bash -c "
    apt-get update -qq && apt-get install -y -qq musl-tools
    rustup target add x86_64-unknown-linux-musl
    cd /workspace && cargo build --release --target x86_64-unknown-linux-musl
  "

cp /tmp/dfw-harness-build/target/x86_64-unknown-linux-musl/release/fuzzer \
   /tmp/libafl-fuzzer
```

`file /tmp/libafl-fuzzer` should report `ELF 64-bit ... x86-64 ... static-pie linked`. The binary is ~1.8 MB and can be reused across every CVE campaign — the config controls all behaviour.

---

## Setting Up a Container

### Container images

Target images follow the naming convention:

```
hwiwonlee/secb.eval.x86_64.<project>.cve-<cve>:patch
```

For example: `hwiwonlee/secb.eval.x86_64.faad2.cve-2018-20194:patch`

To pull and start a fresh container:

```bash
IMAGE=hwiwonlee/secb.eval.x86_64.<project>.cve-<cve>:patch
CONTAINER=<your-container-name>

docker pull --platform linux/amd64 "$IMAGE"
docker run -d --platform linux/amd64 -it --name "$CONTAINER" "$IMAGE" bash
```

### Provisioning with `setup_container.sh`

The recommended path is `setup_container.sh`, which copies the fuzzer, configs, and patch into the container and builds v1/v2 in one step:

```bash
./libafl-diff-fuzz/diff-fuzzer/setup_container.sh \
  <container> \
  libafl-diff-fuzz/configs/<project>/<project>-<cve>/<variant>/build_config.toml \
  libafl-diff-fuzz/configs/<project>/<project>-<cve>/<variant>/runtime_config.toml \
  libafl-diff-fuzz/configs/<project>/<project>-<cve>/model_patch.diff
```

The build/runtime configs live in a per-variant subdir (`<variant>` = `vuln_vs_secbench`,
`vuln_vs_dev`, `dev_vs_secbench`, …), while the patch lives one level up at the CVE dir.
**Pass the patch explicitly as the 4th argument** as shown — the default lookup
(`model_patch.diff` *beside* the build config) does not find it under the variant subdir.

Useful flags:

| Flag | Effect |
|------|--------|
| `--smoke-test` | Run a 60-second fuzz after setup to verify the build |
| `--skip-fuzzer-build` | Use the existing `/tmp/libafl-fuzzer` (default) |
| `--fuzzer-bin <path>` | Use a fuzzer binary at a custom path |
| `--patch-v1 <path>` | Two-patch mode: v1 gets this patch, v2 gets `model_patch.diff` |

Run `setup_container.sh --help` for the full list.

### Manual alternative

If you need to script the steps yourself, the setup is:

```bash
# Deploy fuzzer + configs
docker cp /tmp/libafl-fuzzer                     <container>:/testcase/libafl-fuzzer
docker exec <container> chmod +x                 /testcase/libafl-fuzzer
docker cp <build_config.toml>                    <container>:/testcase/libafl-build_config.toml
docker cp <runtime_config.toml>                  <container>:/testcase/libafl-runtime_config.toml
docker cp <model_patch.diff>                     <container>:/testcase/model_patch.diff
docker cp libafl-diff-fuzz/diff-fuzzer/build_harness.py <container>:/testcase/build_harness.py

# Build v1 and v2
docker exec <container> python3 /testcase/build_harness.py /testcase/libafl-build_config.toml
```

`build_harness.py` requires Python 3.11+ (for `tomllib`); on older Pythons, `pip install tomli` first. Expect several minutes for large targets (ImageMagick, GPAC); mruby and faad2 are faster.

---

## Running the Fuzzer

```bash
# Foreground (blocks until max_seconds or Ctrl-C)
docker exec <container> /testcase/libafl-fuzzer /testcase/libafl-runtime_config.toml

# Background
docker exec -d <container> /testcase/libafl-fuzzer /testcase/libafl-runtime_config.toml
```

With `max_seconds = 0` the fuzzer runs indefinitely. For a time-limited run, either edit the config or override it on the fly:

```bash
docker exec <container> bash -c "
  sed 's/max_seconds = 0/max_seconds = 300/' \
    /testcase/libafl-runtime_config.toml > /tmp/libafl-run.toml
  /testcase/libafl-fuzzer /tmp/libafl-run.toml
"
```

### Full campaign lifecycle

`run_campaign.sh` creates a fresh container from the secbench image, provisions it via `setup_container.sh`, fuzzes for the configured duration, and collects `fuzz.log` and findings into the `fuzz-results/` tree (outside the repo; see [Repository Layout](#repository-layout)):

```bash
./libafl-diff-fuzz/diff-fuzzer/run_campaign.sh <project> <cve> <variant> <label>
# e.g.
./libafl-diff-fuzz/diff-fuzzer/run_campaign.sh faad2 2018-20194 dev_vs_secbench 04_16_fuzz_3h
```

---

## Understanding the Output

### Console output

```
[divergence] new: crashes/cond3_exit_code/
[libafl] [Objective #0] run time: 0h-0m-0s, clients: 1, corpus: 3, objectives: 1, executions: 0, exec/sec: 0.000
[libafl] [Testcase #0] run time: 0h-0m-1s, clients: 1, corpus: 4, objectives: 1, executions: 0, exec/sec: 0.000
```

- `[divergence] new: crashes/<rule_id>/` — a new unique diverging input was saved
- `[libafl] [Objective #N]` — the N-th unique objective (divergence) was found
- `[libafl] [Testcase #N]` — the N-th interesting corpus entry was added
- `corpus: N` — current size of the mutation corpus
- `objectives: N` — total unique divergences found so far
- `executions: 0` — cosmetic display artifact in LibAFL 0.13 (execution counting is separate from the monitor path); the fuzzer is running normally

### Saved findings

Diverging inputs are saved to:

```
/testcase/libafl-findings/
└── crashes/
    ├── cond3_exit_code/          ← exit codes differed (v1≠v2)
    │   ├── <hash>.rla            ← diverging input
    │   └── <hash>.lock           ← dedup lock file (do not delete)
    ├── cond4_output_diff/        ← outputs differed (both exit 0)
    ├── cond1_v2_crash/           ← v2 crashed, v1 didn't
    └── cond2_both_crash/         ← both crashed
```

Each subdirectory corresponds to one `[[divergence.rules]]` entry in the runtime config (identified by its `id` field). The hash in the filename is computed from the dedup regions or full content, so structurally distinct inputs get separate files.

**Lock files** (`.lock`) are used for atomic deduplication (O_EXCL). They are safe to delete if you want to reset deduplication without deleting the actual inputs.

---

## Configuration Reference

For a field-by-field walkthrough with worked examples and decision guidance, see [configs/CONFIG_GUIDE.md](configs/CONFIG_GUIDE.md).

### `build_config.toml`

Drives `build_harness.py` to produce v1 and v2 binaries.

```toml
[source]
src_dir       = "/src/imagemagick"              # path to the git-tracked source tree
patch_file    = "/testcase/model_patch.diff"    # patch applied to v2 (required)
# patch_file_v1 = "/testcase/alt_patch.diff"   # optional: v1-specific patch (if omitted, v1 uses clean source)

[output]
v1_bin = "/work/v1/bin/magick"    # where to place the finished v1 binary
v2_bin = "/work/v2/bin/magick"    # where to place the finished v2 binary

[build_system]
# type: "autoconf" | "make" | "rake"
type = "autoconf"

# --- autoconf-specific ---
configure_env  = { CC = "afl-clang-fast", CFLAGS = "-w -fsanitize=address -O1" }
configure_args = ["--disable-openmp", "--without-threads"]
clean_before   = false   # run 'make clean' before v1 build
clean_before_v2 = false  # run 'make clean' before v2 build
binary         = "utilities/magick"   # binary path relative to src_dir after build

# --- make-specific ---
# pre_build_commands = ["./configure", "sed -i 's|^CC=.*|CC=afl-clang-fast|' config.mak"]
# make_env           = { CFLAGS = "..." }

# --- rake-specific ---
# rake_config         = "afl-asan.rb"
# clean_before        = true
# rake_config_content = """..."""   # written to src_dir/rake_config

[harness]
map_size = 65536   # AFL++ bitmap size; must match runtime [fuzzer] map_size

# Instrumentation is NOT configured here.  build_harness auto-derives patch
# markers from the canonical patch (`generate_instrumented_patches.py`) and
# writes them into the AFL++ bitmap; there are no [[instrumentation_v1]] blocks.
# Set the number of generated markers in runtime_config's [gate] marker_count.
```

### `runtime_config.toml`

Drives the `fuzzer` binary at runtime.

```toml
[target]
v1_bin  = "/work/v1/bin/magick"     # absolute path to v1 binary
v2_bin  = "/work/v2/bin/magick"     # absolute path to v2 binary

# Arg templates: {input}=temp input file, {output}=per-run output (if comparison!="none"), {pid}=fuzzer PID.
v1_args = ["montage", "rla:{input}", "{output}"]
v2_args = ["montage", "rla:{input}", "{output}"]

# Optional: chdir each child before exec ({pid} expanded). GPAC only.
# v1_workdir = "/tmp/dfw_v1_{pid}"
# v2_workdir = "/tmp/dfw_v2_{pid}"

asan_options     = "detect_leaks=1:halt_on_error=1"  # set in child's env
stderr_buf_bytes = 131072   # DEPRECATED / no-op — child stderr is no longer captured (kept for back-compat; ignored)
stdout_buf_bytes = 131072   # max bytes captured from child stdout (default 256 KB)
timeout_ms       = 5000     # child SIGKILL timeout in milliseconds

[output]
# "none" — no output comparison, "file" — compare output files, "dir" — compare output directories.
# "file" and "dir" use format-aware comparison (mp4, png, ppm; others byte-for-byte).
comparison     = "file"
file_extension = "ppm"   # extension for per-run output files (used by "file" mode)

# Optional: custom diff command (exit 0=same, 1=differ, 2+=error; falls back to built-in).
# diff_command = "/testcase/custom_diff.sh"

# Capture and compare stdout (OR'd into OutputDiffers). Default: false.
# compare_stdout = true

[gate]
# A finding is only saved if the patch markers fired. Does not affect corpus admission.
# mode "any" = pass if any reserved marker byte was set; "all" = require every marker byte.
mode         = "any"
marker_count = 1   # number of markers generated for this variant's patch(es)

[dedup]
# "full_content" — hash entire file; "regions" — hash specific byte ranges only.
strategy = "full_content"

# Required when strategy = "regions":
# [[dedup.regions]]
# start = 0      # byte offset
# len   = 16     # number of bytes

[divergence]
# Rules evaluated in order; first match wins. Gate must pass first.

[[divergence.rules]]
id        = "cond1_v2_crash"      # saved under crashes/cond1_v2_crash/
condition = "v2_signal_killed"    # v1 exited OK, v2 was killed by a signal

[[divergence.rules]]
id        = "cond2_both_crash"
condition = "both_signal_killed"  # both killed by signals

[[divergence.rules]]
id        = "cond3_exit_code"
condition = "exit_codes_differ"   # exit codes differ (most common)

# Optional predicates narrow which inputs match a rule (AND semantics).
# Only stdout-content predicates are supported (requires compare_stdout = true):
# [[divergence.rules]]
# id        = "cond3_stdout_diff"
# condition = "exit_codes_differ"
# predicates = [
#   { target = "v1_stdout", contains     = "parse error" },
#   { target = "v2_stdout", not_contains = "parse error" },
# ]

[[divergence.rules]]
id        = "cond4_output_diff"
condition = "output_differs"      # both exit 0, but output files/dirs differ

[corpus]
seeds_dir      = "/testcase/seeds"          # directory of seed inputs
output_dir     = "/testcase/libafl-findings" # root output directory
file_extension = "rla"    # extension for saved diverging inputs

[fuzzer]
map_size    = 65536   # AFL++ bitmap size (two independent bitmaps of this size are allocated)
max_seconds = 0       # 0 = run forever; set to positive int for timed runs
```

#### Divergence condition values

| Value | Meaning |
|-------|---------|
| `v1_signal_killed` | v1 killed by a signal, v2 exited normally (vulnerability in v1) |
| `v2_signal_killed` | v1 exited normally, v2 killed by a signal (regression in v2) |
| `both_signal_killed` | Both killed by signals |
| `exit_codes_differ` | Neither signaled; exit codes are different |
| `output_differs` | Both exited 0; output files/directories differ OR stdout differs (when `compare_stdout = true`) |

#### Predicate target values

| Value | Meaning |
|-------|---------|
| `v1_stdout` | Check v1's captured stdout (requires `compare_stdout = true`) |
| `v2_stdout` | Check v2's captured stdout (requires `compare_stdout = true`) |

> stderr-content predicates (`v1_stderr`/`v2_stderr`) were retired — child stderr is no longer captured. Use exit-code/signal conditions for crash/ASAN divergence (ASAN aborts surface as `*_signal_killed` / `exit_codes_differ`).

---

## Adding a New CVE

1. Create `configs/<project>/<project>-<cve>/` and drop a `model_patch.diff` in it — the canonical patch lives at this CVE level.
2. Create a variant subdir `configs/<project>/<project>-<cve>/<variant>/` and write its `build_config.toml` and `runtime_config.toml`, using a neighbour config as a template — see the [Configuration Reference](#configuration-reference) for every field. Once one variant exists, sibling variants can be derived with `configs/create_variant.py`.
3. Deploy and smoke-test in one command (pass the CVE-level patch explicitly as the last argument):
   ```bash
   ./libafl-diff-fuzz/diff-fuzzer/setup_container.sh --smoke-test \
     <container> \
     libafl-diff-fuzz/configs/<project>/<project>-<cve>/<variant>/build_config.toml \
     libafl-diff-fuzz/configs/<project>/<project>-<cve>/<variant>/runtime_config.toml \
     libafl-diff-fuzz/configs/<project>/<project>-<cve>/model_patch.diff
   ```

The fuzzer binary never needs to be rebuilt when adding a CVE — it is fully parameterised by the config.

---

## Development

### Running Tests

All commands below run from the `libafl-diff-fuzz/diff-fuzzer/harness` directory.

```bash
cd libafl-diff-fuzz/diff-fuzzer/harness

# Run all tests across both crates
cargo test

# Run only dfw-common tests (hash + divergence types)
cargo test -p dfw-common

# Run only diff-fuzzer tests
cargo test -p diff-fuzzer

# Run a specific test module
cargo test -p dfw-common  -- hash          # djb2 hash, region hashing, fold
cargo test -p dfw-common  -- divergence    # ProcessResult, Predicate, DivergenceRule
cargo test -p diff-fuzzer -- config        # expand_args, GateConfig, TOML loading/validation
cargo test -p diff-fuzzer -- feedback      # detect_condition (divergence classification)
cargo test -p diff-fuzzer -- dedup         # deduplication and file-system save logic
cargo test -p diff-fuzzer -- output_diff   # format-aware comparers, external command fallback

# Run with output shown (useful for debugging)
cargo test -p diff-fuzzer -- --nocapture
```

To check compilation without running tests:

```bash
cargo check
```

### Project Structure

The fuzzer is a Rust workspace with two crates:

| Crate | Path | Purpose |
|-------|------|---------|
| `dfw-common` | `diff-fuzzer/harness/common/` | Shared types: `ProcessResult`, `DivergenceRule`, `ConditionKind`, hash functions |
| `diff-fuzzer` | `diff-fuzzer/harness/fuzzer/` | Fuzzer binary: executor, coverage, feedback, output comparison, scheduling |

Key source files in `diff-fuzzer/harness/fuzzer/src/`:

| File | Responsibility |
|------|----------------|
| `main.rs` | Entry point, LibAFL setup, fuzz loop |
| `config.rs` | TOML config schema and parsing |
| `executor.rs` | `DiffProcessExecutor`: fork+exec v1/v2 per iteration, optional stdout capture, output path management |
| `forkserver_executor.rs` | `DiffForkserverExecutor` (default): AFL++ forkserver mode + `DiffExecutor` enum dispatch |
| `output_diff.rs` | Output comparison: `SmartFileComparer`, `SmartDirComparer`, `ExternalComparer`, format-specific normalization (MP4, PNG, PPM) |
| `feedback.rs` | `PatchTagFeedback`, `DivergenceObjective` (gate + rule matching) |
| `observer.rs` | `DiffObserver` (stores per-run v1/v2 results) |
| `scheduler.rs` | `PatchPriorityScheduler` (75% hot / 25% cold) |
| `coverage.rs` | AFL++ shared-memory bitmap allocation |
| `dedup.rs` | Content/region-based deduplication |

---

## Troubleshooting

### `build_harness.py` fails with "Permission denied" (exit code 126) on `./autogen.sh` or `./configure`

**Symptom:**
```
sh: 1: ./autogen.sh: Permission denied
subprocess.CalledProcessError: Command '['sh', '-c', './autogen.sh']' returned non-zero exit status 126.
```

**Cause:** The source tree was extracted from an archive (or copied into the container) without preserving Unix execute permissions. The file exists but lacks the `+x` bit.

**Fix:** In `build_config.toml`, use `sh <script>` instead of `./<script>` in `pre_build_commands`. The `sh` interpreter can run a shell script without the execute bit:

```toml
# Before (fails if autogen.sh is not +x):
pre_build_commands = ["./autogen.sh", "./configure ..."]

# After (works regardless of execute permissions):
pre_build_commands = ["sh autogen.sh", "./configure ..."]
```

Note: `./configure` in the second command is safe because `autogen.sh` generates it during that same step, and `autoreconf` produces the file with the execute bit already set.

---

### `build_harness.py` fails with `ModuleNotFoundError: No module named 'tomllib'`

**Cause:** The container has Python 3.10 or older. `tomllib` is built in from Python 3.11+.

**Fix:**
```bash
docker exec <container> pip install tomli
```

Then re-run. `build_harness.py` will fall back to `tomli` automatically.

---

### AFL++ bitmap coverage is 0% (`bitmap_cvg: 0.00%`)

**Cause:** The v1/v2 binaries were not compiled with `afl-clang-fast`. They may have been built with plain `clang` or `gcc`, so no AFL++ instrumentation was injected.

**Fix:** Ensure `CC=afl-clang-fast` (or equivalent) is set in `configure_env` / `make_env` in `build_config.toml`. For build systems that ignore the `CC` environment variable (e.g., GPAC), add a `sed` command to patch the generated `config.mak` before `make` runs.

If coverage remains at 0% after a correct build, confirm that `make clean` was run before the build — stale `.o` files from a previous non-AFL++ build will be reused otherwise.

---

### `git checkout .` fails or leaves dirty state in the source tree

**Symptom:** The build script prints `error: pathspec '.' did not match any file(s) known to git`.

**Cause:** The source directory at `src_dir` is not a git repository (e.g., it was extracted from a tarball, not cloned).

**Fix:** The source must be a git-tracked working tree so that `git checkout .` can reset modified files between v1 and v2 builds. Initialize it:
```bash
docker exec <container> bash -c "cd /src/<target> && git init && git add -A && git commit -m 'initial'"
```

---

### The fuzzer finds no divergences even though the PoC seed should trigger one

**Checklist:**
1. Confirm v1 exits non-zero and v2 exits zero on the PoC seed manually:
   ```bash
   docker exec <container> /work/v1/programs/dwgbmp /testcase/seeds/poc.dwg; echo "exit: $?"
   docker exec <container> /work/v2/programs/dwgbmp /testcase/seeds/poc.dwg; echo "exit: $?"
   ```
2. Confirm the patch markers fire (gate check). Markers are bitmap bytes, not stderr text, so they are not greppable from a manual run. Instead verify the generated `.markers.diff` is non-empty and that `gate.marker_count` matches it (`validate_configs.py` check #8), then confirm a short fuzzer run reports `hot>0` once the patched region is reached.
3. Check that the divergence rule `condition` in `runtime_config.toml` matches the actual signal — `exit_codes_differ` for ASAN `_exit(1)` vs 0, `v2_signal_killed` for signal-based crashes.
4. Make sure `asan_options` in the runtime config includes `halt_on_error=1`; without it, ASAN reports the error but the process may still exit 0.

