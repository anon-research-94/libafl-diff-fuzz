#!/usr/bin/env bash
# setup_container.sh — prepare a Docker container for differential fuzzing
#
# Usage:
#   setup_container.sh [OPTIONS] <container> <build_config.toml> <runtime_config.toml> [model_patch.diff]
#
# Positional arguments:
#   container             Docker container name (e.g. secb-libredwg-21834)
#   build_config.toml     Host path to the CVE build config
#   runtime_config.toml   Host path to the CVE runtime config
#   model_patch.diff      Host path to the v2 patch file
#                         (default: model_patch.diff in the same dir as build_config.toml)
#
# Options:
#   --patch-v1 <path>     Host path to an optional v1 patch file (enables two-patch mode:
#                         v1 gets this patch, v2 gets model_patch.diff independently).
#                         The file is copied to /testcase/ in the container; ensure
#                         patch_file_v1 in build_config.toml points to that path.
#   --skip-fuzzer-build   Skip building the fuzzer binary; use the existing binary
#                         at /tmp/libafl-fuzzer (or the path given by --fuzzer-bin)
#   --fuzzer-bin <path>   Use this pre-built fuzzer binary instead of /tmp/libafl-fuzzer
#   --smoke-test          After setup, run a 60-second smoke test inside the container
#   -h, --help            Show this help message

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# ── Helpers ───────────────────────────────────────────────────────────────────

info()  { echo "[setup] $*"; }
ok()    { echo "[setup] ok: $*"; }
err()   { echo "[setup] error: $*" >&2; exit 1; }
step()  { echo; echo "=== $* ==="; }

# ── Argument parsing ──────────────────────────────────────────────────────────

SKIP_FUZZER_BUILD=0
SMOKE_TEST=0
FUZZER_BIN=/tmp/libafl-fuzzer
PATCH_V1_FILE=""
POSITIONAL=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --skip-fuzzer-build) SKIP_FUZZER_BUILD=1; shift ;;
        --smoke-test)        SMOKE_TEST=1;         shift ;;
        --fuzzer-bin)
            [[ $# -lt 2 ]] && err "--fuzzer-bin requires a path argument"
            FUZZER_BIN="$2"; shift 2 ;;
        --patch-v1)
            [[ $# -lt 2 ]] && err "--patch-v1 requires a path argument"
            PATCH_V1_FILE="$2"; shift 2 ;;
        -h|--help)
            grep '^#' "$0" | grep -v '^#!/' | sed 's/^# \{0,1\}//'
            exit 0 ;;
        -*) err "Unknown option: $1" ;;
        *)  POSITIONAL+=("$1"); shift ;;
    esac
done

[[ ${#POSITIONAL[@]} -lt 3 ]] && err "Usage: $0 [OPTIONS] <container> <build_config.toml> <runtime_config.toml> [model_patch.diff]"

CONTAINER="${POSITIONAL[0]}"
BUILD_CFG="${POSITIONAL[1]}"
RUNTIME_CFG="${POSITIONAL[2]}"
PATCH_FILE="${POSITIONAL[3]:-}"

# ── Validate host-side inputs ─────────────────────────────────────────────────

[[ -f "$BUILD_CFG" ]]   || err "build_config.toml not found: $BUILD_CFG"
[[ -f "$RUNTIME_CFG" ]] || err "runtime_config.toml not found: $RUNTIME_CFG"
[[ -z "$PATCH_V1_FILE" ]] || [[ -f "$PATCH_V1_FILE" ]] || err "v1 patch file not found: $PATCH_V1_FILE"

# Resolve model_patch.diff: explicit arg → same dir as build_config → error
if [[ -z "$PATCH_FILE" ]]; then
    PATCH_FILE="$(dirname "$BUILD_CFG")/model_patch.diff"
fi
[[ -f "$PATCH_FILE" ]] || err "model_patch.diff not found (tried: $PATCH_FILE). Pass it as a 4th argument."

BUILD_HARNESS="$SCRIPT_DIR/build_harness.py"
[[ -f "$BUILD_HARNESS" ]] || err "build_harness.py not found at $BUILD_HARNESS"

# ── Pre-flight: ensure generated instrumentation patches exist on host ──────
# build_harness.py inside the container prefers committed .instr.diff /
# .markers.diff if present, and falls back to invoking the generator if
# missing. We pre-generate here so the container build never has to invoke
# the generator inside the container (which would require python3 + the
# generator script to be available in the image).

GENERATOR="$SCRIPT_DIR/../configs/generate_instrumented_patches.py"
if [[ ! -f "$GENERATOR" ]]; then
    err "generator not found at $GENERATOR"
fi

for canonical in "$PATCH_FILE" ${PATCH_V1_FILE:+"$PATCH_V1_FILE"}; do
    [[ -z "$canonical" ]] && continue
    instr="${canonical%.diff}.instr.diff"
    markers="${canonical%.diff}.markers.diff"
    if [[ ! -f "$instr" || ! -f "$markers" ]]; then
        info "Generating instrumentation patches for $(basename "$canonical")"
        python3 "$GENERATOR" "$canonical" || \
            err "generator failed for $canonical"
    fi
done

# ── Step 1: Start container if stopped ───────────────────────────────────────

step "Checking container"
if ! docker inspect "$CONTAINER" &>/dev/null; then
    err "Container '$CONTAINER' does not exist."
fi

if ! docker inspect -f '{{.State.Running}}' "$CONTAINER" | grep -q true; then
    info "Container is stopped — starting it..."
    docker start "$CONTAINER"
    ok "Container started"
else
    ok "Container is already running"
fi

# ── Step 1.5: Provision FS_OPT_STDOUT-aware AFL++ runtime ────────────────────
# Targets must be built with the customized afl-compiler-rt that advertises
# FS_OPT_STDOUT, or configs with `compare_stdout = true` fail at runtime under
# the forkserver.  provision_runtime.sh is idempotent + version-guarded and is
# also callable directly by the campaign driver.  Set DFW_SKIP_RUNTIME_PROVISION=1
# to opt out.  MUST run before the v1/v2 build so afl-cc links the new runtime.

step "Provisioning FS_OPT_STDOUT runtime"
"$SCRIPT_DIR/provision_runtime.sh" "$CONTAINER"

# ── Step 1.7: Seed corpus from the CVE's local poc_seed.* ───────────────────
# The CVE dir is two levels up from the build_config (configs/<proj>/<cve>/<variant>/).
# There is exactly one poc_seed.* per configured CVE (Phase 1.5 consolidation).
CVE_DIR_HOST="$(cd "$(dirname "$BUILD_CFG")/.." && pwd)"
SEED_SRC="$(ls "$CVE_DIR_HOST"/poc_seed.* 2>/dev/null | head -1)"
if [[ -n "$SEED_SRC" ]]; then
    step "Seeding corpus"
    docker exec "$CONTAINER" mkdir -p /testcase/seeds
    docker cp "$SEED_SRC" "$CONTAINER:/testcase/seeds/$(basename "$SEED_SRC")"
    ok "seeded /testcase/seeds/$(basename "$SEED_SRC")"
else
    info "no poc_seed.* found in $CVE_DIR_HOST — skipping seeding (campaign jobs need a seed)"
fi

# ── Step 2: Build fuzzer binary ───────────────────────────────────────────────

step "Fuzzer binary"

if [[ "$SKIP_FUZZER_BUILD" -eq 1 ]]; then
    [[ -f "$FUZZER_BIN" ]] || err "--skip-fuzzer-build was set but fuzzer binary not found at $FUZZER_BIN"
    ok "Skipping build — using $FUZZER_BIN"
elif [[ -f "$FUZZER_BIN" ]]; then
    ok "Fuzzer binary already exists at $FUZZER_BIN — skipping build"
    info "(Pass --skip-fuzzer-build to suppress this check, or delete $FUZZER_BIN to force a rebuild)"
else
    info "Building fuzzer binary (x86_64 musl static)..."
    HARNESS_DIR="$SCRIPT_DIR/harness"
    [[ -d "$HARNESS_DIR" ]] || err "Harness source not found at $HARNESS_DIR"

    BUILD_TMP=/tmp/dfw-harness-build
    rm -rf "$BUILD_TMP"
    cp -r "$HARNESS_DIR" "$BUILD_TMP"

    docker run --platform linux/amd64 --network host --rm \
        -v "$BUILD_TMP:/workspace" \
        rust:1.85-slim \
        bash -c "
            set -e
            apt-get update -qq && apt-get install -y -qq musl-tools
            rustup target add x86_64-unknown-linux-musl
            cd /workspace
            cargo build --release --target x86_64-unknown-linux-musl
        "

    BUILT_BIN="$BUILD_TMP/target/x86_64-unknown-linux-musl/release/fuzzer"
    [[ -f "$BUILT_BIN" ]] || err "Build appeared to succeed but binary not found at $BUILT_BIN"
    cp "$BUILT_BIN" "$FUZZER_BIN"
    ok "Fuzzer binary built → $FUZZER_BIN"
fi

# ── Step 3: Copy files into container ────────────────────────────────────────

step "Copying files to container"

info "Copying fuzzer binary..."
docker cp "$FUZZER_BIN" "$CONTAINER":/testcase/libafl-fuzzer
docker exec "$CONTAINER" chmod +x /testcase/libafl-fuzzer
ok "/testcase/libafl-fuzzer"

info "Copying build_harness.py..."
docker cp "$BUILD_HARNESS" "$CONTAINER":/testcase/build_harness.py
ok "/testcase/build_harness.py"

info "Copying build_config.toml..."
docker cp "$BUILD_CFG" "$CONTAINER":/testcase/libafl-build_config.toml
ok "/testcase/libafl-build_config.toml"

info "Copying runtime_config.toml..."
docker cp "$RUNTIME_CFG" "$CONTAINER":/testcase/libafl-runtime_config.toml
ok "/testcase/libafl-runtime_config.toml"

info "Copying patch file..."
docker cp "$PATCH_FILE" "$CONTAINER":/testcase/
ok "/testcase/$(basename "$PATCH_FILE")"

if [[ -n "$PATCH_V1_FILE" ]]; then
    info "Copying v1 patch file..."
    docker cp "$PATCH_V1_FILE" "$CONTAINER":/testcase/
    ok "/testcase/$(basename "$PATCH_V1_FILE")"
fi

# Also copy generated .instr.diff and .markers.diff next to each canonical patch.
# build_harness.py inside the container expects to find these alongside the
# canonical patches it reads from build_config.toml.
for canonical in "$PATCH_FILE" ${PATCH_V1_FILE:+"$PATCH_V1_FILE"}; do
    [[ -z "$canonical" ]] && continue
    instr="${canonical%.diff}.instr.diff"
    markers="${canonical%.diff}.markers.diff"
    canonical_base="$(basename "$canonical")"
    instr_base="${canonical_base%.diff}.instr.diff"
    markers_base="${canonical_base%.diff}.markers.diff"
    docker cp "$instr"   "$CONTAINER:/testcase/$instr_base"
    docker cp "$markers" "$CONTAINER:/testcase/$markers_base"
done

# build_harness.py's ensure_instrumented_patches fallback needs these in the
# container.  Layout matches the host: <repo_root>/configs/.
docker exec "$CONTAINER" mkdir -p /testcase/configs
docker cp "$SCRIPT_DIR/../configs/patch_hunks.py" \
    "$CONTAINER:/testcase/configs/patch_hunks.py"
docker cp "$SCRIPT_DIR/../configs/generate_instrumented_patches.py" \
    "$CONTAINER:/testcase/configs/generate_instrumented_patches.py"

# ── Step 4: Ensure tomllib/tomli is available ─────────────────────────────────

step "Checking Python tomllib"

PY_VERSION=$(docker exec "$CONTAINER" python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')" 2>/dev/null) \
    || err "python3 not found in container $CONTAINER"
PY_MAJOR="${PY_VERSION%%.*}"
PY_MINOR="${PY_VERSION#*.}"

info "Container Python version: $PY_VERSION"

if [[ "$PY_MAJOR" -lt 3 ]] || { [[ "$PY_MAJOR" -eq 3 ]] && [[ "$PY_MINOR" -lt 11 ]]; }; then
    info "Python < 3.11 detected — installing tomli..."
    docker exec "$CONTAINER" pip install --quiet tomli
    ok "tomli installed"
else
    ok "tomllib available (built-in)"
fi

# ── Step 5: Build v1 and v2 targets ──────────────────────────────────────────

step "Building v1 and v2 targets"
info "Running build_harness.py (this may take several minutes)..."

if ! docker exec "$CONTAINER" python3 /testcase/build_harness.py /testcase/libafl-build_config.toml; then
    echo >&2
    echo "[setup] error: build_harness.py failed." >&2
    echo "[setup] See the Troubleshooting section of the README for common causes:" >&2
    echo "[setup]   - Permission denied (exit 126): use 'sh autogen.sh' not './autogen.sh'" >&2
    echo "[setup]   - 0% bitmap coverage: ensure CC=afl-clang-fast and run make clean" >&2
    echo "[setup]   - git checkout error: src_dir must be a git repository" >&2
    exit 1
fi

ok "v1 and v2 binaries built"

# ── Step 6: Optional smoke test ───────────────────────────────────────────────

if [[ "$SMOKE_TEST" -eq 1 ]]; then
    step "Running smoke test (60 seconds)"
    info "Patching runtime_config: max_seconds → 60, ensuring v1_signal_killed rule present"

    docker exec -e DFW_DEBUG="${DFW_DEBUG:-}" "$CONTAINER" bash -c "
        sed 's/^max_seconds[[:space:]]*=.*/max_seconds = 60/' \
            /testcase/libafl-runtime_config.toml > /tmp/libafl-smoke.toml
        # Check 6 fix: ensure v1_signal_killed is present so vuln_vs_* variants
        # can produce divergence objectives during smoke. Production vuln_vs_*
        # configs intentionally omit this rule (v1 crash + v2 clean IS the patch
        # working, not interesting divergence) — but smoke needs it to verify the
        # divergence pipeline is wired correctly. Idempotent: dev_vs_* configs
        # already have the rule so the grep guard skips. On-disk runtime_config
        # is never modified — only the in-container /tmp copy.
        if ! grep -q 'condition = \"v1_signal_killed\"' /tmp/libafl-smoke.toml; then
            printf '\n[[divergence.rules]]\nid        = \"v1_signal_killed_smoke\"\ncondition = \"v1_signal_killed\"\n' >> /tmp/libafl-smoke.toml
        fi
        timeout 75 /testcase/libafl-fuzzer /tmp/libafl-smoke.toml
    " && ok "Smoke test completed" || info "Smoke test exited (timeout, fuzzer crash, or other runtime issue)"
fi

# ── Done ──────────────────────────────────────────────────────────────────────

echo
echo "=== Setup complete ==="
echo
echo "To start fuzzing:"
echo "  docker exec $CONTAINER /testcase/libafl-fuzzer /testcase/libafl-runtime_config.toml"
echo
echo "To run in the background:"
echo "  docker exec -d $CONTAINER /testcase/libafl-fuzzer /testcase/libafl-runtime_config.toml"
