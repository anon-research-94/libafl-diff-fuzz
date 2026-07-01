#!/usr/bin/env bash
# run_campaign.sh — full lifecycle for one differential fuzzing campaign
#
# Usage:
#   run_campaign.sh <project> <cve> <variant> <label>
#
# Example:
#   run_campaign.sh faad2 2018-20194 dev_vs_secbench 04_16_fuzz_3h
#
# This script:
#   1. Creates a fresh Docker container from the secbench image
#   2. Provisions + builds + seeds via setup_container.sh
#   3. Runs the fuzzer (blocking — duration set by the config's max_seconds)
#   4. Collects results (fuzz.log + findings) to the config tree
#   5. Stops the container

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CONFIGS_DIR="$SCRIPT_DIR/../configs"
# Results land in a separate tree (outside the config/setup dirs), mirroring the
# config layout: <results-root>/<project>/<cve>/<variant>/<label>/. Override with
# DFW_RESULTS_ROOT. See migrate_results.sh / docs spec 2026-06-06-results-relocation.
RESULTS_ROOT="${DFW_RESULTS_ROOT:-$SCRIPT_DIR/../../fuzz-results}"
FUZZER_BIN="/tmp/dfw-harness-build/target/x86_64-unknown-linux-musl/release/fuzzer"

# ── Arguments ────────────────────────────────────────────────────────────────

[[ $# -ge 4 ]] || { echo "Usage: $0 <project> <cve> <variant> <label>"; exit 1; }

PROJECT="$1"    # e.g. faad2
CVE="$2"        # e.g. 2018-20194
VARIANT="$3"    # dev_vs_secbench | vuln_vs_secbench | vuln_vs_dev
LABEL="$4"      # e.g. 04_16_fuzz_3h

# Derived paths
CVE_DIR="$CONFIGS_DIR/$PROJECT/$PROJECT-$CVE"
VARIANT_DIR="$CVE_DIR/$VARIANT"
BUILD_CFG="$VARIANT_DIR/build_config.toml"
RUNTIME_CFG="$VARIANT_DIR/runtime_config.toml"
RESULTS_DIR="$RESULTS_ROOT/$PROJECT/$PROJECT-$CVE/$VARIANT/$LABEL"

# Docker
IMAGE="hwiwonlee/secb.eval.x86_64.$PROJECT.cve-$CVE:patch"
CONTAINER="fz.$PROJECT-${CVE##*-}.$( echo "$VARIANT" | sed 's/dev_vs_secbench/dvs/;s/vuln_vs_secbench/vvs/;s/vuln_vs_dev/vvd/;s/vuln_vs_agentic-5.2/vva52/;s/dev_vs_agentic-5.2/dva52/;s/vuln_vs_agentic-5-mini/vva5m/;s/dev_vs_agentic-5-mini/dva5m/' )"

info()  { echo "[$CONTAINER] $*"; }
err()   { echo "[$CONTAINER] ERROR: $*" >&2; exit 1; }

# ── Validate ─────────────────────────────────────────────────────────────────

[[ -f "$BUILD_CFG" ]]   || err "build_config.toml not found: $BUILD_CFG"
[[ -f "$RUNTIME_CFG" ]] || err "runtime_config.toml not found: $RUNTIME_CFG"
[[ -f "$FUZZER_BIN" ]]  || err "fuzzer binary not found: $FUZZER_BIN"

# ── Derive patch(es) + findings dir from the variant's config ───────────────
# patch_file / patch_file_v1 are "/testcase/<name>.diff"; the canonical patch
# lives at the CVE dir. output_dir is "/testcase/<findings-dirname>".
patch_basename() { grep -E "^[[:space:]]*$1[[:space:]]*=" "$BUILD_CFG" | head -1 | sed -E 's#.*/([^/"]+)".*#\1#'; }

PATCH_BN="$(patch_basename patch_file)"
[[ -n "$PATCH_BN" ]] || err "no patch_file in $BUILD_CFG"
PATCH_ARG="$CVE_DIR/$PATCH_BN"
[[ -f "$PATCH_ARG" ]] || err "canonical patch not found: $PATCH_ARG"

PATCH_V1_ARG=""
if grep -qE '^[[:space:]]*patch_file_v1[[:space:]]*=' "$BUILD_CFG"; then
    PV1_BN="$(patch_basename patch_file_v1)"
    [[ -f "$CVE_DIR/$PV1_BN" ]] || err "patch_file_v1 not found: $CVE_DIR/$PV1_BN"
    PATCH_V1_ARG="--patch-v1 $CVE_DIR/$PV1_BN"
fi

OUTPUT_SUBDIR="$(grep -E '^[[:space:]]*output_dir[[:space:]]*=' "$RUNTIME_CFG" | head -1 | sed -E 's#.*/([^/"]+)".*#\1#')"
[[ -n "$OUTPUT_SUBDIR" ]] || err "no output_dir in $RUNTIME_CFG"

# ── Step 1: Create fresh container ──────────────────────────────────────────

info "Creating container from $IMAGE"

# Remove if exists (stale from prior run)
docker rm -f "$CONTAINER" &>/dev/null || true

docker run -d --platform linux/amd64 --network host --name "$CONTAINER" "$IMAGE" sleep 25000 >/dev/null
info "Container created"

# ── Step 3: Provision + build via setup_container.sh ────────────────────────

info "Provisioning + building v1/v2..."
# shellcheck disable=SC2086
"$SCRIPT_DIR/setup_container.sh" \
    --skip-fuzzer-build \
    --fuzzer-bin "$FUZZER_BIN" \
    $PATCH_V1_ARG \
    "$CONTAINER" \
    "$BUILD_CFG" \
    "$RUNTIME_CFG" \
    "$PATCH_ARG"

info "Build complete"

# ── Step 4: Run fuzzer ──────────────────────────────────────────────────────

info "Starting fuzzer (blocking — duration set by config max_seconds)..."
docker exec "$CONTAINER" bash -c \
    "/testcase/libafl-fuzzer /testcase/libafl-runtime_config.toml > /testcase/fuzz.log 2>&1"
info "Fuzzer finished"

# ── Step 5: Collect results ─────────────────────────────────────────────────

info "Collecting results → $RESULTS_DIR"
mkdir -p "$RESULTS_DIR"
docker cp "$CONTAINER:/testcase/fuzz.log" "$RESULTS_DIR/fuzz.log"
docker cp "$CONTAINER:/testcase/$OUTPUT_SUBDIR" "$RESULTS_DIR/$OUTPUT_SUBDIR" 2>/dev/null || \
    info "Warning: findings dir $OUTPUT_SUBDIR not found in container"

# Provenance: capture the source-tree state that was actually built for v1/v2.
# These are git-diff outputs from build_harness.py, written to /testcase
# during the build (capture_final_diff helper).
docker cp "$CONTAINER:/testcase/v1_final.diff" "$RESULTS_DIR/v1_final.diff" 2>/dev/null || \
    info "Warning: /testcase/v1_final.diff not found in container"
docker cp "$CONTAINER:/testcase/v2_final.diff" "$RESULTS_DIR/v2_final.diff" 2>/dev/null || \
    info "Warning: /testcase/v2_final.diff not found in container"

# ── Step 6: Stop container ──────────────────────────────────────────────────

info "Stopping container"
docker stop "$CONTAINER" >/dev/null 2>&1 || true

info "CAMPAIGN_DONE: $PROJECT-$CVE/$VARIANT"
