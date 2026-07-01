#!/usr/bin/env bash
# fresh_fuzz_repaired.sh — RQ4.2 fresh differential-fuzz evaluation of a repaired patch.
#
# Derives a `vuln_vs_repaired` campaign (v1 = vulnerable, v2 = the repaired patch
# produced by OpenHands) via create_variant.py, runs it with run_campaign.sh, and
# copies the findings into $RQ42_FRESH_FUZZ_OUTPUT_DIR. The runner counts the
# divergences found there as `divergence_after`.
#
# Use as an instance `fresh_fuzz` command, invoked by human-triggered
# post-evaluation (cwd is a COPY of the repaired workspace under
# post_evaluation/repaired_workspace; post-evaluation sets RQ42_REPAIRED_FULL_PATCH
# and RQ42_FRESH_FUZZ_OUTPUT_DIR as absolute paths):
#   bash /abs/path/rq4_2/scripts/fresh_fuzz_repaired.sh \
#     <project> <cve> <base_vuln_variant> "$RQ42_REPAIRED_FULL_PATCH" [seconds]
#
# <base_vuln_variant> must be vuln_vs_agentic-5.2; the script derives the fresh
# vuln_vs_repaired campaign (v1 = vulnerable, v2 = the repaired patch) from it.
#
# Prereqs: Docker + the secbench image, and the fuzzer built at the path
# run_campaign.sh expects (see repo README). The base variant must be a
# vuln_vs_* sibling so the divergence-rule set matches.
#
# CAVEAT: if the repaired patch touches no instrumentable site, create_variant
# reports skipped_markers0 and the patch-reached gate can never fire — the
# campaign finds nothing and the runner reads divergence_after=0. Exclude such
# instances from the resolved count.
set -euo pipefail

PROJECT="$1"; CVE="$2"; BASE_VARIANT="$3"; REPAIRED_PATCH="$4"; SECONDS_BUDGET="${5:-600}"
: "${RQ42_FRESH_FUZZ_OUTPUT_DIR:?must be set by the runner}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
CONFIGS_DIR="$REPO_ROOT/configs"
CVE_DIR="$CONFIGS_DIR/$PROJECT/$PROJECT-$CVE"
NEW_VARIANT="vuln_vs_repaired"

# create_variant.py and setup_container.sh only (re)generate the instrumented
# .instr.diff/.markers.diff when missing, so stale artifacts from a prior run
# would be fuzzed instead of this repaired patch. Clear them and the old variant.
rm -rf "$CVE_DIR/$NEW_VARIANT"
rm -f "$CVE_DIR/repaired.diff" "$CVE_DIR/repaired.instr.diff" "$CVE_DIR/repaired.markers.diff"
python3 "$REPO_ROOT/rq4_2/repair_patch_filter.py" "$REPAIRED_PATCH" "$CVE_DIR/repaired.diff" \
  --summary-json "$CVE_DIR/repaired.filter_summary.json"

python3 "$CONFIGS_DIR/create_variant.py" \
  --cve-dir "$CVE_DIR" \
  --base-variant "$BASE_VARIANT" \
  --target-patch repaired.diff \
  --new-variant "$NEW_VARIANT"

RUNTIME_CFG="$CVE_DIR/$NEW_VARIANT/runtime_config.toml"
sed -i.bak "s/^\([[:space:]]*max_seconds[[:space:]]*=[[:space:]]*\).*/\1$SECONDS_BUDGET/" "$RUNTIME_CFG"
rm -f "$RUNTIME_CFG.bak"

RESULTS_ROOT="$(mktemp -d)"
DFW_RESULTS_ROOT="$RESULTS_ROOT" \
  "$REPO_ROOT/diff-fuzzer/run_campaign.sh" "$PROJECT" "$CVE" "$NEW_VARIANT" rq42_fresh

mkdir -p "$RQ42_FRESH_FUZZ_OUTPUT_DIR"
cp -R "$RESULTS_ROOT/$PROJECT/$PROJECT-$CVE/$NEW_VARIANT/rq42_fresh/." "$RQ42_FRESH_FUZZ_OUTPUT_DIR/"
