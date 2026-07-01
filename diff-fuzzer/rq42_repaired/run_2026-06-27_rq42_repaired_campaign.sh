#!/usr/bin/env bash
# run_2026-06-27_rq42_repaired_campaign.sh — fuzz the RQ4.2 repaired patches.
# 35 CVEs x {vuln_vs_rq4-oh-5.2-fuzz, vuln_vs_rq4-oh-5.2-nofuzz}, 1h each.
# bash 4+ (associative arrays, wait -n). Validate paths via env overrides if the
# run-machine layout differs from the dev (nested) layout.
set -u -o pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# Nested dev/clone layout: this script is diff-fuzzer/rq42_repaired/.
RUN_CAMPAIGN="${DFW_RUN_CAMPAIGN:-$SCRIPT_DIR/../run_campaign.sh}"
CONFIGS_DIR="${DFW_CONFIGS_DIR:-$SCRIPT_DIR/../../configs}"
SUBSET_FILE="${DFW_SUBSET_FILE:-$SCRIPT_DIR/subset_rq42_repaired.txt}"
CAMPAIGN_LABEL="${DFW_CAMPAIGN_LABEL:-06_27_fuzz_1h}"
MAIN_LOG="$SCRIPT_DIR/rq42_repaired_campaign.log"
MAX_CONCURRENT="${MAX_CONCURRENT:-6}"          # TUNE per machine
# Override DFW_VARIANT_ORDER (space-separated) for a different token base, e.g. regfb.
VARIANT_ORDER=(vuln_vs_rq4-oh-5.2-fuzz vuln_vs_rq4-oh-5.2-nofuzz)
[ -n "${DFW_VARIANT_ORDER:-}" ] && read -ra VARIANT_ORDER <<< "$DFW_VARIANT_ORDER"

DRY_RUN=0; [[ "${1:-}" == "--dry-run" ]] && DRY_RUN=1
[[ -f "$SUBSET_FILE" ]]    || { echo "missing subset: $SUBSET_FILE" >&2; exit 1; }
[[ -d "$CONFIGS_DIR" ]]    || { echo "missing configs dir: $CONFIGS_DIR" >&2; exit 1; }
[[ -x "$RUN_CAMPAIGN" ]]   || { echo "run_campaign.sh not executable: $RUN_CAMPAIGN" >&2; exit 1; }

# Job list = each CVE x each existing variant (skips markerless/absent variants).
JOBS=()
while IFS= read -r line; do
  [[ -z "$line" || "$line" == \#* ]] && continue
  proj=${line%%.cve-*}; cve=${line##*.cve-}
  cve_dir="$CONFIGS_DIR/$proj/$proj-$cve"
  for v in "${VARIANT_ORDER[@]}"; do
    [[ -f "$cve_dir/$v/build_config.toml" ]] || continue
    JOBS+=("$proj $cve $v")
  done
done < "$SUBSET_FILE"
TOTAL=${#JOBS[@]}
echo "[orch] $(date -u +%FT%TZ) starting: $TOTAL jobs, max $MAX_CONCURRENT concurrent" | tee "$MAIN_LOG"

if [[ "$DRY_RUN" -eq 1 ]]; then printf '%s\n' "${JOBS[@]}"; echo "[orch] dry-run: $TOTAL jobs"; exit 0; fi

declare -A PID_TO_JOB=(); declare -a SUCCEEDED=(); declare -a FAILED=(); CONSEC_FAILS=0; abort=0
launch_job() { local idx=$1; read -r proj cve variant <<< "${JOBS[$idx]}"
  local job_log="/tmp/rq42_repaired_job-${idx}.log"; local label="$proj.$cve/$variant"
  echo "[orch] $(date -u +%FT%TZ) launch [$((idx+1))/$TOTAL] $label -> $job_log" | tee -a "$MAIN_LOG"
  ( "$RUN_CAMPAIGN" "$proj" "$cve" "$variant" "$CAMPAIGN_LABEL" > "$job_log" 2>&1 ) &
  PID_TO_JOB[$!]="$idx"; }
wait_one() { wait -n 2>/dev/null || true
  for pid in "${!PID_TO_JOB[@]}"; do
    if ! kill -0 "$pid" 2>/dev/null; then
      local idx=${PID_TO_JOB[$pid]}; unset 'PID_TO_JOB[$pid]'
      read -r proj cve variant <<< "${JOBS[$idx]}"; local job_log="/tmp/rq42_repaired_job-${idx}.log"
      if grep -q "CAMPAIGN_DONE" "$job_log" 2>/dev/null; then
        echo "[orch] done [#$((idx+1))] $proj.$cve/$variant ok" | tee -a "$MAIN_LOG"; SUCCEEDED+=("$idx"); CONSEC_FAILS=0
      else
        echo "[orch] done [#$((idx+1))] $proj.$cve/$variant FAILED ($job_log)" | tee -a "$MAIN_LOG"; FAILED+=("$idx"); CONSEC_FAILS=$((CONSEC_FAILS+1))
      fi; return; fi
  done; }
next_idx=0
while (( next_idx < TOTAL )) || (( ${#PID_TO_JOB[@]} > 0 )); do
  if (( abort == 0 )); then
    while (( ${#PID_TO_JOB[@]} < MAX_CONCURRENT )) && (( next_idx < TOTAL )); do launch_job "$next_idx"; next_idx=$((next_idx+1)); done
  fi
  if (( ${#PID_TO_JOB[@]} > 0 )); then wait_one
    if (( CONSEC_FAILS >= 2 )) && (( abort == 0 )); then abort=1
      echo "[orch] $(date -u +%FT%TZ) ABORT: 2 consecutive failures — draining ${#PID_TO_JOB[@]} in-flight" | tee -a "$MAIN_LOG"; fi
  fi
done
echo "[orch] $(date -u +%FT%TZ) all done. succeeded=${#SUCCEEDED[@]} failed=${#FAILED[@]}" | tee -a "$MAIN_LOG"
for idx in "${FAILED[@]}"; do echo "  - ${JOBS[$idx]} (/tmp/rq42_repaired_job-${idx}.log)" | tee -a "$MAIN_LOG"; done
(( abort == 1 )) && exit 2; (( ${#FAILED[@]} > 0 )) && exit 1; exit 0
