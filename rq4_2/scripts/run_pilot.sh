#!/usr/bin/env bash
# Resume helper for the agent-generated-tests experiment (see rq4_2/HANDOFF_agent_generated_tests.md).
#
# Prereq (run in a REAL terminal — bw unlock needs a TTY):
#   export BW_SESSION=$(bw unlock --raw)
# The experiment script then fetches the OpenAI key itself from the bw item
# 'OPENAI_API_KEY (arise-sec-lion)' at generation time. (You may still pre-export
# LLM_API_KEY to override the bw lookup.)
#
# Usage:
#   rq4_2/scripts/run_pilot.sh snapshot       # copy /private/tmp source caches to a persistent dir
#   rq4_2/scripts/run_pilot.sh pilot          # 3 CVEs, run_id=ag_func_pilot
#   rq4_2/scripts/run_pilot.sh full           # all 67, run_id=ag_func_gpt52_<stamp>
#   rq4_2/scripts/run_pilot.sh signal [run_id] # print vuln-pass rate + cross-tab + venn
# pilot/full auto-restore the caches from the snapshot if a reboot wiped /private/tmp.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"
SCRIPT="rq4_2/scripts/run_agent_generated_tests_experiment.py"
RUNS_DIR="rq4_2/agent_generated_tests_runs"
MODE="${1:-pilot}"

# Source caches (the python script's defaults) + a persistent snapshot that survives a /private/tmp wipe.
ER="/private/tmp/rq42_input_repos/rq42_full_gpt52_20260627_040001"   # pre-checked-out vuln repos (non-mirror projects)
WR="/private/tmp/rq42_agent_generated_tests"                          # work root; source_cache holds the git mirrors
PERSIST="${RQ42_PERSIST:-$HOME/rq42_cache_persist}"

ensure_caches() {   # restore caches after a reboot wiped /private/tmp, so the run never re-clones from GitHub
  if [ ! -d "$ER" ] && [ -d "$PERSIST/input_repos" ]; then
    echo "restoring input_repos from snapshot ..."; mkdir -p "$(dirname "$ER")"; cp -a "$PERSIST/input_repos" "$ER"
  fi
  if [ ! -d "$WR/source_cache" ] && [ -d "$PERSIST/source_cache" ]; then
    echo "restoring source_cache from snapshot ..."; mkdir -p "$WR"; cp -a "$PERSIST/source_cache" "$WR/source_cache"
  fi
}

print_signal() {
  local run_id="${1:-ag_func_pilot}"
  local csv="$RUNS_DIR/$run_id/patch_evaluation_results.csv"
  [ -f "$csv" ] || { echo "no results yet: $csv"; exit 1; }
  python3 - "$csv" <<'PY'
import csv, sys, collections
rows = list(csv.DictReader(open(sys.argv[1], newline="")))
def t(v): return v in (True,"True","true","1",1)
n = len(rows)
status = collections.Counter(r["status"] for r in rows)
ran = [r for r in rows if r["status"] in ("completed","patch_failed")]
vp = sum(1 for r in ran if t(r["vulnerable_success"]))
ct = collections.Counter((t(r["vulnerable_success"]), t(r["patched_success"])) for r in ran)
agent = sum(1 for r in rows if t(r["agent_generated_failure"]))
print(f"rows={n}  status={dict(status)}")
print(f"ran(with tests)={len(ran)}  vulnerable_success={vp}/{len(ran)} "
      f"({(100*vp/len(ran) if ran else 0):.1f}%)   [old baseline was 3.5%]")
for vk in (True, False):
    for pk in (True, False):
        print(f"  vuln_pass={vk!s:5} patched_pass={pk!s:5}: {ct[(vk,pk)]}")
print(f"agent_generated_failure (the Fig-5 third set) = {agent}")
PY
  echo "venn: $RUNS_DIR/$run_id/analysis/venn_counts.json"
}

if [ "$MODE" = "pilot" ] || [ "$MODE" = "full" ]; then
  if [ -z "${LLM_API_KEY:-}" ] && [ -z "${BW_SESSION:-}" ]; then
    echo "Need an unlocked vault so the script can fetch the OpenAI key:" >&2
    echo "  export BW_SESSION=\$(bw unlock --raw)   # in a REAL terminal (TTY)" >&2
    echo "(or pre-export LLM_API_KEY to override). See HANDOFF." >&2
    exit 1
  fi
fi

EXTRA=()
case "$MODE" in
  signal)
    print_signal "${2:-ag_func_pilot}"; exit 0 ;;
  snapshot)
    mkdir -p "$PERSIST"
    [ -d "$ER" ] && { echo "snapshot input_repos ..."; rm -rf "$PERSIST/input_repos"; cp -a "$ER" "$PERSIST/input_repos"; } || echo "WARN: $ER absent"
    [ -d "$WR/source_cache" ] && { echo "snapshot source_cache ..."; rm -rf "$PERSIST/source_cache"; cp -a "$WR/source_cache" "$PERSIST/source_cache"; } || echo "WARN: $WR/source_cache absent"
    echo "snapshot at $PERSIST:"; du -sh "$PERSIST"/* 2>/dev/null; exit 0 ;;
  pilot)
    RUN_ID="ag_func_pilot"
    ONLY=(--only exiv2-2017-14859 libplist-2017-5545 gpac-2023-0770)
    rm -rf "$RUNS_DIR/ag_func_pilot"      # clean slate so evaluate does not skip via stale CSV
    ;;
  full)
    RUN_ID="ag_func_gpt52_$(date +%Y%m%d_%H%M%S)"
    ONLY=()
    EXTRA=(--test-timeout-sec 1800)   # heavy projects rebuild from scratch per variant under load
    ;;
  *)
    echo "usage: $0 [pilot|full|signal [run_id]|snapshot]"; exit 1 ;;
esac

ensure_caches   # pilot/full only reach here; restore source caches if a reboot wiped /private/tmp

LOG="/tmp/${RUN_ID}.log"
echo "launching mode=$MODE run_id=$RUN_ID"
echo "log: $LOG"
nohup uv run python "$SCRIPT" all --run-id "$RUN_ID" "${ONLY[@]}" "${EXTRA[@]}" > "$LOG" 2>&1 &
PID=$!
echo "PID $PID"
echo "watch:   tail -f $LOG"
echo "signal:  rq4_2/scripts/run_pilot.sh signal $RUN_ID"
