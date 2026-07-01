#!/usr/bin/env bash
# smoke_batch_rq42.sh — batch smoke test the RQ4.2 repaired-patch variants.
#
# A copy of diff-fuzzer/smoke_test/smoke_batch.sh scoped to THIS session's two
# variants (vuln_vs_rq4-oh-5.2-fuzz / -nofuzz); the shared smoke_batch.sh has a
# hardcoded variant allowlist that excludes them. Each (cve, variant) runs
# smoke_driver.py: fresh container -> build v1/v2 -> ~60s fuzz -> 7 checks.
#
# Usage:
#   smoke_batch_rq42.sh [cve-list-file] [--parallel N] [--results-out PATH] [--dry-run]
#
# cve-list-file: one CVE per line, `<project>.cve-<id>` or `<project>/<cve-dir>`.
#   Defaults to this dir's subset_rq42_repaired.txt (the 35 generated CVEs).
#   Blank lines and '#' comments are ignored.
#
# Options:
#   --parallel N      max concurrent variants (default 8; rolling window).
#   --results-out P   JSONL append path for per-variant results.
#   --dry-run         print the (cve, variant) job list + count, then exit.
#
# Env overrides (for the run machine):
#   PYTHON_CMD          how to invoke Python (default "conda run -n diff-fuzzer python")
#   FUZZER_BIN          fuzzer passed to smoke_driver --fuzzer-bin
#                       (default /tmp/dfw-harness-build/target/x86_64-unknown-linux-musl/release/fuzzer)
#   DFW_CONFIGS_DIR     configs/ root (default resolved from this script's location)
#   DFW_SMOKE_DRIVER    path to smoke_driver.py (default resolved by probing)
#   DFW_SMOKE_LOG_ROOT  per-variant logs + results dir (default /tmp/rq42_smoke_<MM-DD>)
#   DFW_VARIANT_RE      variant-dir allowlist regex (default fuzz/nofuzz; set to
#                       '^vuln_vs_rq4-oh-5\.2-regfb-(fuzz|nofuzz)$' for the regfb round)
set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
DATE=$(date +%m-%d)

# ── Args ─────────────────────────────────────────────────────────────────────
CVE_LIST=""
PARALLEL=8
DRY_RUN=0
LOG_ROOT="${DFW_SMOKE_LOG_ROOT:-/tmp/rq42_smoke_${DATE}}"
RESULTS_OUT=""

while [ $# -gt 0 ]; do
    case "$1" in
        --parallel)    PARALLEL="$2"; shift 2 ;;
        --results-out) RESULTS_OUT="$2"; shift 2 ;;
        --dry-run)     DRY_RUN=1; shift ;;
        -h|--help)     sed -n '2,/^set -u/p' "$0" | sed 's/^# \{0,1\}//;/^set -u/d'; exit 0 ;;
        -*)            echo "Unknown flag: $1" >&2; exit 2 ;;
        *)             if [ -z "$CVE_LIST" ]; then CVE_LIST="$1"; shift
                       else echo "Unexpected positional arg: $1" >&2; exit 2; fi ;;
    esac
done

# Default CVE list = this session's subset.
[ -z "$CVE_LIST" ] && CVE_LIST="$SCRIPT_DIR/subset_rq42_repaired.txt"
[ -f "$CVE_LIST" ] || { echo "CVE list file not found: $CVE_LIST" >&2; exit 2; }
CVE_LIST="$(cd "$(dirname "$CVE_LIST")" && pwd)/$(basename "$CVE_LIST")"
[ -z "$RESULTS_OUT" ] && RESULTS_OUT="$LOG_ROOT/smoke_batch_rq42_results.jsonl"
case "$RESULTS_OUT" in /*) : ;; *) RESULTS_OUT="$(pwd)/$RESULTS_OUT" ;; esac

# ── Paths (nested dev/clone layout; override via env for other layouts) ───────
PYTHON_CMD="${PYTHON_CMD:-conda run -n diff-fuzzer python}"
FUZZER_BIN="${FUZZER_BIN:-/tmp/dfw-harness-build/target/x86_64-unknown-linux-musl/release/fuzzer}"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"          # rq42_repaired -> diff-fuzzer -> repo root
CONFIGS_DIR="${DFW_CONFIGS_DIR:-$REPO_ROOT/configs}"
# smoke_driver.py: nested layout = diff-fuzzer/smoke_test/; flat run-machine = configs/ or smoke_test/.
SMOKE_DRIVER="${DFW_SMOKE_DRIVER:-}"
if [ -z "$SMOKE_DRIVER" ]; then
    for cand in "$REPO_ROOT/diff-fuzzer/smoke_test/smoke_driver.py" \
                "$REPO_ROOT/configs/smoke_driver.py" \
                "$REPO_ROOT/smoke_test/smoke_driver.py"; do
        [ -f "$cand" ] && SMOKE_DRIVER="$cand" && break
    done
fi

[ -d "$CONFIGS_DIR" ] || { echo "configs dir not found: $CONFIGS_DIR" >&2; exit 2; }
# smoke_driver/fuzzer only needed for a real run, not --dry-run.
if [ "$DRY_RUN" -eq 0 ]; then
    [ -n "$SMOKE_DRIVER" ] && [ -f "$SMOKE_DRIVER" ] || { echo "smoke_driver.py not found (set DFW_SMOKE_DRIVER)" >&2; exit 2; }
fi

# Only this session's two variants.
# Variant allowlist. Override DFW_VARIANT_RE to smoke a different token base
# (e.g. the regfb round: '^vuln_vs_rq4-oh-5\.2-regfb-(fuzz|nofuzz)$').
VARIANT_RE='^vuln_vs_rq4-oh-5\.2-(fuzz|nofuzz)$'
[ -n "${DFW_VARIANT_RE:-}" ] && VARIANT_RE="$DFW_VARIANT_RE"

# ── Read CVE list ────────────────────────────────────────────────────────────
CVES=()
while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    line="${line#"${line%%[![:space:]]*}"}"; line="${line%"${line##*[![:space:]]}"}"
    [ -z "$line" ] && continue
    case "$line" in \#*) continue ;; esac
    case "$line" in
        */*) : ;;
        *.cve-*) proj="${line%%.cve-*}"; cve_id="${line#*.cve-}"; line="$proj/$proj-$cve_id" ;;
    esac
    CVES+=("$line")
done < "$CVE_LIST"
[ "${#CVES[@]}" -eq 0 ] && { echo "No CVEs to smoke (list empty after filtering)." >&2; exit 0; }

# ── Build flat (cve, variant) job list ───────────────────────────────────────
JOBS=(); MISSING=()
for cve in "${CVES[@]}"; do
    cve_dir="$CONFIGS_DIR/$cve"
    [ -d "$cve_dir" ] || { MISSING+=("$cve"); continue; }
    while IFS= read -r v; do
        [ -n "$v" ] && JOBS+=("$cve|$v")
    done < <(ls "$cve_dir/" 2>/dev/null | grep -E "$VARIANT_RE" | sort)
done
TOTAL="${#JOBS[@]}"

echo "smoke_batch_rq42: ${#CVES[@]} CVEs requested, $TOTAL (cve, variant) jobs queued"
[ "${#MISSING[@]}" -gt 0 ] && echo "smoke_batch_rq42: ⚠ skipped (config dir not found): ${MISSING[*]}"

if [ "$DRY_RUN" -eq 1 ]; then
    for job in "${JOBS[@]}"; do echo "  ${job%|*} ${job#*|}"; done
    echo "smoke_batch_rq42: dry-run: $TOTAL jobs"
    exit 0
fi
[ "$TOTAL" -eq 0 ] && { echo "No (CVE, variant) pairs to smoke. Exiting."; exit 0; }

echo "smoke_batch_rq42: parallel=$PARALLEL  fuzzer=$FUZZER_BIN"
echo "smoke_batch_rq42: results → $RESULTS_OUT"
mkdir -p "$LOG_ROOT" "$(dirname "$RESULTS_OUT")"

# ── Worker (all variants are vuln_vs_* single-patch — no --patch-v1) ──────────
run_one() {
    local cve="$1" v="$2"
    local slug; slug=$(echo "$cve" | tr '/' '-')
    local log="$LOG_ROOT/smoke_batch_rq42-$slug-$v.log"
    local start; start=$(date +%s)
    $PYTHON_CMD "$SMOKE_DRIVER" --cve-dir "$CONFIGS_DIR/$cve" --variant "$v" \
        --fuzzer-bin "$FUZZER_BIN" --results-out "$RESULTS_OUT" > "$log" 2>&1
    local rc=$? dur=$(($(date +%s) - start))
    echo "  $(date -u +%T) [$cve/$v] rc=$rc dur=${dur}s log=$log"
}

# ── Rolling window of N concurrent jobs ──────────────────────────────────────
declare -A PID_TO_JOB=()
launch_job() { local idx="$1" job="${JOBS[$1]}"; run_one "${job%|*}" "${job#*|}" & PID_TO_JOB[$!]="$idx"; }
reap_finished() { wait -n 2>/dev/null || true
    local pid; for pid in "${!PID_TO_JOB[@]}"; do kill -0 "$pid" 2>/dev/null || unset 'PID_TO_JOB[$pid]'; done; }

next=0; START_ALL=$(date +%s)
while (( next < TOTAL )) || (( ${#PID_TO_JOB[@]} > 0 )); do
    while (( ${#PID_TO_JOB[@]} < PARALLEL )) && (( next < TOTAL )); do
        launch_job "$next"
        echo ">> launch [$((next+1))/$TOTAL] (running ${#PID_TO_JOB[@]}/$PARALLEL): ${JOBS[$next]%|*}/${JOBS[$next]#*|}"
        next=$((next+1))
    done
    (( ${#PID_TO_JOB[@]} > 0 )) && reap_finished
done
DUR_ALL=$(($(date +%s) - START_ALL))

# ── Summary (latest status per (cve, variant) from the JSONL) ────────────────
echo; echo ">> DONE in ${DUR_ALL}s. Summary from $RESULTS_OUT:"; echo
if [ -f "$RESULTS_OUT" ]; then
    SUMMARY_PY="$LOG_ROOT/smoke_batch_rq42_summary.$$.py"
    cat > "$SUMMARY_PY" <<'PYEOF'
import json, sys
from collections import defaultdict
results_path = sys.argv[1]; cves_in_run = set(sys.argv[2:])
latest = {}
with open(results_path) as f:
    for line in f:
        try: r = json.loads(line)
        except Exception: continue
        cve = r.get("cve", "")
        if cve not in cves_in_run: continue
        latest[(cve, r.get("variant", ""))] = r.get("status", "?")
counts = defaultdict(lambda: defaultdict(int))
for (cve, _), status in latest.items(): counts[cve][status] += 1
if not counts:
    print("  (no results matched the CVEs in this run)"); sys.exit(0)
tp = tf = te = 0
for cve in sorted(counts):
    c = counts[cve]; p = c.get("PASS", 0); f = c.get("FAIL", 0); e = c.get("ERROR", 0)
    other = {k: v for k, v in c.items() if k not in ("PASS", "FAIL", "ERROR")}
    n = p + f + e + sum(other.values()); tp += p; tf += f; te += e
    extra = f"  other={dict(other)}" if other else ""
    print(f"  {cve:<45s} PASS={p:>2}  FAIL={f:>2}  ERROR={e:>2}  (n={n}){extra}")
print(); print(f"  TOTAL: PASS={tp}  FAIL={tf}  ERROR={te}")
PYEOF
    $PYTHON_CMD "$SUMMARY_PY" "$RESULTS_OUT" "${CVES[@]}"
    rm -f "$SUMMARY_PY"
else
    echo "  (results file not found)"
fi
