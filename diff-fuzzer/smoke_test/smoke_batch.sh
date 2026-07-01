#!/bin/bash
# smoke_batch.sh — batch smoke test multiple CVEs across all variants.
#
# Usage:
#   smoke_batch.sh <cve-list-file> [--parallel N] [--results-out PATH]
#
# <cve-list-file>: text file with one CVE per line. Two formats accepted:
#   1. Container form:   <project>.cve-<id>            e.g. gpac.cve-2023-0760
#   2. Dir-slug form:    <project>/<cve-dir>           e.g. gpac/gpac-2023-0760
# Blank lines and lines starting with '#' are ignored.
#
# Options:
#   --parallel N        max concurrent variants kept running at once (default: 8).
#                       Rolling window: as soon as ONE job finishes, the next
#                       queued job starts — no waiting for a whole batch to drain.
#   --results-out PATH  JSONL append path for per-variant results
#
# Env vars:
#   PYTHON_CMD          how to invoke Python on the target machine
#                       (default: "conda run -n diff-fuzzer python")
#
# Final summary: pass/fail/error counts per CVE.

set -u

# ── Args ─────────────────────────────────────────────────────────────────────
CVE_LIST=""
PARALLEL=8
# "/tmp/hello-$(date +"%d-%m-%Y").txt"
DATE=`date +%m-%d`
RESULTS_OUT="logs/smoke_batch_results_${DATE}.jsonl"

print_usage() {
    sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
    case "$1" in
        --parallel)    PARALLEL="$2"; shift 2 ;;
        --results-out) RESULTS_OUT="$2"; shift 2 ;;
        -h|--help)     print_usage; exit 0 ;;
        -*)            echo "Unknown flag: $1" >&2; exit 2 ;;
        *)
            if [ -z "$CVE_LIST" ]; then
                CVE_LIST="$1"; shift
            else
                echo "Unexpected positional arg: $1" >&2; exit 2
            fi
            ;;
    esac
done

if [ -z "$CVE_LIST" ]; then
    echo "Usage: $0 <cve-list-file> [--parallel N] [--results-out PATH]" >&2
    exit 2
fi
if [ ! -f "$CVE_LIST" ]; then
    echo "CVE list file not found: $CVE_LIST" >&2
    exit 2
fi
# Resolve CVE_LIST to an absolute path BEFORE the cd below, so relative paths
# remain valid after we cd to the repo root. Bash 3.2 portable (no realpath).
CVE_LIST="$(cd "$(dirname "$CVE_LIST")" && pwd)/$(basename "$CVE_LIST")"
# Same for RESULTS_OUT if it's relative — append-mode write needs a stable path.
case "$RESULTS_OUT" in
    /*) : ;;
    *)  RESULTS_OUT="$(pwd)/$RESULTS_OUT" ;;
esac

# ── Env ──────────────────────────────────────────────────────────────────────
PYTHON_CMD="${PYTHON_CMD:-conda run -n diff-fuzzer python}"

# Repo root (script lives in libafl-diff-fuzz/configs/)
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

# 9-variant allowlist
VARIANT_RE='^(vuln_vs_dev|vuln_vs_secbench|dev_vs_secbench|vuln_vs_(agentic|smola)-(5-mini|5\.2)|dev_vs_(agentic|smola)-(5-mini|5\.2))$'

# ── Read CVE list ────────────────────────────────────────────────────────────
CVES=()
while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    # trim leading + trailing whitespace
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    [ -z "$line" ] && continue
    case "$line" in \#*) continue ;; esac
    # Normalize container-form `<project>.cve-<id>` to dir-slug `<project>/<project>-<id>`.
    # Leave existing `<project>/<cve-dir>` slugs untouched.
    case "$line" in
        */*) : ;;                                   # already dir-slug form
        *.cve-*)
            proj="${line%%.cve-*}"
            cve_id="${line#*.cve-}"
            line="$proj/$proj-$cve_id"
            ;;
    esac
    CVES+=("$line")
done < "$CVE_LIST"

if [ "${#CVES[@]}" -eq 0 ]; then
    echo "No CVEs to smoke (list empty after filtering)." >&2
    exit 0
fi

# ── Build flat (cve, variant) job list ───────────────────────────────────────
JOBS=()
MISSING=()
for cve in "${CVES[@]}"; do
    cve_dir="configs/$cve"
    if [ ! -d "$cve_dir" ]; then
        MISSING+=("$cve")
        continue
    fi
    while IFS= read -r v; do
        [ -n "$v" ] && JOBS+=("$cve|$v")
    done < <(ls "$cve_dir/" 2>/dev/null | grep -E "$VARIANT_RE" | sort)
done

TOTAL="${#JOBS[@]}"
echo "smoke_batch: ${#CVES[@]} CVEs requested, $TOTAL (cve, variant) jobs queued"
echo "smoke_batch: parallel=$PARALLEL"
echo "smoke_batch: PYTHON_CMD=$PYTHON_CMD"
echo "smoke_batch: results → $RESULTS_OUT"
if [ "${#MISSING[@]}" -gt 0 ]; then
    echo "smoke_batch: ⚠ skipped (config dir not found): ${MISSING[*]}"
fi
echo

if [ "$TOTAL" -eq 0 ]; then
    echo "No (CVE, variant) pairs to smoke. Exiting."
    exit 0
fi

# ── Worker ───────────────────────────────────────────────────────────────────
run_one() {
    local cve="$1"
    local v="$2"
    local cve_dir="configs/$cve"
    local slug=$(echo "$cve" | tr '/' '-')
    local log="logs/smoke_batch_${DATE}/smoke_batch-$slug-$v.log"
    local start=$(date +%s)
    local args=(--cve-dir "$cve_dir" --variant "$v" --results-out "$RESULTS_OUT")
    case "$v" in
        dev_vs_*) args+=(--patch-v1 "$cve_dir/dev_patch.diff") ;;
    esac
    $PYTHON_CMD configs/smoke_driver.py "${args[@]}" > "$log" 2>&1
    local rc=$?
    local dur=$(($(date +%s) - start))
    echo "  $(date -u +%T) [$cve/$v] rc=$rc dur=${dur}s log=$log"
}

# ── Run with a rolling window of N concurrent jobs ───────────────────────────
mkdir -p "logs/smoke_batch_${DATE}" "$(dirname "$RESULTS_OUT")"

declare -A PID_TO_JOB=()
launch_job() {
    local idx="$1" job="${JOBS[$1]}"
    run_one "${job%|*}" "${job#*|}" &
    PID_TO_JOB[$!]="$idx"
}
reap_finished() {
    # Block until ≥1 job exits, then drop ALL exited pids (frees ≥1 slot).
    wait -n 2>/dev/null || true
    local pid
    for pid in "${!PID_TO_JOB[@]}"; do
        kill -0 "$pid" 2>/dev/null || unset 'PID_TO_JOB[$pid]'
    done
}

next=0
START_ALL=$(date +%s)
while (( next < TOTAL )) || (( ${#PID_TO_JOB[@]} > 0 )); do
    # Top the window back up to PARALLEL.
    while (( ${#PID_TO_JOB[@]} < PARALLEL )) && (( next < TOTAL )); do
        launch_job "$next"
        echo ">> launch [$((next+1))/$TOTAL] (running ${#PID_TO_JOB[@]}/$PARALLEL): ${JOBS[$next]%|*}/${JOBS[$next]#*|}"
        next=$((next+1))
    done
    # Wait for a slot to free, then loop to refill immediately.
    (( ${#PID_TO_JOB[@]} > 0 )) && reap_finished
done
DUR_ALL=$(($(date +%s) - START_ALL))

# ── Summary (count results written during this run) ──────────────────────────
echo
echo ">> DONE in ${DUR_ALL}s. Summary from $RESULTS_OUT:"
echo
if [ -f "$RESULTS_OUT" ]; then
    # NOTE: `conda run python -` swallows stdin silently. Use a temp script
    # file instead so the summary works under any PYTHON_CMD setting.
    SUMMARY_PY="logs/smoke_batch_summary_${DATE}.$$.py"
    cat > "$SUMMARY_PY" <<'PYEOF'
import json, sys
from collections import defaultdict

results_path = sys.argv[1]
cves_in_run = set(sys.argv[2:])

# A CVE can be smoked multiple times; for the summary we want the LATEST
# status per (cve, variant). JSONL is append-only, so we keep the last entry.
latest = {}
with open(results_path) as f:
    for line in f:
        try:
            r = json.loads(line)
        except Exception:
            continue
        cve = r.get("cve", "")
        if cve not in cves_in_run:
            continue
        key = (cve, r.get("variant", ""))
        latest[key] = r.get("status", "?")

counts = defaultdict(lambda: defaultdict(int))
for (cve, _), status in latest.items():
    counts[cve][status] += 1

if not counts:
    print("  (no results matched the CVEs in this run)")
    sys.exit(0)

total_pass = total_fail = total_error = 0
for cve in sorted(counts):
    c = counts[cve]
    p = c.get("PASS", 0); f = c.get("FAIL", 0); e = c.get("ERROR", 0)
    n = p + f + e + sum(v for k, v in c.items() if k not in ("PASS", "FAIL", "ERROR"))
    total_pass += p; total_fail += f; total_error += e
    other = {k: v for k, v in c.items() if k not in ("PASS", "FAIL", "ERROR")}
    extra = f"  other={dict(other)}" if other else ""
    print(f"  {cve:<45s} PASS={p:>2}  FAIL={f:>2}  ERROR={e:>2}  (n={n}){extra}")

print()
print(f"  TOTAL: PASS={total_pass}  FAIL={total_fail}  ERROR={total_error}")
PYEOF
    $PYTHON_CMD "$SUMMARY_PY" "$RESULTS_OUT" "${CVES[@]}"
    rm -f "$SUMMARY_PY"
else
    echo "  (results file not found)"
fi
