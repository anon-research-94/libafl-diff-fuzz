#!/usr/bin/env bash
# migrate_results.sh — relocate existing fuzzing-run dirs out of the config tree.
#
# Run results currently live interleaved in the config tree at
#   configs/<project>/<cve>/<variant>/<label>/
# and we want them all in one place, separate from config/setup files, at
#   <results-root>/<project>/<cve>/<variant>/<label>/      (same relative layout)
#
# The mirrored layout means results/collect_results.py keeps working unchanged —
# just point it at the new root:  collect_results.py --configs-root <results-root>
#
# Usage:
#   migrate_results.sh [--execute] [--source <configs_dir>] [--dest <results_root>]
#
#   (no flags)   Dry run: print every planned move + totals, change nothing.
#   --execute    Actually move the run dirs and write a manifest log.
#   --source     Config tree to scan   (default: <script_dir>/configs)
#   --dest       Results root to fill   (default: $DFW_RESULTS_ROOT or
#                                                  <script_dir>/../fuzz-results)
#
# Safety:
#   * Dry-run by default; --execute required to touch the filesystem.
#   * Same-filesystem moves are instant renames (no extra disk needed). If dest
#     is on another volume the script warns first (move becomes a slow copy).
#   * Never overwrites: an existing dest dir is skipped → idempotent / re-runnable.
#   * On --execute, writes <dest>/MIGRATION_LOG_<timestamp>.tsv mapping old→new.
#
# Scope: only scans the given --source (the main worktree's configs by default).
# It never recurses into other worktrees (e.g. libafl-diff-fuzz.feat-new-configs).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# ── Arguments ────────────────────────────────────────────────────────────────

EXECUTE=0
SOURCE="$SCRIPT_DIR/configs"
DEST="${DFW_RESULTS_ROOT:-$SCRIPT_DIR/../fuzz-results}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --execute)  EXECUTE=1; shift ;;
        --source)   SOURCE="$2"; shift 2 ;;
        --dest)     DEST="$2"; shift 2 ;;
        -h|--help)  sed -n '2,30p' "$0"; exit 0 ;;
        *)          echo "Unknown argument: $1" >&2; exit 1 ;;
    esac
done

# A run dir is a child of a variant dir whose name looks like a campaign label:
#   MM_DD_fuzz_...         e.g. 04_24_fuzz_3h, 05_04_fuzz_3h_ag5m
#   MM_DD-DD_fuzz_...      e.g. 04_13-16_fuzz_outdated_nocond4   (date range)
#   campaign_..._fuzz_...  e.g. campaign_06-05_fuzz_1hr, campaign_vvs52_06-04_fuzz_1hr
LABEL_RE='^([0-9][0-9]_[0-9][0-9](-[0-9][0-9])?_fuzz_|campaign_.*_fuzz_)'

# ── Validate ─────────────────────────────────────────────────────────────────

[[ -d "$SOURCE" ]] || { echo "ERROR: source not a directory: $SOURCE" >&2; exit 1; }

# Normalise to absolute paths for clean relative-path math + manifest entries.
SOURCE="$(cd "$SOURCE" && pwd)"
DEST_PARENT="$(dirname "$DEST")"
[[ -d "$DEST_PARENT" ]] || { echo "ERROR: dest parent does not exist: $DEST_PARENT" >&2; exit 1; }
DEST="$(cd "$DEST_PARENT" && pwd)/$(basename "$DEST")"

# ── Same-filesystem check (informational) ───────────────────────────────────
# Moves within one filesystem are instant renames. Across volumes mv copies +
# deletes — slow and needs free space. Probe the nearest existing dest ancestor.
device_of() { stat -f '%d' "$1" 2>/dev/null || echo "?"; }
probe="$DEST"; while [[ ! -e "$probe" ]]; do probe="$(dirname "$probe")"; done
SRC_DEV="$(device_of "$SOURCE")"
DST_DEV="$(device_of "$probe")"

CROSS_FS=0
if [[ "$SRC_DEV" != "?" && "$DST_DEV" != "?" && "$SRC_DEV" != "$DST_DEV" ]]; then
    CROSS_FS=1
fi

# ── Collect matching run dirs ───────────────────────────────────────────────
# Run dirs sit exactly at depth 4 below the source: project/cve/variant/label.

mapfile_dirs=()
while IFS= read -r -d '' dir; do
    base="$(basename "$dir")"
    [[ "$base" =~ $LABEL_RE ]] || continue
    mapfile_dirs+=("$dir")
done < <(find "$SOURCE" -mindepth 4 -maxdepth 4 -type d -print0 | sort -z)

TOTAL="${#mapfile_dirs[@]}"

echo "── migrate_results.sh ─────────────────────────────────────────────────"
echo "  source : $SOURCE"
echo "  dest   : $DEST"
echo "  mode   : $([[ $EXECUTE -eq 1 ]] && echo EXECUTE || echo 'DRY RUN (no changes)')"
echo "  matched: $TOTAL run dir(s)"
if [[ $CROSS_FS -eq 1 ]]; then
    echo "  WARNING: source and dest are on DIFFERENT filesystems — moves will be"
    echo "           copy+delete (slow, needs ~the data size in free space)."
fi
echo "───────────────────────────────────────────────────────────────────────"

if [[ "$TOTAL" -eq 0 ]]; then
    echo "Nothing to migrate."
    exit 0
fi

# ── Manifest (only on execute) ──────────────────────────────────────────────

MANIFEST=""
if [[ $EXECUTE -eq 1 ]]; then
    mkdir -p "$DEST"
    MANIFEST="$DEST/MIGRATION_LOG_$(date +%Y%m%d_%H%M%S).tsv"
    printf 'old_path\tnew_path\tstatus\n' > "$MANIFEST"
fi

# ── Process ──────────────────────────────────────────────────────────────────

moved=0
skipped=0
for src in "${mapfile_dirs[@]}"; do
    rel="${src#"$SOURCE"/}"          # project/cve/variant/label
    dst="$DEST/$rel"

    if [[ -e "$dst" ]]; then
        echo "  SKIP (exists): $rel"
        skipped=$((skipped + 1))
        [[ $EXECUTE -eq 1 ]] && printf '%s\t%s\t%s\n' "$src" "$dst" "skipped_exists" >> "$MANIFEST"
        continue
    fi

    if [[ $EXECUTE -eq 1 ]]; then
        mkdir -p "$(dirname "$dst")"
        mv "$src" "$dst"
        echo "  MOVED: $rel"
        printf '%s\t%s\t%s\n' "$src" "$dst" "moved" >> "$MANIFEST"
    else
        echo "  PLAN:  $rel"
    fi
    moved=$((moved + 1))
done

# ── Summary ──────────────────────────────────────────────────────────────────

echo "───────────────────────────────────────────────────────────────────────"
if [[ $EXECUTE -eq 1 ]]; then
    echo "  moved  : $moved"
    echo "  skipped: $skipped (already present at dest)"
    echo "  manifest: $MANIFEST"
else
    echo "  would move : $moved"
    echo "  would skip : $skipped (already present at dest)"
    echo "  total size : $(du -sch "${mapfile_dirs[@]}" 2>/dev/null | tail -1 | cut -f1)"
    echo ""
    echo "  Re-run with --execute to perform the move."
fi
echo "───────────────────────────────────────────────────────────────────────"
