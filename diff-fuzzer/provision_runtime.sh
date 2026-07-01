#!/usr/bin/env bash
# provision_runtime.sh — inject the customized FS_OPT_STDOUT-aware AFL++ runtime
# into a SEC-bench container so that targets built with its afl-clang-fast
# advertise FS_OPT_STDOUT.  The differential fuzzer's forkserver stdout-capture
# path requires this; without it, configs with `compare_stdout = true` fail at
# runtime with "config wants stdout capture but the target's AFL runtime did
# not advertise FS_OPT_STDOUT".
#
# Usage:  provision_runtime.sh <container>
#
# Called by setup_container.sh before building v1/v2, and reusable directly by
# the campaign driver (which may invoke build_harness.py without setup_container).
#
# Properties:
#   - Idempotent: no-op if the container already advertises FS_OPT_STDOUT.
#   - Version-guarded: only provisions when the container's AFL++ version
#     matches the fork (++4.10a); warns and skips on mismatch so older/stock
#     containers are not corrupted.
#   - Source: local $AFLPP_SRC (default ../AFLplusplus) if it is on the
#     customized branch; otherwise fetches the two files from the pinned
#     GitHub branch (read-only — never writes to the AFLplusplus repo).
#   - Escape hatch: set DFW_SKIP_RUNTIME_PROVISION=1 to skip entirely.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CONTAINER="${1:?usage: provision_runtime.sh <container>}"
AFLPP_SRC="${AFLPP_SRC:-$SCRIPT_DIR/../../AFLplusplus}"
FORK_BRANCH="main"
RAW_BASE="https://raw.githubusercontent.com/anon-research-94/AFLplusplus-custom/${FORK_BRANCH}"
EXPECT_VERSION='++4.10a'

info() { echo "[provision] $*"; }

if [[ "${DFW_SKIP_RUNTIME_PROVISION:-0}" == "1" ]]; then
    info "DFW_SKIP_RUNTIME_PROVISION=1 — skipping"
    exit 0
fi

# 1. Idempotency — already FULLY provisioned?  Gate on a sentinel written only
# after a successful copy+rebuild+verify, NOT on types.h: a partial run (types.h
# copied, then the rebuild fails/aborts) would otherwise look "done" while the
# runtime .o objects were never rebuilt — leaving the container silently
# half-provisioned (stock runtime, no FS_OPT_STDOUT) and masking the failure.
SENTINEL=/src/aflplusplus/.dfw_fs_opt_stdout_provisioned
if docker exec "$CONTAINER" test -f "$SENTINEL" 2>/dev/null; then
    info "container already provisioned (sentinel present) — nothing to do"
    exit 0
fi

# 2. Version guard — only overwrite a matching-version stock runtime.
ctr_ver="$(docker exec "$CONTAINER" sh -c \
    'grep -E "#define[[:space:]]+VERSION" /src/aflplusplus/include/config.h | head -1' \
    2>/dev/null || true)"
if ! printf '%s' "$ctr_ver" | grep -qF "$EXPECT_VERSION"; then
    info "WARNING: container AFL++ version != ${EXPECT_VERSION} (got: ${ctr_ver:-unknown})"
    info "  skipping provisioning — compare_stdout configs will fail at runtime here"
    exit 0
fi

# 3. Stage the two customized source files (types.h + afl-compiler-rt.o.c).
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
if grep -q 'FS_OPT_STDOUT' "${AFLPP_SRC}/include/types.h" 2>/dev/null; then
    info "sourcing customized runtime from local ${AFLPP_SRC}"
    cp "${AFLPP_SRC}/include/types.h" "$TMP/types.h"
    cp "${AFLPP_SRC}/instrumentation/afl-compiler-rt.o.c" "$TMP/afl-compiler-rt.o.c"
else
    info "local ${AFLPP_SRC} not on the customized branch; fetching from GitHub (${FORK_BRANCH})"
    curl -fsSL "${RAW_BASE}/include/types.h" -o "$TMP/types.h"
    curl -fsSL "${RAW_BASE}/instrumentation/afl-compiler-rt.o.c" -o "$TMP/afl-compiler-rt.o.c"
fi
grep -q 'FS_OPT_STDOUT' "$TMP/types.h" \
    || { info "ERROR: staged types.h lacks FS_OPT_STDOUT"; exit 1; }

# 4. Inject + rebuild only the runtime objects (the LLVM pass / afl-cc are
#    unchanged — FS_OPT_STDOUT lives entirely in afl-compiler-rt).
docker cp "$TMP/types.h" "$CONTAINER:/src/aflplusplus/include/types.h"
docker cp "$TMP/afl-compiler-rt.o.c" \
    "$CONTAINER:/src/aflplusplus/instrumentation/afl-compiler-rt.o.c"
info "rebuilding afl-compiler-rt runtime objects..."
if ! docker exec "$CONTAINER" bash -c '
    cd /src/aflplusplus &&
    rm -f afl-compiler-rt.o afl-compiler-rt-64.o afl-compiler-rt-32.o &&
    make -f GNUmakefile.llvm ./afl-compiler-rt.o ./afl-compiler-rt-64.o \
        ./afl-compiler-rt-32.o 2>&1' > "$TMP/rebuild.log"; then
    info "ERROR: runtime rebuild failed (no sentinel written; safe to re-run):"
    tail -20 "$TMP/rebuild.log" >&2
    exit 1
fi
# If a runtime copy was installed to the helper path, refresh it too.
docker exec "$CONTAINER" bash -c \
    '[ -e /usr/local/lib/afl/afl-compiler-rt.o ] &&
     cp /src/aflplusplus/afl-compiler-rt*.o /usr/local/lib/afl/ || true'

# 5. Verify the rebuilt objects exist + types.h carries the define, THEN write
#    the success sentinel (which gates idempotency on the next run).
if ! docker exec "$CONTAINER" bash -c \
        'test -s /src/aflplusplus/afl-compiler-rt.o &&
         test -s /src/aflplusplus/afl-compiler-rt-64.o &&
         grep -q FS_OPT_STDOUT /src/aflplusplus/include/types.h'; then
    info "ERROR: provisioning verification failed (rebuilt objects or define missing)"
    exit 1
fi
docker exec "$CONTAINER" touch "$SENTINEL"
info "ok: FS_OPT_STDOUT runtime provisioned"
