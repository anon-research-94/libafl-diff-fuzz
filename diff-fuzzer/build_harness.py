#!/usr/bin/env python3
"""
build_harness.py — generic build driver for the differential fuzzing pipeline.

Usage:
    python3 build_harness.py <build_config.toml>

Reads a build_config.toml that describes how to build two versions (v1 =
unpatched+instrumented, v2 = patched+instrumented) of a target program.
Replaces the per-CVE build_versions.sh scripts.

Supported build system types:
    autoconf   — ./configure + make  (ImageMagick CVEs)
    make       — plain make with optional pre-build commands  (GPAC)
    rake       — rake with a custom config  (mruby)
"""

import os
import re
import sys
import subprocess
import shutil
from multiprocessing import cpu_count
from pathlib import Path

try:
    import tomllib          # Python 3.11+
except ImportError:
    try:
        import tomli as tomllib  # pip install tomli
    except ImportError:
        sys.exit(
            "Error: tomllib not available.  "
            "Use Python >= 3.11 or install tomli: pip install tomli"
        )

# ── Config loading ────────────────────────────────────────────────────────────

def load_config(path: str) -> dict:
    with open(path, "rb") as f:
        return tomllib.load(f)

# ── Shell helpers ─────────────────────────────────────────────────────────────

def run(cmd, cwd=None, env=None, check=True):
    """Run a shell command, inheriting stdout/stderr so output is visible."""
    print(f"  + {' '.join(str(c) for c in cmd)}", flush=True)
    subprocess.run(cmd, cwd=cwd, env=env, check=check)

def merged_env(extra: dict) -> dict:
    """Return os.environ merged with extra, strings only."""
    e = dict(os.environ)
    e.update({str(k): str(v) for k, v in extra.items()})
    return e

# ── Build system implementations ──────────────────────────────────────────────

def _build_jobs() -> int:
    """Parallel build jobs: $DFW_BUILD_JOBS if a positive int, else all CPUs. The
    regression runner sets a low value to avoid disk-I/O saturation under many
    concurrent builds; the fuzzing pipeline leaves it unset (uses all CPUs)."""
    v = os.environ.get("DFW_BUILD_JOBS")
    if v:
        try:
            return max(1, int(v))
        except ValueError:
            pass
    return cpu_count()


def build_autoconf(cfg: dict, src_dir: Path, out_bin: Path, version_label: str):
    """
    Build using ./configure + make.

    Config keys (under [build_system]):
        configure_env   — dict of extra env vars (e.g. CC, CFLAGS)
        configure_args  — list of extra args for ./configure
        clean_before    — if true, run 'make clean' before configure (default false)
        install_targets — list of make targets to run after build (default: [])
        binary          — relative path inside src_dir to the built binary
    """
    bs = cfg.get("build_system", {})
    env = merged_env(bs.get("configure_env", {}))
    conf_args = [str(a) for a in bs.get("configure_args", [])]
    clean = bs.get("clean_before", False)
    binary_rel = bs["binary"]            # e.g. "utilities/magick"
    install_targets = bs.get("install_targets", [])

    if clean:
        run(["make", "clean"], cwd=src_dir, env=env, check=False)

    run(["./configure", *conf_args], cwd=src_dir, env=env)
    run(["make", f"-j{_build_jobs()}"], cwd=src_dir, env=env)

    for target in install_targets:
        run(["make", target], cwd=src_dir, env=env)

    src_bin = src_dir / binary_rel
    out_bin.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src_bin, out_bin)
    print(f"  Copied {src_bin} → {out_bin}")


def build_make(cfg: dict, src_dir: Path, out_bin: Path, version_label: str):
    """
    Build using plain make with optional pre-build commands.

    Config keys:
        pre_build_commands  — list of shell command strings (run with sh -c)
        make_env            — dict of extra env vars for make
        clean_before        — bool (default false)
        make_args           — optional list of extra args to `make` (e.g. ["-C", "programs"])
        binary              — relative path inside src_dir to the built binary
    """
    bs = cfg.get("build_system", {})
    pre_cmds = bs.get("pre_build_commands", [])
    env = merged_env(bs.get("make_env", {}))
    clean = bs.get("clean_before", False)
    make_args = bs.get("make_args", [])
    binary_rel = bs["binary"]

    for cmd_str in pre_cmds:
        run(["sh", "-c", cmd_str], cwd=src_dir, env=env)

    if clean:
        run(["make", "clean"], cwd=src_dir, env=env, check=False)

    run(["make", f"-j{_build_jobs()}", *make_args], cwd=src_dir, env=env)

    src_bin = src_dir / binary_rel
    out_bin.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src_bin, out_bin)
    print(f"  Copied {src_bin} → {out_bin}")


def build_rake(cfg: dict, src_dir: Path, out_bin: Path, version_label: str):
    """
    Build using rake (mruby).

    Config keys:
        rake_config     — path to the rake build config file (inside src_dir)
        clean_before    — bool (default false)
        binary          — relative path inside src_dir to the built binary
    """
    bs = cfg.get("build_system", {})
    rake_config_rel = bs.get("rake_config", "afl-asan.rb")
    rake_config_path = src_dir / rake_config_rel
    clean = bs.get("clean_before", False)
    binary_rel = bs["binary"]

    # Write the rake config if a template is provided.
    if "rake_config_content" in bs:
        rake_config_path.write_text(bs["rake_config_content"])
        print(f"  Wrote rake config → {rake_config_path}")

    if clean:
        run(["rake", "clean", f"MRUBY_CONFIG={rake_config_path}"], cwd=src_dir)

    run(["rake", f"MRUBY_CONFIG={rake_config_path}"], cwd=src_dir)

    src_bin = src_dir / binary_rel
    out_bin.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src_bin, out_bin)
    print(f"  Copied {src_bin} → {out_bin}")


def build_cmake(cfg: dict, src_dir: Path, out_bin: Path, version_label: str):
    """
    Build using cmake --build.

    Config keys (under [build_system]):
        pre_build_commands  — list of shell command strings (run with sh -c),
                              typically: rm -rf build, cmake -S . -B build ...
        cmake_build_dir     — relative path to the cmake build directory (default "build")
        cmake_targets       — list of --target names to build (default: build all)
        binary              — relative path inside src_dir to the built binary
    """
    bs = cfg.get("build_system", {})
    pre_cmds = bs.get("pre_build_commands", [])
    build_dir = bs.get("cmake_build_dir", "build")
    cmake_targets = bs.get("cmake_targets", [])
    binary_rel = bs["binary"]

    for cmd_str in pre_cmds:
        run(["sh", "-c", cmd_str], cwd=src_dir)

    target_args = []
    for t in cmake_targets:
        target_args += ["--target", t]
    run(["cmake", "--build", build_dir] + target_args + [f"-j{_build_jobs()}"], cwd=src_dir)

    src_bin = src_dir / binary_rel
    out_bin.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src_bin, out_bin)
    print(f"  Copied {src_bin} → {out_bin}")


BUILD_SYSTEMS = {
    "autoconf": build_autoconf,
    "make":     build_make,
    "rake":     build_rake,
    "cmake":    build_cmake,
}

# ── Instrumentation injection ─────────────────────────────────────────────────

_FILE_SCOPE_CONSTRUCTOR = """\
#include <stdlib.h>     /* getenv, atoi */
#include <sys/shm.h>    /* shmat */

static unsigned char *__dfw_bitmap = (unsigned char*)0;

__attribute__((constructor))
static void __dfw_init(void) {
    const char *sid = getenv("__AFL_SHM_ID");
    if (sid) {
        void *m = shmat(atoi(sid), 0, 0);
        if (m != (void*)-1) __dfw_bitmap = (unsigned char*)m;
    }
}

"""

# We previously declared `extern char *getenv(const char *);` etc. inside the
# constructor body to avoid #includes.  That worked under C but produced
# "exception specification in declaration does not match previous declaration"
# errors in C++ (Tier 1 caught this on exiv2 and wabt — both C++ codebases):
# libc's <stdlib.h> declares those functions with __THROW (= throw() / noexcept
# in C++ mode), and our externs lacked the spec.  Switching to system #includes
# fixes both languages uniformly — <stdlib.h> brings in the same exception-spec'd
# declarations the rest of the C++ TU sees, so there's no conflict.
#
# The #includes land at the top of the source file (before any target content).
# In rare cases this could short-circuit a target's own pre-include feature-test
# macro (e.g., #define _GNU_SOURCE before #include <stdlib.h>), but in practice
# CVE codebases set such macros via build flags or config.h.


def apply_patches_for_variant(src_dir: Path, primary_instr: Path,
                              secondary_markers: Path | None,
                              variant_map_size: int) -> list[Path]:
    """Apply patches for one program-version build.

    primary_instr      — required, applied first
    secondary_markers  — optional; if present, indices are offset by the
                         marker count of primary_instr and applied second
    variant_map_size   — variant's [harness] map_size; used to rewrite
                         marker byte positions so they match what the
                         fuzzer's executor reads.

    Generated `.instr.diff` / `.markers.diff` files store marker offsets
    using a canonical map_size=65536 baseline.  Each variant of a CVE may
    have a different map_size (e.g., libredwg-2021-42586 has vuln_vs_dev
    with map_size=65536 but vuln_vs_agentic-5.2 with map_size=262144).
    This function rewrites the offsets to match the variant's map_size
    before applying.

    Returns the list of patches actually applied (host-side paths).  All
    applies use `git apply --recount --3way`.  If the secondary fails to
    apply cleanly, a warning is logged and the build continues (the missing
    markers simply don't fire on this side).
    """
    sys.path.insert(0, str(Path(__file__).parent / "configs"))
    from patch_hunks import (
        count_markers,
        offset_marker_indices,
        adjust_marker_offsets_for_map_size,
    )

    # Rewrite primary's offsets for this variant's map_size and apply.
    primary_text = primary_instr.read_text(encoding="latin-1")
    primary_text = adjust_marker_offsets_for_map_size(
        primary_text, variant_map_size,
    )
    primary_tmp = src_dir.parent / f".{primary_instr.stem}.ms{variant_map_size}.diff"
    primary_tmp.write_text(primary_text, encoding="latin-1")
    try:
        run(["git", "apply", "--recount", "--3way", str(primary_tmp)],
            cwd=src_dir)
    finally:
        primary_tmp.unlink(missing_ok=True)
    applied = [primary_instr]

    if secondary_markers is None:
        return applied

    # Compound build: secondary's marker indices shift by the primary's
    # marker count (so they don't collide on the same bitmap bytes), then
    # rewritten for the variant's map_size.
    secondary_text = secondary_markers.read_text(encoding="latin-1")
    primary_marker_count = count_markers(primary_text)
    secondary_text = offset_marker_indices(secondary_text, primary_marker_count)
    secondary_text = adjust_marker_offsets_for_map_size(
        secondary_text, variant_map_size,
    )
    secondary_tmp = (src_dir.parent /
                     f".{secondary_markers.stem}.ms{variant_map_size}"
                     f".offset{primary_marker_count}.diff")
    secondary_tmp.write_text(secondary_text, encoding="latin-1")
    # Snapshot the secondary's target files (post-primary) so a --3way conflict
    # can be rolled back to a compilable state instead of leaving conflict
    # markers. Those markers then don't fire on this side; the OR-gate still works.
    secondary_targets = files_modified_by_patches([secondary_tmp])
    snapshot: dict[Path, bytes | None] = {}
    for rel in secondary_targets:
        fp = src_dir / rel
        snapshot[fp] = fp.read_bytes() if fp.is_file() else None
    try:
        run(["git", "apply", "--recount", "--3way", str(secondary_tmp)],
            cwd=src_dir)
        applied.append(secondary_markers)
    except subprocess.CalledProcessError as e:
        print(f"  WARNING: secondary markers patch failed to apply: {e}; "
              f"restoring tree and continuing without these markers on this side")
        for fp, content in snapshot.items():
            if content is None:
                fp.unlink(missing_ok=True)
            else:
                fp.write_bytes(content)
        # Clear the unmerged index entry --3way left behind (content already restored).
        for fp in snapshot:
            try:
                run(["git", "reset", "-q", "--", str(fp.relative_to(src_dir))], cwd=src_dir)
            except (ValueError, subprocess.CalledProcessError):
                pass
    finally:
        secondary_tmp.unlink(missing_ok=True)

    return applied


def files_modified_by_patches(applied_patches: list[Path]) -> list[Path]:
    """Parse `+++ b/<path>` lines from each applied patch to collect the set
    of source files touched.  Used by ensure_constructor_in_modified_files."""
    files: set[str] = set()
    for patch in applied_patches:
        for line in patch.read_text(encoding="latin-1").splitlines():
            if line.startswith("+++ b/"):
                files.add(line[6:].strip())
    return [Path(f) for f in sorted(files)]


def ensure_constructor_in_modified_files(src_dir: Path,
                                          modified_files: list[Path]) -> None:
    """Inject the bitmap-init constructor into modified files that need it.

    Placement: after the LAST `#include` line in the file (not at the top).
    Rationale: prepending at the top would pull in <stdlib.h> BEFORE any
    feature-test macros the source file defines, breaking ordering-sensitive
    headers like <zlib.h>'s `off64_t` (which needs `_LARGEFILE64_SOURCE`
    defined first).  Placing the constructor after existing includes preserves
    the source's own header-ordering decisions.

    If the file has NO `#include` lines (rare — typically C++ headers or
    very minimal source), fall back to prepending at the top.
    """
    for rel in modified_files:
        fpath = src_dir / rel
        if not fpath.is_file():
            continue
        text = fpath.read_text(encoding="latin-1")
        if "__dfw_bitmap[" not in text:
            continue
        if "__dfw_init" in text:
            continue  # already injected

        new_text = _insert_constructor_after_last_include(text)
        fpath.write_text(new_text, encoding="latin-1")
        print(f"  Injected constructor into {rel}")


_INCLUDE_LINE_RE = re.compile(r'^\s*#\s*include\s+[<"][^>"]+[>"]', re.MULTILINE)


def _insert_constructor_after_last_include(source: str) -> str:
    """Find the last `#include` line that is:
      (a) at preprocessor depth 0 (NOT inside any #if/#ifdef/#ifndef block), AND
      (b) appears before the first `__dfw_bitmap[` reference

    ...and insert the bitmap-init constructor right after it.

    Preprocessor-depth tracking is essential: a `#include` inside an
    `#if defined(X)` block may be preprocessed away depending on X, taking
    our constructor along with it.  We saw exactly this with matio's
    `#if defined(MAT73)` block — when MAT73 was undefined the constructor
    vanished and `__dfw_bitmap` became undeclared at marker sites.

    Some source files also have additional `#include` lines mid-file (e.g.
    gpac's `xml_parser.c` has `#include <gpac/base_coding.h>` at line 2144
    after the marker insertion points around line 700+).  Inserting after
    the file's LAST include would place the constructor below the use
    site — too late.  So we constrain to includes that appear before the
    first bitmap reference.

    Falls back to prepending at the top of the file if no qualifying
    include exists.
    """
    return _insert_constructor_after_last_include_block(
        source, _FILE_SCOPE_CONSTRUCTOR)


def _insert_constructor_after_last_include_block(source: str, block: str) -> str:
    """Insert an arbitrary `block` string after the last `#include` line that is:
      (a) at preprocessor depth 0 (NOT inside any #if/#ifdef/#ifndef block), AND
      (b) appears before the first `__dfw_bitmap[` reference (so the block sits
          alongside the bitmap constructor, which is already there).

    Falls back to prepending `block` at the top of the file if no qualifying
    include exists (including when the file has no `__dfw_bitmap[` reference,
    in which case the whole file is searched).

    Preprocessor-depth tracking is essential: a `#include` inside an
    `#if defined(X)` block may be preprocessed away depending on X, taking
    our constructor along with it.  We saw exactly this with matio's
    `#if defined(MAT73)` block — when MAT73 was undefined the constructor
    vanished and `__dfw_bitmap` became undeclared at marker sites.

    Some source files also have additional `#include` lines mid-file (e.g.
    gpac's `xml_parser.c` has `#include <gpac/base_coding.h>` at line 2144
    after the marker insertion points around line 700+).  Inserting after
    the file's LAST include would place the constructor below the use
    site — too late.  So we constrain to includes that appear before the
    first bitmap reference.
    """
    anchor = source.find("__dfw_bitmap[")
    search_limit = anchor if anchor != -1 else len(source)
    lines = source.splitlines(keepends=True)
    depth = 0            # preprocessor #if depth
    brace_depth = 0      # C brace depth (outside strings/comments)
    in_block_comment = False  # /* ... */ across lines
    last_inc_end = None  # byte offset of end of last qualifying include line
    cursor = 0  # byte offset of the start of the current line
    for line in lines:
        # Stop once we've passed the first marker.
        if cursor >= search_limit:
            break
        stripped = line.lstrip()
        # Skip brace scanning on directive lines (a brace in #define is a token).
        if stripped.startswith("#") and not in_block_comment:
            directive = stripped[1:].lstrip()
            if (directive.startswith(("if ", "if\t", "ifdef ", "ifdef\t",
                                      "ifndef ", "ifndef\t"))
                    or directive.rstrip() in ("if", "ifdef", "ifndef")):
                depth += 1
            elif directive.startswith("endif"):
                depth = max(0, depth - 1)
            elif (_INCLUDE_LINE_RE.match(line)
                  and depth == 0 and brace_depth == 0):
                # Anchor only at brace_depth 0; an #include inside a `{ }`
                # initializer (mruby `arr[] = { #include "ops.h" }`) is unsafe.
                last_inc_end = cursor + len(line)
            cursor += len(line)
            continue
        # Count C braces, ignoring those in strings/char/comments.
        i, n = 0, len(line)
        in_string = in_char = False
        while i < n:
            c = line[i]
            nxt = line[i + 1] if i + 1 < n else ""
            if in_block_comment:
                if c == "*" and nxt == "/":
                    in_block_comment = False
                    i += 2
                    continue
                i += 1
                continue
            if in_string:
                if c == "\\":
                    i += 2
                    continue
                if c == '"':
                    in_string = False
                i += 1
                continue
            if in_char:
                if c == "\\":
                    i += 2
                    continue
                if c == "'":
                    in_char = False
                i += 1
                continue
            # Not currently inside a string/char/comment.
            if c == "/" and nxt == "*":
                in_block_comment = True
                i += 2
                continue
            if c == "/" and nxt == "/":
                break  # rest of line is a line comment
            if c == '"':
                in_string = True
            elif c == "'":
                in_char = True
            elif c == "{":
                brace_depth += 1
            elif c == "}":
                brace_depth = max(0, brace_depth - 1)
            i += 1
        cursor += len(line)
    if last_inc_end is None:
        return block + source
    return source[:last_inc_end] + "\n" + block + source[last_inc_end:]


def capture_final_diff(src_dir: Path, out_path: Path) -> None:
    """Capture `git diff --no-color HEAD` from src_dir; write to out_path.

    Captures the source-tree state after all patches + instrumentation are
    applied for the just-built program version.  Used as provenance for
    each fuzz run."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    diff = subprocess.check_output(
        ["git", "diff", "--no-color", "HEAD"], cwd=src_dir, encoding="latin-1"
    )
    out_path.write_text(diff, encoding="latin-1")


def resolve_variant_patches(patch_v2_canonical: Path,
                            patch_v1_canonical: Path | None) -> tuple[
                                Path, Path | None, Path, Path | None]:
    """Return (v1_primary, v1_secondary, v2_primary, v2_secondary) paths to
    the generated `.instr.diff` / `.markers.diff` files.

    Rule (encoded once here, not duplicated in main()):
      - patch_v1_canonical is None → vuln_vs_* variant:
          v1 applies patch_v2.markers.diff
          v2 applies patch_v2.instr.diff
      - patch_v1_canonical is set → dev_vs_* variant:
          v1 applies patch_v1.instr.diff + patch_v2.markers.diff
          v2 applies patch_v2.instr.diff + patch_v1.markers.diff
    """
    p2_instr, p2_markers = ensure_instrumented_patches(patch_v2_canonical)
    if patch_v1_canonical is None:
        return (p2_markers, None, p2_instr, None)
    p1_instr, p1_markers = ensure_instrumented_patches(patch_v1_canonical)
    return (p1_instr, p2_markers, p2_instr, p1_markers)


def ensure_instrumented_patches(canonical: Path) -> tuple[Path, Path]:
    """Return paths to <canonical>.instr.diff and <canonical>.markers.diff,
    invoking the generator if either is missing."""
    stem = canonical.stem  # e.g. "dev_patch" from "dev_patch.diff"
    instr = canonical.with_name(f"{stem}.instr.diff")
    markers = canonical.with_name(f"{stem}.markers.diff")
    if not instr.exists() or not markers.exists():
        run(["python3",
             str(Path(__file__).parent / "configs" / "generate_instrumented_patches.py"),
             str(canonical)])
    return instr, markers

# ── Main build orchestration ──────────────────────────────────────────────────

def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <build_config.toml>")
        sys.exit(1)

    cfg_path = Path(sys.argv[1]).resolve()
    cfg = load_config(cfg_path)

    src_dir  = Path(cfg["source"]["src_dir"]).resolve()
    patch_v2 = Path(cfg["source"]["patch_file"]).resolve()
    patch_v1_raw = cfg["source"].get("patch_file_v1")
    patch_v1 = Path(patch_v1_raw).resolve() if patch_v1_raw else None
    v1_bin   = Path(cfg["output"]["v1_bin"]).resolve()
    v2_bin   = Path(cfg["output"]["v2_bin"]).resolve()

    bs_type = cfg["build_system"]["type"]
    build_fn = BUILD_SYSTEMS.get(bs_type)
    if build_fn is None:
        sys.exit(f"Unknown build_system.type: {bs_type!r}. Choose from {list(BUILD_SYSTEMS)}")

    # variant_map_size: passed to apply_patches_for_variant so it can rewrite
    # the canonical marker offsets in the .markers.diff/.instr.diff files to
    # match this variant's actual bitmap size.  Validator check #4 enforces
    # build_config map_size == runtime_config map_size.
    variant_map_size = int(cfg.get("harness", {}).get("map_size", 65536))

    # Resolve per-variant patch sequencing from the two canonical patches.
    v1_primary, v1_secondary, v2_primary, v2_secondary = resolve_variant_patches(
        patch_v2_canonical=patch_v2,
        patch_v1_canonical=patch_v1,
    )

    final_diff_dir = Path("/testcase")  # where run_campaign.sh will docker cp from

    # ── Build v1 ──────────────────────────────────────────────────────────────
    # NOTE: use `git reset --hard HEAD` (not `git checkout .`) between phases.
    # `git apply --3way` (the fallback when --recount alone can't match context,
    # which happens frequently with our generated patches) stages changes into
    # the index.  `git checkout .` would only restore the working tree FROM the
    # index — keeping prior-phase contamination.  reset --hard wipes both.
    print(f"\n=== Building v1: {v1_bin} ===")
    run(["git", "reset", "--hard", "HEAD"], cwd=src_dir)
    applied_v1 = apply_patches_for_variant(
        src_dir, primary_instr=v1_primary, secondary_markers=v1_secondary,
        variant_map_size=variant_map_size,
    )
    ensure_constructor_in_modified_files(
        src_dir, files_modified_by_patches(applied_v1),
    )
    build_fn(cfg, src_dir, v1_bin, "v1")
    capture_final_diff(src_dir, final_diff_dir / "v1_final.diff")

    # ── Build v2 ──────────────────────────────────────────────────────────────
    print(f"\n=== Building v2: {v2_bin} ===")
    run(["git", "reset", "--hard", "HEAD"], cwd=src_dir)
    applied_v2 = apply_patches_for_variant(
        src_dir, primary_instr=v2_primary, secondary_markers=v2_secondary,
        variant_map_size=variant_map_size,
    )
    ensure_constructor_in_modified_files(
        src_dir, files_modified_by_patches(applied_v2),
    )

    v2_cfg = dict(cfg)
    if cfg["build_system"].get("clean_before_v2", False):
        v2_cfg["build_system"] = dict(cfg["build_system"])
        v2_cfg["build_system"]["clean_before"] = True

    build_fn(v2_cfg, src_dir, v2_bin, "v2")
    capture_final_diff(src_dir, final_diff_dir / "v2_final.diff")

    # ── Restore source tree ───────────────────────────────────────────────────
    print("\n=== Restoring source tree ===")
    run(["git", "reset", "--hard", "HEAD"], cwd=src_dir)

    print(f"\nDone.\n  v1: {v1_bin}\n  v2: {v2_bin}")


if __name__ == "__main__":
    main()
