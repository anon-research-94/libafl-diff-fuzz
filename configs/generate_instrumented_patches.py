"""Generate per-patch instrumentation artifacts.

For each canonical patch (`dev_patch.diff`, `model_patch.diff`,
`agenticrepair_*.diff`), produces two files next to it:
  - `<patch>.instr.diff`   — original patch + one bitmap-write marker per
                              substantive hunk
  - `<patch>.markers.diff` — only the marker lines (no other content)

Marker indices are 0..N-1 local to each patch.  Build_harness performs
build-time offsetting for compound (dev_vs_*) builds.

Usage:
  generate_instrumented_patches.py <patch.diff>         # single-patch mode
  generate_instrumented_patches.py --all <configs_dir>  # sweep all CVEs
"""
from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from patch_hunks import (
    parse_unified_diff,
    is_substantive_hunk,
    pick_marker_insertion_index,
    plan_marker_placements,
    should_auto_brace_at,
    should_inject_inside_existing_braces,
    classify_skip_reason,
    Hunk,
)


# Canonical-patch filename patterns we sweep over in --all mode.
CANONICAL_PATCH_PATTERNS = (
    "dev_patch.diff",
    "model_patch.diff",
    "agenticrepair_gpt-5.2.diff",
    "agenticrepair_gpt-5-mini.diff",
    "smola_gpt-5.2.diff",
    "smola_gpt-5-mini.diff",
)

GENERATOR_VERSION = "1.2"  # 1.2: canonical offsets; build_harness rewrites per-variant map_size

# NOTE: the generator always emits marker offsets computed from CANONICAL_MAP_SIZE
# (65536), regardless of the actual per-CVE/per-variant map_size.  The stored
# `.instr.diff` and `.markers.diff` files are SHARED across variants of a CVE,
# but the variant's map_size is per-variant (different variants of one CVE can
# have different map_sizes — e.g., libredwg-2021-42586 has vuln_vs_dev=65536 but
# vuln_vs_agentic-5.2=262144).  Trying to bake a single offset into the shared
# file gives WRONG results for variants whose map_size differs from the chosen
# baseline (OOB writes when the offset exceeds the variant's shmem size).
#
# Build-time fix: `build_harness.apply_patches_for_variant` reads the variant's
# `[harness] map_size` and rewrites every marker line's offset via
# `patch_hunks.adjust_marker_offsets_for_map_size` before `git apply`.  The
# stored canonical offset is just a placeholder; the marker's `PATCH_<i>` label
# carries the marker index, which is what build_harness uses to compute the
# correct per-variant offset.
CANONICAL_MAP_SIZE = 65536


@dataclass
class GenerateResult:
    canonical_patch: Path
    marker_count: int            # markers emitted (includes auto-braced)
    auto_braced: int             # subset of marker_count: hunks where we
                                 # wrapped a braceless if/for/while body in
                                 # `{ ... }` around the marker
    skipped_braceless: int       # hunks dropped due to braceless control
                                 # flow we can't safely auto-brace
                                 # (`else`, `else if`, `do`)
    skipped_braceless_multiline: int  # auto-braceable preceding context but
                                      # the body is multi-line / no `;` AND
                                      # the patch did NOT add its own braces
    skipped_macro_continuation: int   # hunks dropped because the preceding
                                      # context line ends with `\\` (we'd be
                                      # inserting inside a `\\`-continued
                                      # macro definition and silently
                                      # terminating it)
    skipped_file_scope: int      # hunks dropped because insertion point is at
                                 # file/namespace scope or otherwise outside a
                                 # statement context (e.g. array initializer)
    skipped_non_substantive: int # hunks dropped as comment/whitespace-only
    instr_path: Path
    markers_path: Path


def _make_marker_line(map_size: int, marker_index: int) -> str:
    """Build the C marker line text (without leading +).

    IMPORTANT: The format here is the SINGLE SOURCE OF TRUTH for the marker
    line text.  patch_hunks._MARKER_LINE_RE recognizes this exact format.
    If you change this string, you MUST update _MARKER_LINE_RE in lockstep
    (or count_markers / offset_marker_indices will silently stop working).
    """
    offset = map_size - 1 - marker_index
    return (
        f"if (__dfw_bitmap) __dfw_bitmap[{offset}] = 1; "
        f"/* PATCH_{marker_index} */"
    )


def _serialize_hunk(hunk: Hunk, placements: list[tuple[int, int, int | None]],
                    map_size: int, marker_only: bool) -> list[str]:
    """Render a Hunk to a list of patch-format lines.

    `placements` is a list of (inject_at, marker_index, brace_wrap_body_end)
    tuples — ONE entry per edit-run-derived marker.  Multiple placements are
    inserted at their respective body indices in a single pass.  Empty list
    means "no markers" — emit the hunk's original `+/-`/context lines as-is
    (for instr.diff) or drop the `+/-` lines (for markers.diff, leaving only
    context — an effective no-op hunk).

    - For each placement, a `+marker_line` is inserted at the body index
      `inject_at` (before the existing line at that index).
    - If `marker_only` is True, the original `+` and `-` lines from the hunk
      are dropped (only context lines + injected markers remain).  `-` lines
      become context (` `) so the hunk still anchors during `git apply`.
    - If a placement has `brace_wrap_body_end is not None`, an opening `+{`
      is emitted right before the marker line and a closing `+}` is emitted
      after the body line at that index.  This wraps a braceless control
      body or a patch's own multi-line block.
    """
    by_inject_at = {p[0]: p for p in placements}
    by_brace_end = {p[2]: p for p in placements if p[2] is not None}

    out_body: list[str] = []
    for idx, dl in enumerate(hunk.body):
        if idx in by_inject_at:
            inject_at, marker_index, brace_wrap_body_end = by_inject_at[idx]
            if brace_wrap_body_end is not None:
                out_body.append("+{")
            out_body.append(f"+{_make_marker_line(map_size, marker_index)}")
        if marker_only and dl.kind in ("+", "-"):
            if dl.kind == "+":
                if idx in by_brace_end:
                    out_body.append("+}")
                continue
            if dl.kind == "-":
                # Removed-line: convert to context so the hunk still anchors
                out_body.append(f" {dl.content}")
                if idx in by_brace_end:
                    out_body.append("+}")
                continue
        out_body.append(f"{dl.kind}{dl.content}")
        if idx in by_brace_end and not (marker_only and dl.kind in ("+", "-")):
            out_body.append("+}")

    pre = sum(1 for ln in out_body if ln[:1] in (" ", "-"))
    post = sum(1 for ln in out_body if ln[:1] in (" ", "+"))
    header = f"@@ -{hunk.pre_start},{pre} +{hunk.post_start},{post} @@"
    return [header] + out_body


def _serialize_patch(
    hunks_by_file: dict[str, list[tuple[Hunk, list[tuple[int, int, int | None]]]]],
    map_size: int,
    marker_only: bool,
) -> str:
    """Render the full patch text from per-file hunks.

    `hunks_by_file[path]` is a list of (Hunk, placements_list) tuples.
    Each placements_list entry is (inject_at, marker_index, brace_wrap_body_end).
    """
    lines: list[str] = []
    for file_path, hunk_entries in hunks_by_file.items():
        # Per-file diff header.  We re-emit the minimal headers needed for
        # `git apply` to identify the file.  The `index <sha>..<sha> [mode]`
        # line (if present on the source patch) is preserved so that
        # `git apply --3way` can perform its blob lookup when applying to a
        # tree that has already been modified by a prior patch (compound
        # builds: dev_vs_*).  Without it, --3way falls back to plain
        # --recount behavior and can fail to merge.  All hunks from the same
        # file share the same index line; we read it off the first hunk.
        lines.append(f"diff --git a/{file_path} b/{file_path}")
        first_hunk = hunk_entries[0][0] if hunk_entries else None
        if first_hunk is not None and first_hunk.index_line:
            lines.append(first_hunk.index_line)
        lines.append(f"--- a/{file_path}")
        lines.append(f"+++ b/{file_path}")
        for hunk, placements in hunk_entries:
            lines.extend(_serialize_hunk(
                hunk, placements, map_size, marker_only,
            ))
    return "\n".join(lines) + ("\n" if lines else "")


MANUALLY_MAINTAINED_PATCHES = frozenset({
    # ----- Class 1: comment-only preceding context -----
    # The picker cannot anchor when a hunk's preceding context is
    # comment-only (`_find_preceding_context_line` returns None and
    # _is_safe_insertion_position conservatively rejects).  For these
    # the safe marker position is known and was placed correctly by
    # the pre-Phase-2.5 picker; hand-maintained .instr.diff / .markers.diff.
    "openexr/openexr-2020-16587/dev_patch.diff",
    "openexr/openexr-2020-16587/model_patch.diff",
    "gpac/gpac-2023-46927/dev_patch.diff",
    "gpac/gpac-2023-46927/model_patch.diff",

    # ----- Class 2: pre-existing Cat A scope bugs (markers stripped) -----
    # Picker treats `*/`, `{`, `}` as universally "safe preceding endings"
    # but they can occur at file/namespace/initializer scope too — needs
    # scope-aware picker (treesitter/libclang).  Until then, these CVEs
    # have markers stripped (Cat D) so the .instr.diff compiles cleanly.
    # Restored via:
    #   from generate_instrumented_patches import _serialize_patch
    #   _serialize_patch(by_file, 65536, marker_only=False/True)
    "yara/yara-2016-10211/dev_patch.diff",
    "yara/yara-2016-10211/model_patch.diff",
    "yara/yara-2016-10211/agenticrepair_gpt-5-mini.diff",
    "yara/yara-2016-10211/smola_gpt-5-mini.diff",
    "exiv2/exiv2-2018-19607/agenticrepair_gpt-5.2.diff",
    "exiv2/exiv2-2017-14864/agenticrepair_gpt-5.2.diff",
    # C2b: picker placed a marker before a constructor definition (namespace
    # scope) -> compile error. Hand-instrumented at the in-function hunk instead.
    "exiv2/exiv2-2020-18899/smola_gpt-5-mini.diff",
    "exiv2/exiv2-2020-18899/agenticrepair_gpt-5-mini.diff",
    "exiv2/exiv2-2020-18899/smola_gpt-5.2.diff",
    # C2b initializer-scope: markers landed inside an array initializer
    # (e.g. GF_FS_ARG help-text array) -> statement at non-statement scope.
    "gpac/gpac-2022-2453/agenticrepair_gpt-5-mini.diff",
    "wabt/wabt-2022-43282/agenticrepair_gpt-5-mini.diff",
    # C2b (rq4.2 repaired patches): the OpenHands repairs of these two CVEs touch
    # the same file-scope sites as their agentic patches above — PATCH_0 landed
    # before a function definition (exiv2, namespace scope) / inside a static
    # GF_FilterCapability[] initializer (gpac). Confirmed by instrumented rebuild.
    # Hand-fixed: dropped PATCH_0, renumbered remaining markers contiguous from 0.
    "exiv2/exiv2-2018-19607/rq4-oh-5.2-fuzz.diff",
    "exiv2/exiv2-2018-19607/rq4-oh-5.2-nofuzz.diff",
    "gpac/gpac-2023-0819/rq4-oh-5.2-fuzz.diff",
    "gpac/gpac-2023-0819/rq4-oh-5.2-nofuzz.diff",
    # regfb round (rq4-oh-5.2-regfb-*): the same file-scope sites recurred on the
    # fresh regfb patches. Hand-fixed identically (dropped PATCH_0, renumbered).
    "exiv2/exiv2-2018-19607/rq4-oh-5.2-regfb-fuzz.diff",
    "exiv2/exiv2-2018-19607/rq4-oh-5.2-regfb-nofuzz.diff",
    "gpac/gpac-2023-0819/rq4-oh-5.2-regfb-fuzz.diff",
    "gpac/gpac-2023-0819/rq4-oh-5.2-regfb-nofuzz.diff",
    # C2b trailing-context (rq4.2): same inter-function form-feed (\f) bug as this
    # CVE's agentic patch (below) — markers-conversion replaced the `\f` line with
    # two blanks in the final rla.c hunk -> .markers/.instr failed to apply. Hand-
    # fixed: restored the `\f` context line + fixed the hunk count.
    "imagemagick/imagemagick-2018-5247/rq4-oh-5.2-fuzz.diff",
    "imagemagick/imagemagick-2018-5247/rq4-oh-5.2-nofuzz.diff",
    # regfb round: same \f bug recurred on the fuzz arm only (the nofuzz hunk does
    # not reach the boundary, so it built fine). Hand-fixed: restored the \f line.
    "imagemagick/imagemagick-2018-5247/rq4-oh-5.2-regfb-fuzz.diff",
    # C2b trailing-context bug: picker mangled the inter-function form-feed (\f)
    # line in the final hunk -> .markers/.instr.diff failed to apply. Rebuilt
    # .instr from canonical + 4 markers; trimmed .markers final hunk.
    "imagemagick/imagemagick-2018-5247/agenticrepair_gpt-5.2.diff",
    # R4 dangling-else bug: picker put markers between an if-body and a bare
    # `else` -> the else rebinds to the marker's `if`, so when __dfw_bitmap is
    # set (fuzzer) the real else-branch (dev fix's overflow guard) is skipped
    # -> crash. Relocated markers inside the braced else block.
    "matio/matio-2020-19497/dev_patch.diff",
    "gpac/gpac-2023-0819/agenticrepair_gpt-5.2.diff",
    "imagemagick/imagemagick-2021-3962/smola_gpt-5-mini.diff",
    "imagemagick/imagemagick-2021-3962/agenticrepair_gpt-5.2.diff",
    "yaml-cpp/yaml-cpp-2018-20574/agenticrepair_gpt-5.2.diff",
    "yaml-cpp/yaml-cpp-2018-20574/agenticrepair_gpt-5-mini.diff",
    "yaml-cpp/yaml-cpp-2018-20574/smola_gpt-5.2.diff",
    "yaml-cpp/yaml-cpp-2018-20574/smola_gpt-5-mini.diff",
    "md4c/md4c-2020-26148/smola_gpt-5.2.diff",
    "libjpeg-turbo/libjpeg-turbo-2020-13790/dev_patch.diff",
    "libjpeg-turbo/libjpeg-turbo-2020-13790/model_patch.diff",
    "libmodbus/libmodbus-2022-0367/model_patch.diff",

    # ----- Class 3: Cat D pre-existing (no anchor possible) -----
    # Patch shape provides no safe statement-level anchor:
    # - imagemagick-2017-12644: multi-line braceless-if body (leak CVE)
    # - gpac-2023-4679: braceless-if leak class
    # - md4c-2021-30027/smola_gpt-5-mini: macro-only diff (no statement)
    "imagemagick/imagemagick-2017-12644/dev_patch.diff",
    "imagemagick/imagemagick-2017-12644/model_patch.diff",
    "imagemagick/imagemagick-2017-12644/smola_gpt-5-mini.diff",
    "gpac/gpac-2023-4679/smola_gpt-5-mini.diff",
    "md4c/md4c-2021-30027/smola_gpt-5-mini.diff",

    # ----- Class 4: this-session regressions (baseline was correct) -----
    # Restored from baseline (72094a4) to recover the marker placement
    # that the post-Phase-2.5 picker shifted (e.g., outside #ifdef/#ifndef
    # blocks, dropped at secondary patch sites, mid-`<<` chain moves).
    "faad2/faad2-2018-20357/smola_gpt-5.2.diff",
    "faad2/faad2-2018-20361/smola_gpt-5-mini.diff",
    "gpac/gpac-2022-1795/agenticrepair_gpt-5-mini.diff",
    "gpac/gpac-2022-2453/agenticrepair_gpt-5-mini.diff",
    "gpac/gpac-2022-2454/smola_gpt-5-mini.diff",
    "gpac/gpac-2023-0760/smola_gpt-5-mini.diff",
    "gpac/gpac-2023-0760/dev_patch.diff",
    "gpac/gpac-2023-0760/model_patch.diff",
    "gpac/gpac-2023-4682/agenticrepair_gpt-5-mini.diff",
    "exiv2/exiv2-2018-19607/smola_gpt-5.2.diff",
    "exiv2/exiv2-2017-14859/model_patch.diff",
    "exiv2/exiv2-2017-14864/model_patch.diff",
    "imagemagick/imagemagick-2021-3962/model_patch.diff",
    "imagemagick/imagemagick-2019-13300/agenticrepair_gpt-5-mini.diff",
    "liblouis/liblouis-2023-26768/agenticrepair_gpt-5.2.diff",
    "matio/matio-2019-9037/dev_patch.diff",
    "matio/matio-2019-9037/agenticrepair_gpt-5-mini.diff",
    "matio/matio-2019-20018/smola_gpt-5-mini.diff",
    "matio/matio-2020-19497/smola_gpt-5-mini.diff",
    "md4c/md4c-2021-30027/dev_patch.diff",
    "md4c/md4c-2021-30027/model_patch.diff",
    "njs/njs-2021-46462/model_patch.diff",
    # Option B (macro-use-site instrumentation): the fix is the
    # `#define FIBER_STACK_INIT_SIZE` value change (non-instrumentable); marker
    # hand-placed at the macro's sole use site (fiber.c `slen = FIBER_STACK_INIT_SIZE;`)
    # so the gate fires bidirectionally when a fiber is created.
    "mruby/mruby-2018-12248/smola_gpt-5-mini.diff",
})


def _is_manually_maintained(canonical_patch: Path) -> bool:
    """True iff this patch's .instr.diff / .markers.diff are hand-maintained
    and should NOT be regenerated.  Matches against the trailing
    `<library>/<cve>/<variant>.diff` suffix so it works regardless of
    where configs/ sits in the workspace."""
    p = canonical_patch.as_posix()
    return any(p.endswith(suffix) for suffix in MANUALLY_MAINTAINED_PATCHES)


def generate_for_patch(canonical_patch: Path,
                       map_size: int = 65536) -> GenerateResult:
    """Generate `.instr.diff` and `.markers.diff` next to `canonical_patch`.

    Returns telemetry: marker count, skip counts.  If the patch is in
    `MANUALLY_MAINTAINED_PATCHES`, skips regeneration entirely and returns
    a result reflecting the on-disk marker count.
    """
    if _is_manually_maintained(canonical_patch):
        instr_path = canonical_patch.with_name(canonical_patch.stem + ".instr.diff")
        markers_path = canonical_patch.with_name(canonical_patch.stem + ".markers.diff")
        existing_count = 0
        if instr_path.is_file():
            existing_count = instr_path.read_text(encoding="latin-1").count(
                "/* PATCH_"
            )
        return GenerateResult(
            canonical_patch=canonical_patch,
            marker_count=existing_count,
            auto_braced=0,
            skipped_braceless=0,
            skipped_braceless_multiline=0,
            skipped_macro_continuation=0,
            skipped_file_scope=0,
            skipped_non_substantive=0,
            instr_path=instr_path,
            markers_path=markers_path,
        )

    text = canonical_patch.read_text(encoding="latin-1")
    hunks = parse_unified_diff(text)

    # Per-file lists of (hunk, list[placements]).  Each placement is a tuple
    # (inject_at, marker_index, brace_wrap_body_end).  Multiple placements per
    # hunk are produced when the hunk has non-consecutive edit runs (i.e.,
    # multiple regions of +/- lines separated by context).  Each region gets
    # its own marker so the patch-reached signal fires on each modified code
    # path.  Empty placements list means "no markers" — for instr.diff we
    # still emit the original +/- lines (real code changes); for markers.diff
    # we keep context only.
    instr_by_file: dict[
        str, list[tuple[Hunk, list[tuple[int, int, int | None]]]]
    ] = {}
    markers_by_file: dict[
        str, list[tuple[Hunk, list[tuple[int, int, int | None]]]]
    ] = {}

    next_marker_idx = 0
    auto_braced = 0
    skipped_braceless = 0
    skipped_braceless_multiline = 0
    skipped_macro_continuation = 0
    skipped_file_scope = 0
    skipped_non_substantive = 0

    for hunk in hunks:
        if not is_substantive_hunk(hunk):
            skipped_non_substantive += 1
            instr_by_file.setdefault(hunk.file_path, []).append((hunk, []))
            continue
        # Plan one (possibly per-view-distinct) placement per edit-run.  Empty
        # list means: every run in the hunk failed validation (braceless /
        # file-scope / macro-cont).
        placements_plan = plan_marker_placements(hunk)
        if not placements_plan:
            # Classify the reason against the FIRST substantive +/- line in
            # the hunk (representative of WHY we couldn't instrument).  For
            # multi-run hunks where some runs would have been valid but the
            # first wasn't, we still surface the first run's failure mode;
            # additional runs would be checked in pick_marker_insertion_indices
            # — but if NONE produced an index we skip the whole hunk.
            reason = classify_skip_reason(hunk)
            if reason == "braceless":
                skipped_braceless += 1
                print(
                    f"WARNING: braceless control flow above hunk in "
                    f"{hunk.file_path}@{hunk.post_start}; marker skipped",
                    file=sys.stderr,
                )
            elif reason == "braceless_multiline":
                skipped_braceless_multiline += 1
                print(
                    f"WARNING: multi-line braceless body in "
                    f"{hunk.file_path}@{hunk.post_start}; marker skipped "
                    f"(auto-brace only supports single-line bodies)",
                    file=sys.stderr,
                )
            elif reason == "macro_continuation":
                skipped_macro_continuation += 1
                print(
                    f"WARNING: marker would land inside a `\\`-continued "
                    f"macro definition in "
                    f"{hunk.file_path}@{hunk.post_start}; marker skipped",
                    file=sys.stderr,
                )
            elif reason == "file_scope":
                skipped_file_scope += 1
                print(
                    f"WARNING: file-scope or non-statement insertion point in "
                    f"{hunk.file_path}@{hunk.post_start}; marker skipped",
                    file=sys.stderr,
                )
            else:
                skipped_non_substantive += 1
            instr_by_file.setdefault(hunk.file_path, []).append((hunk, []))
            continue

        # Build per-view placements.  Each logical marker gets one sequential
        # marker_index shared by both views (so the offset / PATCH_n matches),
        # but the inject point + brace wrap can differ between the instr and
        # markers renderings when the marker sits inside a branch whose header
        # the patch modified (see PlacedMarker / plan_marker_placements).
        instr_placements: list[tuple[int, int, int | None]] = []
        markers_placements: list[tuple[int, int, int | None]] = []
        for pm in placements_plan:
            marker_index = next_marker_idx
            next_marker_idx += 1
            if pm.instr_brace_end is not None or pm.markers_brace_end is not None:
                auto_braced += 1
            instr_placements.append(
                (pm.instr_inject_at, marker_index, pm.instr_brace_end)
            )
            markers_placements.append(
                (pm.markers_inject_at, marker_index, pm.markers_brace_end)
            )

        instr_by_file.setdefault(hunk.file_path, []).append((hunk, instr_placements))
        markers_by_file.setdefault(hunk.file_path, []).append((hunk, markers_placements))

    instr_text = _serialize_patch(instr_by_file, map_size, marker_only=False)
    markers_text = _serialize_patch(markers_by_file, map_size, marker_only=True)

    if next_marker_idx == 0:
        print(
            f"NOTE: {canonical_patch.name} produced no markers "
            f"(skipped {skipped_braceless} braceless + "
            f"{skipped_braceless_multiline} braceless_multiline + "
            f"{skipped_macro_continuation} macro_continuation + "
            f"{skipped_file_scope} file-scope + "
            f"{skipped_non_substantive} non-substantive hunks); "
            f".markers.diff will be empty and applying it is a no-op",
            file=sys.stderr,
        )

    instr_path = canonical_patch.with_name(canonical_patch.stem + ".instr.diff")
    markers_path = canonical_patch.with_name(canonical_patch.stem + ".markers.diff")
    instr_path.write_text(instr_text, encoding="latin-1")
    markers_path.write_text(markers_text, encoding="latin-1")

    return GenerateResult(
        canonical_patch=canonical_patch,
        marker_count=next_marker_idx,
        auto_braced=auto_braced,
        skipped_braceless=skipped_braceless,
        skipped_braceless_multiline=skipped_braceless_multiline,
        skipped_macro_continuation=skipped_macro_continuation,
        skipped_file_scope=skipped_file_scope,
        skipped_non_substantive=skipped_non_substantive,
        instr_path=instr_path,
        markers_path=markers_path,
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("path", nargs="?",
                    help="Canonical patch file (single-patch mode)")
    ap.add_argument("--all", help="Sweep all CVEs in <configs_dir>")
    ap.add_argument("--map-size", type=int, default=65536,
                    help="Map size for bitmap offset calculation (default 65536)")
    args = ap.parse_args()

    if args.all:
        configs_dir = Path(args.all)
        # Pre-count canonical patches so we can warn loudly if the sweep is
        # going to be a no-op (e.g., typo'd configs dir).
        total_patches = sum(
            1 for pattern in CANONICAL_PATCH_PATTERNS
            for _ in configs_dir.rglob(pattern)
        )
        if total_patches == 0:
            print(
                f"WARNING: no canonical patches found matching "
                f"{CANONICAL_PATCH_PATTERNS} under {configs_dir}",
                file=sys.stderr,
            )
        total_markers = 0
        total_auto_braced = 0
        total_skipped_braceless = 0
        total_skipped_braceless_multiline = 0
        total_skipped_macro_continuation = 0
        total_skipped_file_scope = 0
        total_skipped_non_sub = 0
        per_cve_braceless: dict[str, int] = {}
        per_cve_braceless_multiline: dict[str, int] = {}
        per_cve_macro_continuation: dict[str, int] = {}
        per_cve_file_scope: dict[str, int] = {}
        for pattern in CANONICAL_PATCH_PATTERNS:
            for patch_path in sorted(configs_dir.rglob(pattern)):
                # Always emit canonical offsets; build_harness rewrites per variant.
                result = generate_for_patch(patch_path, CANONICAL_MAP_SIZE)
                total_markers += result.marker_count
                total_auto_braced += result.auto_braced
                total_skipped_braceless += result.skipped_braceless
                total_skipped_braceless_multiline += (
                    result.skipped_braceless_multiline
                )
                total_skipped_macro_continuation += (
                    result.skipped_macro_continuation
                )
                total_skipped_file_scope += result.skipped_file_scope
                total_skipped_non_sub += result.skipped_non_substantive
                cve_dir = patch_path.parent.name
                if result.skipped_braceless > 0:
                    per_cve_braceless[cve_dir] = (
                        per_cve_braceless.get(cve_dir, 0) + result.skipped_braceless
                    )
                if result.skipped_braceless_multiline > 0:
                    per_cve_braceless_multiline[cve_dir] = (
                        per_cve_braceless_multiline.get(cve_dir, 0)
                        + result.skipped_braceless_multiline
                    )
                if result.skipped_macro_continuation > 0:
                    per_cve_macro_continuation[cve_dir] = (
                        per_cve_macro_continuation.get(cve_dir, 0)
                        + result.skipped_macro_continuation
                    )
                if result.skipped_file_scope > 0:
                    per_cve_file_scope[cve_dir] = (
                        per_cve_file_scope.get(cve_dir, 0) + result.skipped_file_scope
                    )
                print(f"{patch_path.relative_to(configs_dir)}: "
                      f"markers={result.marker_count} "
                      f"auto_braced={result.auto_braced} "
                      f"skipped_braceless={result.skipped_braceless} "
                      f"skipped_braceless_multiline={result.skipped_braceless_multiline} "
                      f"skipped_macro_continuation={result.skipped_macro_continuation} "
                      f"skipped_file_scope={result.skipped_file_scope} "
                      f"skipped_non_substantive={result.skipped_non_substantive}")
        print()
        print(f"=== sweep summary (generator v{GENERATOR_VERSION}) ===")
        print(f"total markers emitted: {total_markers}")
        print(f"  of which auto-braced: {total_auto_braced}")
        print(f"total skipped (braceless else/do): {total_skipped_braceless}")
        print(f"total skipped (braceless multi-line body): "
              f"{total_skipped_braceless_multiline}")
        print(f"total skipped (macro_continuation): "
              f"{total_skipped_macro_continuation}")
        print(f"total skipped (file_scope): {total_skipped_file_scope}")
        print(f"total skipped (non-substantive): {total_skipped_non_sub}")
        if per_cve_braceless:
            print()
            print("CVEs with braceless else/do skips:")
            for cve, n in sorted(per_cve_braceless.items(), key=lambda kv: -kv[1]):
                print(f"  {cve}: {n}")
        if per_cve_braceless_multiline:
            print()
            print("CVEs with braceless-multi-line skips:")
            for cve, n in sorted(per_cve_braceless_multiline.items(),
                                 key=lambda kv: -kv[1]):
                print(f"  {cve}: {n}")
        if per_cve_macro_continuation:
            print()
            print("CVEs with macro-continuation skips:")
            for cve, n in sorted(per_cve_macro_continuation.items(),
                                 key=lambda kv: -kv[1]):
                print(f"  {cve}: {n}")
        if per_cve_file_scope:
            print()
            print("CVEs with file-scope skips:")
            for cve, n in sorted(per_cve_file_scope.items(), key=lambda kv: -kv[1]):
                print(f"  {cve}: {n}")
        return 0

    if args.path:
        # Always emit canonical offsets; build_harness rewrites per variant.
        result = generate_for_patch(Path(args.path), CANONICAL_MAP_SIZE)
        print(f"{result.canonical_patch}: markers={result.marker_count} "
              f"auto_braced={result.auto_braced} "
              f"skipped_braceless={result.skipped_braceless} "
              f"skipped_braceless_multiline={result.skipped_braceless_multiline} "
              f"skipped_macro_continuation={result.skipped_macro_continuation} "
              f"skipped_file_scope={result.skipped_file_scope} "
              f"skipped_non_substantive={result.skipped_non_substantive}")
        return 0

    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
