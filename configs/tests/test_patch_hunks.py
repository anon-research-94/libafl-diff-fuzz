import sys
from pathlib import Path

CONFIGS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CONFIGS))
from patch_hunks import parse_unified_diff
import generate_instrumented_patches as gen


def _markers_inside_comments(instr_text: str) -> int:
    """Count __dfw_bitmap marker lines that sit inside a multi-line /* */ block
    in the post-patch view (context + '+' lines), per hunk."""
    n = 0
    for h in parse_unified_diff(instr_text):
        in_block = False
        for dl in h.body:
            if dl.kind not in (" ", "+"):
                continue
            line = dl.content
            if dl.kind == "+" and "__dfw_bitmap[" in line and in_block:
                n += 1
            i, L = 0, len(line)
            while i < L - 1:
                if not in_block and line[i:i + 2] == "//":
                    break
                if not in_block and line[i:i + 2] == "/*":
                    in_block = True; i += 2; continue
                if in_block and line[i:i + 2] == "*/":
                    in_block = False; i += 2; continue
                i += 1
    return n


# A patch that ADDS a multi-line C comment followed by real code — mirrors the
# libjpeg-turbo / libplist smola patches that broke the build.
_PATCH = (
    "diff --git a/foo.c b/foo.c\n"
    "--- a/foo.c\n"
    "+++ b/foo.c\n"
    "@@ -10,2 +10,7 @@ void f(void)\n"
    " \tif (!ReadOK(x))\n"
    " \t\tERREXIT(y);\n"
    "+\t/* Ensure the buffer holds a full row of pixel samples to avoid\n"
    "+\t * reading past the buffer on malformed files.\n"
    "+\t */\n"
    "+\t{\n"
    "+\t\tint z = compute();\n"
    "+\t}\n"
)


def test_marker_not_placed_inside_multiline_comment(tmp_path):
    p = tmp_path / "smola_gpt-5-mini.diff"
    p.write_text(_PATCH, encoding="latin-1")
    res = gen.generate_for_patch(p, 65536)
    instr = res.instr_path.read_text(encoding="latin-1")
    assert res.marker_count >= 1, f"expected a marker, got none:\n{instr}"
    assert _markers_inside_comments(instr) == 0, (
        f"marker landed inside a multi-line comment:\n{instr}")


# A patch that REMOVES a multi-line C comment alongside a code change.  In the
# instr.diff the removed lines vanish, but the markers.diff converts `-` lines
# to context — resurrecting the comment around the marker (the gpac-2022-2453 /
# yara-2016-10211 bug: marker lands inside a comment in the markers-only view).
_PATCH_REMOVES_COMMENT = (
    "diff --git a/foo.c b/foo.c\n"
    "--- a/foo.c\n"
    "+++ b/foo.c\n"
    "@@ -10,5 +10,3 @@ void f(void)\n"
    " \tguard();\n"
    "-\t/* explanation line one\n"
    "-\t   explanation line two */\n"
    "-\tremoved_code();\n"
    "+\treplacement();\n"
    " \ttail();\n"
)


def test_marker_not_inside_comment_in_markers_diff_when_comment_removed(tmp_path):
    p = tmp_path / "dev_patch.diff"
    p.write_text(_PATCH_REMOVES_COMMENT, encoding="latin-1")
    res = gen.generate_for_patch(p, 65536)
    markers = res.markers_path.read_text(encoding="latin-1")
    instr = res.instr_path.read_text(encoding="latin-1")
    assert res.marker_count >= 1, f"expected a marker, got none:\n{instr}"
    # _markers_inside_comments scans context + '+' lines; in markers.diff the
    # removed comment is now context, so this catches the resurrected-comment bug.
    assert _markers_inside_comments(markers) == 0, (
        f"marker landed inside a comment in markers.diff:\n{markers}")
    assert _markers_inside_comments(instr) == 0, (
        f"marker landed inside a comment in instr.diff:\n{instr}")


# ── Check 1: preceding-line allowlist ────────────────────────────────────────

def test_preceding_ending_is_safe_semicolon():
    from patch_hunks import _preceding_ending_is_safe
    assert _preceding_ending_is_safe("foo();") is True

def test_preceding_ending_is_safe_close_brace():
    from patch_hunks import _preceding_ending_is_safe
    assert _preceding_ending_is_safe("}") is True

def test_preceding_ending_is_safe_open_brace():
    from patch_hunks import _preceding_ending_is_safe
    assert _preceding_ending_is_safe("if (x) {") is True

def test_preceding_ending_is_safe_comment_end():
    from patch_hunks import _preceding_ending_is_safe
    assert _preceding_ending_is_safe("/* end */") is True

def test_preceding_ending_is_safe_label_colon():
    from patch_hunks import _preceding_ending_is_safe
    assert _preceding_ending_is_safe("case MRB_TT_CLASS:") is True

def test_preceding_ending_is_safe_strips_trailing_line_comment():
    from patch_hunks import _preceding_ending_is_safe
    assert _preceding_ending_is_safe("foo(); // trailing comment") is True

def test_preceding_ending_is_safe_strips_trailing_block_comment():
    from patch_hunks import _preceding_ending_is_safe
    assert _preceding_ending_is_safe("foo(); /* x */") is True

def test_preceding_ending_unsafe_operator_chain():
    from patch_hunks import _preceding_ending_is_safe
    # exiv2 <<-chain pattern
    assert _preceding_ending_is_safe('<< object->tag()') is False

def test_preceding_ending_unsafe_logical_and():
    from patch_hunks import _preceding_ending_is_safe
    # libredwg multi-line if condition pattern
    assert _preceding_ending_is_safe("&& bytes_left > 0") is False

def test_preceding_ending_unsafe_open_paren_only():
    from patch_hunks import _preceding_ending_is_safe
    # multi-line if where condition starts mid-line
    assert _preceding_ending_is_safe("if (   size > 4") is False

def test_preceding_ending_unsafe_comma():
    from patch_hunks import _preceding_ending_is_safe
    # multi-line array initializer entry
    assert _preceding_ending_is_safe('"hello",') is False

def test_preceding_ending_unsafe_close_paren():
    from patch_hunks import _preceding_ending_is_safe
    # function call returning into a chain
    assert _preceding_ending_is_safe("foo()") is False

def test_preceding_ending_unsafe_empty_after_comment_strip():
    from patch_hunks import _preceding_ending_is_safe
    # line is just a comment — no real statement boundary established
    assert _preceding_ending_is_safe("// just a comment") is False

# Check 1 — #endif handling (regression: marker placed inside #ifdef/#endif blocks)
def test_preceding_ending_is_safe_endif():
    """#endif closes a preprocessor conditional; the position right after it
    is in unconditional code, so it's a safe boundary."""
    from patch_hunks import _preceding_ending_is_safe
    assert _preceding_ending_is_safe("#endif") is True

def test_preceding_ending_is_safe_endif_indented():
    from patch_hunks import _preceding_ending_is_safe
    assert _preceding_ending_is_safe("    #endif") is True

def test_preceding_ending_is_safe_endif_with_space_after_hash():
    """Some styles use `# endif` with a space."""
    from patch_hunks import _preceding_ending_is_safe
    assert _preceding_ending_is_safe("# endif") is True

def test_preceding_ending_is_safe_endif_with_trailing_comment():
    from patch_hunks import _preceding_ending_is_safe
    assert _preceding_ending_is_safe("#endif // SUPPRESS_WARNINGS") is True
    assert _preceding_ending_is_safe("#endif /* end of guard */") is True

def test_preceding_ending_unsafe_else():
    """#else opens a new conditional branch — code after is still conditional."""
    from patch_hunks import _preceding_ending_is_safe
    assert _preceding_ending_is_safe("#else") is False

def test_preceding_ending_unsafe_elif():
    """#elif opens a new conditional branch — code after is still conditional."""
    from patch_hunks import _preceding_ending_is_safe
    assert _preceding_ending_is_safe("#elif CONDITION") is False

def test_preceding_ending_unsafe_ifdef():
    """#ifdef opens a conditional — code after is conditional, not safe."""
    from patch_hunks import _preceding_ending_is_safe
    assert _preceding_ending_is_safe("#ifdef PROFILE") is False

def test_preceding_ending_unsafe_substring_endif():
    """Line containing #endif as substring (not literally an #endif directive)
    must not match — e.g., a string literal or non-directive content."""
    from patch_hunks import _preceding_ending_is_safe
    # Realistic case: trailing identifier ending in "endif" doesn't trigger
    assert _preceding_ending_is_safe('foo("text with endif inside")') is False


# ── Check 2: paren/bracket depth tracker ─────────────────────────────────────

def _hunk_from(diff_text: str):
    """Helper: parse a single-hunk diff and return the Hunk."""
    from patch_hunks import parse_unified_diff
    hunks = parse_unified_diff(diff_text)
    assert len(hunks) == 1, f"expected 1 hunk, got {len(hunks)}"
    return hunks[0]

_DEPTH_CLEAN = (
    "diff --git a/x.c b/x.c\n"
    "--- a/x.c\n"
    "+++ b/x.c\n"
    "@@ -1,3 +1,4 @@\n"
    " foo();\n"
    " bar();\n"
    "+baz();\n"
    " qux();\n"
)

_DEPTH_INSIDE_IF_COND = (
    "diff --git a/x.c b/x.c\n"
    "--- a/x.c\n"
    "+++ b/x.c\n"
    "@@ -1,5 +1,6 @@\n"
    " if (a\n"
    "     && b\n"
    "+    && c\n"
    "     && d)\n"
    "   foo();\n"
)

_DEPTH_STRING_CONTAINS_PAREN = (
    "diff --git a/x.c b/x.c\n"
    "--- a/x.c\n"
    "+++ b/x.c\n"
    "@@ -1,3 +1,4 @@\n"
    ' printf("hello (world");\n'
    " bar();\n"
    "+baz();\n"
    " qux();\n"
)

_DEPTH_BLOCK_COMMENT_CONTAINS_PAREN = (
    "diff --git a/x.c b/x.c\n"
    "--- a/x.c\n"
    "+++ b/x.c\n"
    "@@ -1,3 +1,4 @@\n"
    " /* outer (paren */\n"
    " bar();\n"
    "+baz();\n"
    " qux();\n"
)

_DEPTH_LINE_COMMENT_CONTAINS_PAREN = (
    "diff --git a/x.c b/x.c\n"
    "--- a/x.c\n"
    "+++ b/x.c\n"
    "@@ -1,3 +1,4 @@\n"
    " // (unclosed paren\n"
    " bar();\n"
    "+baz();\n"
    " qux();\n"
)


def test_paren_depth_clean_baseline():
    from patch_hunks import _paren_depth_at
    h = _hunk_from(_DEPTH_CLEAN)
    # Candidate is the `+baz();` line at body index 2
    assert _paren_depth_at(h, 2) == 0

def test_paren_depth_inside_multiline_if():
    from patch_hunks import _paren_depth_at
    h = _hunk_from(_DEPTH_INSIDE_IF_COND)
    # Candidate is the `+    && c` line at body index 2.
    # Preceding lines: `if (a` opens paren, `&& b` keeps it open.
    assert _paren_depth_at(h, 2) > 0

def test_paren_depth_string_contains_paren():
    from patch_hunks import _paren_depth_at
    h = _hunk_from(_DEPTH_STRING_CONTAINS_PAREN)
    # The `(` inside `"hello (world"` must be ignored.
    assert _paren_depth_at(h, 2) == 0

def test_paren_depth_block_comment_contains_paren():
    from patch_hunks import _paren_depth_at
    h = _hunk_from(_DEPTH_BLOCK_COMMENT_CONTAINS_PAREN)
    # The `(` inside `/* outer (paren */` must be ignored.
    assert _paren_depth_at(h, 2) == 0

def test_paren_depth_line_comment_contains_paren():
    from patch_hunks import _paren_depth_at
    h = _hunk_from(_DEPTH_LINE_COMMENT_CONTAINS_PAREN)
    # The `(` after `//` must be ignored.
    assert _paren_depth_at(h, 2) == 0

def test_paren_depth_bracket_counted():
    """Square brackets should also count toward depth."""
    from patch_hunks import _paren_depth_at
    diff = (
        "diff --git a/x.c b/x.c\n"
        "--- a/x.c\n"
        "+++ b/x.c\n"
        "@@ -1,3 +1,4 @@\n"
        " int arr[10\n"
        "     + 5\n"
        "+    + 1\n"
        "     ];\n"
    )
    h = _hunk_from(diff)
    assert _paren_depth_at(h, 2) > 0


# ── Check 3: switch no-man's-land ────────────────────────────────────────────

_SWITCH_BEFORE_CASE = (
    "diff --git a/x.c b/x.c\n"
    "--- a/x.c\n"
    "+++ b/x.c\n"
    "@@ -1,5 +1,6 @@\n"
    " switch (mrb_type(obj)) {\n"
    "+case MRB_TT_ICLASS:\n"
    "   case MRB_TT_CLASS:\n"
    "   case MRB_TT_MODULE:\n"
    "     copy_class(mrb, dest, obj);\n"
)

_SWITCH_AFTER_CASE = (
    # marker candidate is INSIDE a case body, not between switch and first case
    "diff --git a/x.c b/x.c\n"
    "--- a/x.c\n"
    "+++ b/x.c\n"
    "@@ -1,5 +1,6 @@\n"
    " switch (x) {\n"
    "   case 1:\n"
    "+    do_thing();\n"
    "     break;\n"
    "   default: ;\n"
    "  }\n"
)

_NON_SWITCH_BLOCK = (
    # `{` is not a switch — function body opening
    "diff --git a/x.c b/x.c\n"
    "--- a/x.c\n"
    "+++ b/x.c\n"
    "@@ -1,3 +1,4 @@\n"
    " void f(void) {\n"
    "+  do_thing();\n"
    "   other();\n"
    " }\n"
)


def test_switch_nomansland_positive():
    from patch_hunks import _is_switch_no_mans_land
    h = _hunk_from(_SWITCH_BEFORE_CASE)
    # Candidate is `+case MRB_TT_ICLASS:` at body index 1.  Preceding line
    # is `switch (...) {`, and there's no case label between them.
    assert _is_switch_no_mans_land(h, 1) is True

def test_switch_nomansland_negative_inside_case_body():
    from patch_hunks import _is_switch_no_mans_land
    h = _hunk_from(_SWITCH_AFTER_CASE)
    # Candidate is `+    do_thing();` at body index 2.  Preceding line is
    # `case 1:`, not `switch (...) {`.
    assert _is_switch_no_mans_land(h, 2) is False

def test_switch_nomansland_negative_not_a_switch():
    from patch_hunks import _is_switch_no_mans_land
    h = _hunk_from(_NON_SWITCH_BLOCK)
    # Candidate is `+  do_thing();` at body index 1.  Preceding `{` opens
    # a function body, not a switch.
    assert _is_switch_no_mans_land(h, 1) is False

def test_switch_nomansland_with_default_label_between():
    """If a `default:` (not `case`) appears between switch's { and candidate,
    that still counts as exiting the no-man's-land zone."""
    from patch_hunks import _is_switch_no_mans_land
    diff = (
        "diff --git a/x.c b/x.c\n"
        "--- a/x.c\n"
        "+++ b/x.c\n"
        "@@ -1,5 +1,6 @@\n"
        " switch (x) {\n"
        "   default:\n"
        "+    other();\n"
        "     break;\n"
        " }\n"
    )
    h = _hunk_from(diff)
    assert _is_switch_no_mans_land(h, 2) is False


def test_switch_nomansland_kr_brace_on_next_line():
    """K&R style: `switch (x)` on one line, `{` alone on the next.
    Regression case from yara-2016-10211 PATCH_23: bison-generated code uses
    this pattern, and the picker missed it."""
    from patch_hunks import _is_switch_no_mans_land
    diff = (
        "diff --git a/x.c b/x.c\n"
        "--- a/x.c\n"
        "+++ b/x.c\n"
        "@@ -1,6 +1,7 @@\n"
        " switch (yytype)\n"
        "     {\n"
        "+    early_marker();\n"
        "   case 10:\n"
        "     do_thing();\n"
        " }\n"
    )
    h = _hunk_from(diff)
    # Candidate at body[2] (`+    early_marker();`).  Preceding context is
    # body[1] = `    {`, which on its own isn't a switch open — but the
    # line BEFORE it is `switch (yytype)` (without brace).  K&R style.
    # Must detect as switch no-man's-land.
    assert _is_switch_no_mans_land(h, 2) is True


def test_switch_nomansland_kr_brace_negative_after_case():
    """K&R style but with case label between switch and candidate — NOT no-man's-land."""
    from patch_hunks import _is_switch_no_mans_land
    diff = (
        "diff --git a/x.c b/x.c\n"
        "--- a/x.c\n"
        "+++ b/x.c\n"
        "@@ -1,6 +1,7 @@\n"
        " switch (yytype)\n"
        "     {\n"
        "   case 10:\n"
        "+    after_label();\n"
        "     break;\n"
        " }\n"
    )
    h = _hunk_from(diff)
    # Candidate at body[3] (`+    after_label();`).  Preceding context is
    # `case 10:`, not `{`, so K&R logic doesn't apply.  Not no-man's-land.
    assert _is_switch_no_mans_land(h, 3) is False


# ── Composite predicate: _is_safe_insertion_position ─────────────────────────

def test_is_safe_insertion_position_clean():
    from patch_hunks import _is_safe_insertion_position
    diff = (
        "diff --git a/x.c b/x.c\n"
        "--- a/x.c\n"
        "+++ b/x.c\n"
        "@@ -1,3 +1,4 @@\n"
        " foo();\n"
        " bar();\n"
        "+baz();\n"
        " qux();\n"
    )
    h = _hunk_from(diff)
    assert _is_safe_insertion_position(h, 2) is True

def test_is_safe_insertion_position_rejects_paren_depth():
    from patch_hunks import _is_safe_insertion_position
    h = _hunk_from(_DEPTH_INSIDE_IF_COND)
    # `+    && c` at body 2 is inside an unclosed `if (`.
    assert _is_safe_insertion_position(h, 2) is False

def test_is_safe_insertion_position_rejects_unsafe_ending():
    from patch_hunks import _is_safe_insertion_position
    diff = (
        # exiv2 <<-chain pattern (preceding ends with `)` from `<< object->tag()`)
        "diff --git a/x.cpp b/x.cpp\n"
        "--- a/x.cpp\n"
        "+++ b/x.cpp\n"
        "@@ -1,5 +1,6 @@\n"
        ' std::cerr << "x" << foo()\n'
        '           << "y" << bar()\n'
        "+          << \"z\" << baz()\n"
        '           << "end";\n'
    )
    h = _hunk_from(diff)
    assert _is_safe_insertion_position(h, 2) is False

def test_is_safe_insertion_position_rejects_switch_nomansland():
    from patch_hunks import _is_safe_insertion_position
    h = _hunk_from(_SWITCH_BEFORE_CASE)
    assert _is_safe_insertion_position(h, 1) is False


# ── Three-phase search: _search_position ─────────────────────────────────────

def test_search_position_phase0_returns_first_change_when_safe():
    """Phase 0 (NEW): if first_change itself passes _is_safe_insertion_position,
    return it immediately without walking backward.  Preserves OLD picker's
    tight-gate behavior for the common case."""
    from patch_hunks import _search_position
    diff = (
        "diff --git a/x.c b/x.c\n"
        "--- a/x.c\n"
        "+++ b/x.c\n"
        "@@ -1,5 +1,6 @@\n"
        " foo();\n"
        " bar();\n"
        " baz();\n"
        "+added();\n"
        " qux();\n"
    )
    h = _hunk_from(diff)
    # first_change=3, preceding=body[2]=`baz();` ends with `;` (safe).
    # Phase 0 returns first_change=3 immediately.
    idx = _search_position(h, first_change=3, backward_zone_start=0)
    assert idx == 3

def test_search_position_phase1_walks_back_when_first_pos_unsafe():
    """If the position just before the first +/- line is unsafe (e.g.
    preceding context line is inside an unclosed paren), walk back."""
    from patch_hunks import _search_position
    diff = (
        "diff --git a/x.c b/x.c\n"
        "--- a/x.c\n"
        "+++ b/x.c\n"
        "@@ -1,6 +1,7 @@\n"
        " foo();\n"
        " if (a\n"
        "     && b\n"
        "+    && c)\n"
        "   bar();\n"
        "   baz();\n"
    )
    h = _hunk_from(diff)
    # first_change = 3 (the `+    && c)`).  At idx=3, preceding context is
    # `    && b` (unsafe, paren depth > 0).  Walk back to idx=2 — preceding
    # is `if (a` (unsafe).  Walk to idx=1 — preceding is `foo();` (safe).
    # So Phase 1 returns 1.
    idx = _search_position(h, first_change=3, backward_zone_start=0)
    assert idx == 1

def test_search_position_phase2_fallback_when_backward_exhausted():
    """If all backward positions are unsafe, Phase 2 forward-searches +/- lines."""
    from patch_hunks import _search_position
    diff = (
        # Hunk starts already inside an unclosed paren — no safe backward
        # position exists in the visible context window.  But a later +/- line
        # IS safe.
        "diff --git a/x.c b/x.c\n"
        "--- a/x.c\n"
        "+++ b/x.c\n"
        "@@ -1,5 +1,6 @@\n"
        "     && a\n"
        "     && b)\n"
        "   foo();\n"
        "+  bar();\n"
        "   qux();\n"
    )
    h = _hunk_from(diff)
    # first_change = 3 (`+  bar();`).  Backward Phase 1 examines body[2]
    # then body[1] then body[0] — all fail Check 1 (preceding endings unsafe).
    # Phase 2 then examines body[3] itself: preceding is body[2]=foo(); —
    # ends with `;`, safe.  Returns 3.
    idx = _search_position(h, first_change=3, backward_zone_start=0)
    assert idx == 3

def test_search_position_returns_none_when_no_safe_pos():
    """All positions unsafe (e.g. entire hunk is inside an unclosed expr
    and no safe +/- line exists) → return None."""
    from patch_hunks import _search_position
    diff = (
        "diff --git a/x.c b/x.c\n"
        "--- a/x.c\n"
        "+++ b/x.c\n"
        "@@ -1,4 +1,5 @@\n"
        " printf(\n"
        "    \"x\",\n"
        "+   \"y\",\n"
        "    z);\n"
    )
    h = _hunk_from(diff)
    # All positions inside printf( — paren depth > 0 everywhere.
    idx = _search_position(h, first_change=2, backward_zone_start=0)
    assert idx is None

def test_search_position_respects_backward_zone_start():
    """In plural-picker mode, backward_zone_start fences off territory belonging
    to the previous edit-run.  Don't walk past it.  Phase 0 still runs first
    so a safe first_change is returned regardless of backward_zone_start."""
    from patch_hunks import _search_position
    diff = (
        "diff --git a/x.c b/x.c\n"
        "--- a/x.c\n"
        "+++ b/x.c\n"
        "@@ -1,5 +1,7 @@\n"
        " run0_pre();\n"
        "+run0_added();\n"
        " between_a();\n"
        " between_b();\n"
        " between_c();\n"
        "+run1_added();\n"
        " run1_post();\n"
    )
    h = _hunk_from(diff)
    # first_change=5 (`+run1_added();`).  Phase 0: preceding=body[4]=
    # `between_c();` ends with `;` (safe).  Phase 0 returns 5 immediately.
    idx = _search_position(h, first_change=5, backward_zone_start=2)
    assert idx == 5


def test_search_position_phase1_backward_only_when_phase0_fails():
    """When first_change is UNSAFE (Phase 0 rejects), Phase 1 backward
    walks through context lines looking for safe position."""
    from patch_hunks import _search_position
    diff = (
        "diff --git a/x.c b/x.c\n"
        "--- a/x.c\n"
        "+++ b/x.c\n"
        "@@ -1,6 +1,7 @@\n"
        " foo();\n"
        " if (a\n"
        "     && b\n"
        "+    && c)\n"
        "   bar();\n"
        "   baz();\n"
    )
    h = _hunk_from(diff)
    # first_change=3 (`+    && c)`).  Phase 0 at 3: preceding=`    && b`
    # ends with `b` (identifier) → Check 1 FAILS.  Phase 0 rejects.
    # Phase 1 backward: idx=2 (`    && b`): preceding=`if (a` ends with `a`
    # → FAILS.  idx=1 (`if (a`): preceding=`foo();` ends with `;` → safe.
    # Returns 1.
    idx = _search_position(h, first_change=3, backward_zone_start=0)
    assert idx == 1


def test_search_position_skips_dead_code_after_goto():
    """Regression test: marker must not land in dead code after a TRULY
    unconditional goto (not a braceless-if-body).  Construct a hunk where
    the goto is inside a brace block (not the body of an if/else/while/for)
    so the transfer really is unconditional."""
    from patch_hunks import _search_position
    diff = (
        "diff --git a/x.c b/x.c\n"
        "--- a/x.c\n"
        "+++ b/x.c\n"
        "@@ -1,5 +1,6 @@\n"
        "   {\n"
        "     do_setup();\n"
        "     goto fail;\n"
        "+    cleanup();\n"
        "   }\n"
    )
    h = _hunk_from(diff)
    # first_change=3 (`+    arg)`).  Phase 0: depth>0 (unclosed `(`) → FAIL.
    # Phase 1 backward to idx=2 (`if (other(`): depth>0 still → FAIL.
    # Phase 1 to idx=1 (`goto fail;`): Check 4 detects it's a transfer →
    # but wait, idx=1 is the goto line itself. _is_safe_insertion_position
    # at idx=1 examines body[0] (`if (cond)`) as preceding.  That's a
    # braceless if — but the braceless guard is in the picker, not in
    # _is_safe_insertion_position.  Preceding ends with `)` — Check 1 FAILS.
    # idx=0: no preceding context → return False.
    # Phase 2: no more +/- lines (line 4 is context).
    # Returns None — hunk skipped.
    idx = _search_position(h, first_change=3, backward_zone_start=0)
    # We accept either skip (None) or a safely-found position (must not be
    # the goto-followed position).  The key invariant: don't return a
    # position whose preceding line is the goto.
    if idx is not None:
        from patch_hunks import _find_preceding_context_line, _preceding_is_unconditional_transfer
        preceding = _find_preceding_context_line(h, idx)
        assert preceding is None or not _preceding_is_unconditional_transfer(preceding), \
            f"picker returned dead-code position; preceding={preceding!r}"


# ── Singular picker — W4 integration fixtures ────────────────────────────────

# libredwg-2020-21827 PATCH_3 reduced to the relevant hunk
_W4_LIBREDWG = (
    "diff --git a/src/decode.c b/src/decode.c\n"
    "--- a/src/decode.c\n"
    "+++ b/src/decode.c\n"
    "@@ -2369,10 +2373,10 @@\n"
    "       // check if compressed at all\n"
    "       if (info->compressed == 2\n"
    "           && bytes_left > 0\n"
    "-          && (i * info->max_decomp_size) <= max_decomp_size)\n"
    "+          && (j * info->max_decomp_size) <= max_decomp_size)\n"
    "         {\n"
    "           error = decompress_R2004_section (\n"
    "-              dat, &decomp[i * info->max_decomp_size], // offset\n"
    "+              dat, &decomp[j * info->max_decomp_size], // offset\n"
    "               info->max_decomp_size, es.fields.data_size);\n"
)

# mruby-2018-11743 PATCH_0 — switch no-man's-land
_W4_MRUBY = (
    "diff --git a/src/kernel.c b/src/kernel.c\n"
    "--- a/src/kernel.c\n"
    "+++ b/src/kernel.c\n"
    "@@ -279,6 +279,9 @@\n"
    " init_copy(mrb_state *mrb, mrb_value dest, mrb_value obj)\n"
    " {\n"
    "   switch (mrb_type(obj)) {\n"
    "+    case MRB_TT_ICLASS:\n"
    "+      copy_class(mrb, dest, obj);\n"
    "+      return;\n"
    "     case MRB_TT_CLASS:\n"
    "     case MRB_TT_MODULE:\n"
    "       copy_class(mrb, dest, obj);\n"
)


def _picker_output_was_unsafe(hunk, returned_idx):
    """Helper: does the returned position match the broken W4 placements
    that previously broke compilation?"""
    if returned_idx is None:
        return False  # skip is acceptable
    from patch_hunks import _is_safe_insertion_position
    return not _is_safe_insertion_position(hunk, returned_idx)


def test_singular_picker_w4_libredwg():
    """The hardened singular picker must NOT return the original-broken
    position for the libredwg multi-line if-condition pattern."""
    from patch_hunks import pick_marker_insertion_index
    h = _hunk_from(_W4_LIBREDWG)
    idx = pick_marker_insertion_index(h)
    assert not _picker_output_was_unsafe(h, idx), \
        f"picker returned unsafe position {idx}"


def test_singular_picker_w4_mruby():
    """The hardened singular picker must NOT return the switch-no-man's-land
    position for the mruby init_copy pattern."""
    from patch_hunks import pick_marker_insertion_index
    h = _hunk_from(_W4_MRUBY)
    idx = pick_marker_insertion_index(h)
    assert not _picker_output_was_unsafe(h, idx), \
        f"picker returned unsafe position {idx}"


def test_singular_picker_clean_hunk_unaffected():
    """For a clean hunk where the original picker would return a position,
    the hardened picker must also return a (possibly different but still
    safe) position.

    Note: lines must be indented so the file-scope guard does not fire
    (a +/- line at column 0 is treated as file/namespace scope and skipped
    without searching backward).  The backward-default means the returned
    index will be a context line before the '+' line, not the '+' line itself.
    """
    from patch_hunks import pick_marker_insertion_index, _is_safe_insertion_position
    diff = (
        "diff --git a/x.c b/x.c\n"
        "--- a/x.c\n"
        "+++ b/x.c\n"
        "@@ -1,3 +1,4 @@\n"
        "   foo();\n"
        "   bar();\n"
        "+  baz();\n"
        "   qux();\n"
    )
    h = _hunk_from(diff)
    idx = pick_marker_insertion_index(h)
    assert idx is not None
    assert _is_safe_insertion_position(h, idx)


# ── Plural picker — multi-edit-run boundary tests ────────────────────────────

def test_plural_picker_two_edit_runs_boundary():
    """Edit-run 2's backward search must NOT cross into edit-run 1's
    territory."""
    from patch_hunks import pick_marker_insertion_indices
    diff = (
        "diff --git a/x.c b/x.c\n"
        "--- a/x.c\n"
        "+++ b/x.c\n"
        "@@ -1,5 +1,7 @@\n"
        "   run0_pre();\n"
        "+  run0_added();\n"
        "   between_a();\n"
        "   between_b();\n"
        "   between_c();\n"
        "+  run1_added();\n"
        "   run1_post();\n"
    )
    h = _hunk_from(diff)
    indices = pick_marker_insertion_indices(h)
    # Two edit runs → up to two indices.  Each must be in its own zone.
    assert len(indices) <= 2
    if len(indices) == 2:
        # First run's index in {0..1}, second run's in {2..5}.
        assert indices[0] <= 1
        assert 2 <= indices[1] <= 5
    elif len(indices) == 1:
        # If only one survives, the validation rejected the other — that's OK.
        pass


def test_plural_picker_w4_libredwg_multi_run():
    """A real W4 hunk with multiple edit runs: ensure no returned index is
    in an unsafe position."""
    from patch_hunks import pick_marker_insertion_indices, _is_safe_insertion_position
    h = _hunk_from(_W4_LIBREDWG)
    for idx in pick_marker_insertion_indices(h):
        assert _is_safe_insertion_position(h, idx), \
            f"plural picker returned unsafe index {idx}"


# ── classify_skip_reason: new reason codes ───────────────────────────────────

def test_classify_skip_reason_paren_depth():
    from patch_hunks import classify_skip_reason
    diff = (
        "diff --git a/x.c b/x.c\n"
        "--- a/x.c\n"
        "+++ b/x.c\n"
        "@@ -1,3 +1,4 @@\n"
        "   if (a\n"
        "       && b\n"
        "+      && c)\n"
        "     foo();\n"
    )
    h = _hunk_from(diff)
    # The only +/- is at body[2], inside unclosed `(`.  No safe backward
    # position (body[1] also unsafe).  Picker returns None.
    assert classify_skip_reason(h) == "paren_depth"


def test_classify_skip_reason_switch_nomansland():
    from patch_hunks import classify_skip_reason
    # Synthetic single-+/- hunk where the only +/- is in switch no-man's-land
    # AND no safe backward fallback exists.
    diff = (
        "diff --git a/x.c b/x.c\n"
        "--- a/x.c\n"
        "+++ b/x.c\n"
        "@@ -1,3 +1,4 @@\n"
        "   switch (x) {\n"
        "+    int local = 0;\n"
        "     case 1: foo(); break;\n"
        "   }\n"
    )
    h = _hunk_from(diff)
    # +/- at body[1]: switch_nomansland (between switch's { and `case 1:`).
    # Backward: body[0] is `switch (x) {` — preceding context for body[0] is
    # None, so unsafe.  Forward: no more +/- lines.  Result: None / skip.
    assert classify_skip_reason(h) == "switch_nomansland"


# ── Check 4: unconditional control-transfer detection ────────────────────────

def test_preceding_is_unconditional_transfer_goto():
    from patch_hunks import _preceding_is_unconditional_transfer
    assert _preceding_is_unconditional_transfer("goto L_RAISE;") is True

def test_preceding_is_unconditional_transfer_return_value():
    from patch_hunks import _preceding_is_unconditional_transfer
    assert _preceding_is_unconditional_transfer("return GF_OK;") is True

def test_preceding_is_unconditional_transfer_return_void():
    from patch_hunks import _preceding_is_unconditional_transfer
    assert _preceding_is_unconditional_transfer("return;") is True

def test_preceding_is_unconditional_transfer_break():
    from patch_hunks import _preceding_is_unconditional_transfer
    assert _preceding_is_unconditional_transfer("break;") is True

def test_preceding_is_unconditional_transfer_continue():
    from patch_hunks import _preceding_is_unconditional_transfer
    assert _preceding_is_unconditional_transfer("continue;") is True

def test_preceding_is_unconditional_transfer_throw():
    from patch_hunks import _preceding_is_unconditional_transfer
    assert _preceding_is_unconditional_transfer("throw Error(kerCorruptedMetadata);") is True

def test_preceding_is_unconditional_transfer_longjmp():
    from patch_hunks import _preceding_is_unconditional_transfer
    assert _preceding_is_unconditional_transfer("longjmp(env, 1);") is True

def test_preceding_is_unconditional_transfer_abort():
    from patch_hunks import _preceding_is_unconditional_transfer
    assert _preceding_is_unconditional_transfer("abort();") is True

def test_preceding_is_unconditional_transfer_exit():
    from patch_hunks import _preceding_is_unconditional_transfer
    assert _preceding_is_unconditional_transfer("exit(1);") is True

def test_preceding_is_unconditional_transfer_builtin_unreachable():
    from patch_hunks import _preceding_is_unconditional_transfer
    assert _preceding_is_unconditional_transfer("__builtin_unreachable();") is True

# Negative cases: lines that end with ; but are NOT unconditional transfers
def test_preceding_is_unconditional_transfer_neg_assignment():
    from patch_hunks import _preceding_is_unconditional_transfer
    assert _preceding_is_unconditional_transfer("foo = bar();") is False

def test_preceding_is_unconditional_transfer_neg_function_call():
    from patch_hunks import _preceding_is_unconditional_transfer
    assert _preceding_is_unconditional_transfer("printf(\"hi\");") is False

def test_preceding_is_unconditional_transfer_neg_returning_function_name():
    """A function call to a function named e.g. `return_value()` should NOT match."""
    from patch_hunks import _preceding_is_unconditional_transfer
    assert _preceding_is_unconditional_transfer("return_value();") is False

def test_preceding_is_unconditional_transfer_strips_trailing_comment():
    from patch_hunks import _preceding_is_unconditional_transfer
    assert _preceding_is_unconditional_transfer("return 0; // exit cleanly") is True

# Regression test for the mruby-2018-11743 / mruby-2022-1427 pattern:
# marker placed AFTER `goto X;` in source is unreachable
def test_is_safe_insertion_position_rejects_after_goto():
    """A position whose preceding context line ends with `goto X;` must
    be rejected — the marker would be unreachable dead code."""
    from patch_hunks import _is_safe_insertion_position
    diff = (
        "diff --git a/x.c b/x.c\n"
        "--- a/x.c\n"
        "+++ b/x.c\n"
        "@@ -1,4 +1,5 @@\n"
        "   if (err) {\n"
        "     goto fail;\n"
        "+    cleanup();\n"
        "   }\n"
    )
    h = _hunk_from(diff)
    # Candidate at body[2] (the `+    cleanup();` line).  Preceding context
    # is `goto fail;`.  Without Check 4 this would pass (ends with `;`).
    # With Check 4 it must REJECT.
    assert _is_safe_insertion_position(h, 2) is False


def test_is_safe_insertion_position_accepts_after_braceless_if_return():
    """Refined Check 4: when preceding `return X;` is the body of a braceless
    `if (cond)`, the transfer is CONDITIONAL — execution flows past it when
    cond is false.  The marker IS reachable.  Regression case from
    imagemagick-2019-13295/13296/13297/13311 model_patch PATCH_0 where the
    picker incorrectly walked backward past a NULL-check early-return,
    producing a looser gate."""
    from patch_hunks import _is_safe_insertion_position
    diff = (
        "diff --git a/x.c b/x.c\n"
        "--- a/x.c\n"
        "+++ b/x.c\n"
        "@@ -1,6 +1,7 @@\n"
        "   img = CloneImage(src);\n"
        "   if (img == NULL)\n"
        "     return NULL;\n"
        "+  if (width == 0)\n"
        "+    return img;\n"
        "   status = SetImageStorageClass(img);\n"
    )
    h = _hunk_from(diff)
    # Candidate at body[3] (`+  if (width == 0)`).  Preceding context is
    # `    return NULL;`.  Check 4 raw-match would reject, but the line
    # BEFORE the return is `  if (img == NULL)` — braceless if.  So the
    # return is CONDITIONAL.  Marker is reachable when img != NULL.
    # Must ACCEPT.
    assert _is_safe_insertion_position(h, 3) is True


def test_is_safe_insertion_position_accepts_after_braceless_if_break():
    """Same refinement applies to break inside braceless for/while/if."""
    from patch_hunks import _is_safe_insertion_position
    diff = (
        "diff --git a/x.c b/x.c\n"
        "--- a/x.c\n"
        "+++ b/x.c\n"
        "@@ -1,6 +1,7 @@\n"
        "   for (i = 0; i < n; i++) {\n"
        "     if (arr[i] == NULL)\n"
        "       break;\n"
        "+    process(arr[i]);\n"
        "   }\n"
    )
    h = _hunk_from(diff)
    # Preceding is `break;`, but the line before is braceless `if (...)`.
    # Conditional transfer — accept.
    assert _is_safe_insertion_position(h, 3) is True


def test_is_safe_insertion_position_rejects_unconditional_return_in_block():
    """Negative case: when the `return` is NOT a braceless-if-body (e.g.,
    inside `{ ... return; }` block), it IS unconditional and must reject."""
    from patch_hunks import _is_safe_insertion_position
    diff = (
        "diff --git a/x.c b/x.c\n"
        "--- a/x.c\n"
        "+++ b/x.c\n"
        "@@ -1,5 +1,6 @@\n"
        "   {\n"
        "     do_stuff();\n"
        "     return NULL;\n"
        "+    cleanup();\n"
        "   }\n"
    )
    h = _hunk_from(diff)
    # Preceding is `return NULL;`.  Line before is `do_stuff();` (NOT a
    # braceless control opener).  Transfer IS unconditional.  Reject.
    assert _is_safe_insertion_position(h, 3) is False


def test_is_safe_insertion_position_rejects_after_added_braceless_if():
    """Regression: when the immediately preceding line is a `+` line that
    is a braceless `if (...)`, the marker would become its body.  This is
    a Cat A bug observed in jq-2023-50246/md4c-2020-26148 v3 regen — the
    preceding-line lookup was skipping `+` lines and only examining
    context (` `) lines, so the braceless opener went undetected."""
    from patch_hunks import _is_safe_insertion_position
    diff = (
        "diff --git a/x.c b/x.c\n"
        "--- a/x.c\n"
        "+++ b/x.c\n"
        "@@ -1,3 +1,5 @@\n"
        " classify(char c) {\n"
        "+  unsigned char uc = (unsigned char)c;\n"
        "+  if (uc <= 0x20)\n"
        "   return WHITESPACE;\n"
    )
    h = _hunk_from(diff)
    # Position 3 is the context line `return WHITESPACE;`.  The marker would
    # be inserted before it, immediately AFTER the `+  if (uc <= 0x20)` line.
    # That makes the marker the braceless body of the if.  Reject.
    assert _is_safe_insertion_position(h, 3) is False


def test_is_safe_insertion_position_accepts_after_added_complete_statement():
    """Positive: the broadened preceding-line check should still accept when
    the immediately preceding `+` line is a complete statement (ends in `;`).
    Don't over-reject — only braceless-control openers should fail Check 1."""
    from patch_hunks import _is_safe_insertion_position
    diff = (
        "diff --git a/x.c b/x.c\n"
        "--- a/x.c\n"
        "+++ b/x.c\n"
        "@@ -1,3 +1,5 @@\n"
        " {\n"
        "+  int x = compute();\n"
        "+  foo(x);\n"
        "   more_code();\n"
    )
    h = _hunk_from(diff)
    # Position 3 is the context line `more_code();`.  Marker inserted before
    # it lands after `foo(x);` — between two complete statements.  Accept.
    assert _is_safe_insertion_position(h, 3) is True
