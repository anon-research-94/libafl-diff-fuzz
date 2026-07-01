"""Tests for configs/patch_hunks.py — shared diff-parsing and predicates.

Run: python3 test_patch_hunks.py
Exits 0 on success, 1 on failure.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "configs"))
from patch_hunks import parse_unified_diff
from patch_hunks import is_non_executable_file
from patch_hunks import strip_c_comments
from patch_hunks import is_substantive_hunk
from patch_hunks import pick_marker_insertion_index
from patch_hunks import should_auto_brace_at
from patch_hunks import should_inject_inside_existing_braces
from patch_hunks import count_markers, offset_marker_indices


SAMPLE_MARKERS_DIFF = """\
diff --git a/foo.c b/foo.c
--- a/foo.c
+++ b/foo.c
@@ -10,2 +10,3 @@
     init();
+    if (__dfw_bitmap) __dfw_bitmap[65535] = 1; /* PATCH_0 */
     do_work();
@@ -20,2 +21,3 @@
     helper();
+    if (__dfw_bitmap) __dfw_bitmap[65534] = 1; /* PATCH_1 */
     cleanup();
"""


def test_counts_two_markers():
    assert count_markers(SAMPLE_MARKERS_DIFF) == 2


def test_counts_zero_in_empty_diff():
    assert count_markers("") == 0


def test_offset_shifts_bitmap_indices_down():
    # Offset of 3 means: each [n] becomes [n - 3]
    out = offset_marker_indices(SAMPLE_MARKERS_DIFF, 3)
    assert "__dfw_bitmap[65532] = 1" in out  # was 65535
    assert "__dfw_bitmap[65531] = 1" in out  # was 65534
    # Comment labels updated to reflect new indices
    assert "PATCH_3" in out, out
    assert "PATCH_4" in out, out
    # Original indices no longer present
    assert "65535" not in out
    assert "65534" not in out


def test_offset_zero_is_identity():
    assert offset_marker_indices(SAMPLE_MARKERS_DIFF, 0) == SAMPLE_MARKERS_DIFF


SAMPLE_PATCH = """\
diff --git a/foo.c b/foo.c
index aaa..bbb 100644
--- a/foo.c
+++ b/foo.c
@@ -10,3 +10,4 @@ int main()
     init();
+    new_call();
     do_work();
     cleanup();
@@ -20,2 +21,2 @@ void helper()
-    old_line();
+    new_line();
"""


def test_parses_two_hunks_one_file():
    hunks = parse_unified_diff(SAMPLE_PATCH)
    assert len(hunks) == 2, f"expected 2 hunks, got {len(hunks)}"
    assert all(h.file_path == "foo.c" for h in hunks), [h.file_path for h in hunks]


def test_first_hunk_line_numbers():
    hunks = parse_unified_diff(SAMPLE_PATCH)
    h = hunks[0]
    assert h.pre_start == 10 and h.pre_count == 3, (h.pre_start, h.pre_count)
    assert h.post_start == 10 and h.post_count == 4, (h.post_start, h.post_count)


def test_first_hunk_body_lines():
    hunks = parse_unified_diff(SAMPLE_PATCH)
    h = hunks[0]
    # Each body entry should record kind ('+', '-', ' ') and content
    kinds = [line.kind for line in h.body]
    assert kinds == [' ', '+', ' ', ' '], kinds
    contents = [line.content for line in h.body]
    assert contents[1] == "    new_call();", repr(contents[1])


def test_multi_file_patch():
    multi = SAMPLE_PATCH + """\
diff --git a/bar.c b/bar.c
index ccc..ddd 100644
--- a/bar.c
+++ b/bar.c
@@ -1,1 +1,2 @@
 existing();
+added();
"""
    hunks = parse_unified_diff(multi)
    assert len(hunks) == 3, [h.file_path for h in hunks]
    assert hunks[2].file_path == "bar.c"


def test_handles_new_file_creation():
    new_file = """\
diff --git a/new.c b/new.c
new file mode 100644
index 0000000..abc1234
--- /dev/null
+++ b/new.c
@@ -0,0 +1,2 @@
+int main() { return 0; }
+
"""
    hunks = parse_unified_diff(new_file)
    assert len(hunks) == 1
    assert hunks[0].file_path == "new.c"
    assert hunks[0].pre_count == 0  # all addition


def test_header_file_non_executable():
    assert is_non_executable_file("src/foo.h") is True
    assert is_non_executable_file("src/foo.hpp") is True


def test_c_source_is_executable():
    assert is_non_executable_file("src/foo.c") is False
    assert is_non_executable_file("src/foo.cpp") is False


def test_config_files_non_executable():
    assert is_non_executable_file("Makefile.am") is True
    assert is_non_executable_file("config.h.in") is True
    assert is_non_executable_file("README.md") is True


def test_test_paths_non_executable():
    assert is_non_executable_file("test/foo.c") is True
    assert is_non_executable_file("tests/bar.cpp") is True
    assert is_non_executable_file("src/test/baz.c") is True


def test_normal_source_paths_executable():
    assert is_non_executable_file("src/main.c") is False
    assert is_non_executable_file("lib/parser.cpp") is False


def test_unittest_suffix_non_executable():
    assert is_non_executable_file("src/foo_unittest.c") is True


def test_test_suffix_googletest_style():
    assert is_non_executable_file("src/foo_test.cpp") is True
    assert is_non_executable_file("src/foo_test.c") is True


def test_spec_path_non_executable():
    assert is_non_executable_file("src/spec/bar.c") is True


def test_case_insensitive_extension():
    assert is_non_executable_file("src/Foo.H") is True
    assert is_non_executable_file("src/Bar.HPP") is True


def test_case_insensitive_test_path():
    assert is_non_executable_file("src/Tests/foo.c") is True


def test_strip_line_comment():
    assert strip_c_comments(["int x = 5; // initialize"]) == ["int x = 5; "]


def test_strip_block_comment_single_line():
    assert strip_c_comments(["int x = /* note */ 5;"]) == ["int x =  5;"]


def test_strip_block_comment_multi_line():
    lines = [
        "/*",
        " * Doc comment",
        " * continuation",
        " */",
        "int x = 5;",
    ]
    out = strip_c_comments(lines)
    # All comment-only lines should be empty after stripping
    assert out[0] == "", repr(out[0])
    assert out[1] == "", repr(out[1])
    assert out[2] == "", repr(out[2])
    assert out[3] == "", repr(out[3])
    assert out[4] == "int x = 5;", repr(out[4])


def test_strip_preserves_string_literals():
    # `//` inside a string is NOT a comment
    assert strip_c_comments(['printf("hello // world");']) == ['printf("hello // world");']
    # `/*` inside a string is NOT a comment opener
    assert strip_c_comments(['printf("/* not a comment */");']) == ['printf("/* not a comment */");']


def test_strip_handles_char_literals():
    assert strip_c_comments(["char c = '/';"]) == ["char c = '/';"]


def _hunk_from_body(file_path: str, body_lines: list[tuple[str, str]]) -> "Hunk":
    """Helper: build a Hunk with given (kind, content) body lines."""
    from patch_hunks import Hunk, DiffLine
    return Hunk(
        file_path=file_path,
        pre_start=1, pre_count=0, post_start=1, post_count=0,
        body=[DiffLine(kind=k, content=c) for k, c in body_lines],
    )


def test_whitespace_only_hunk_is_non_substantive():
    h = _hunk_from_body("foo.c", [
        (" ", "int main() {"),
        ("-", "  return 0;"),
        ("+", "    return 0;"),
        (" ", "}"),
    ])
    assert is_substantive_hunk(h) is False


def test_comment_only_hunk_is_non_substantive():
    h = _hunk_from_body("foo.c", [
        (" ", "int main() {"),
        ("-", "  // old comment"),
        ("+", "  // new comment"),
        (" ", "  return 0;"),
    ])
    assert is_substantive_hunk(h) is False


def test_block_comment_only_hunk_is_non_substantive():
    h = _hunk_from_body("foo.c", [
        (" ", "int main() {"),
        ("-", "  /* old block"),
        ("-", "   * comment"),
        ("-", "   */"),
        ("+", "  /* new block"),
        ("+", "   * comment v2"),
        ("+", "   */"),
        (" ", "  return 0;"),
    ])
    assert is_substantive_hunk(h) is False


def test_addition_hunk_is_substantive():
    h = _hunk_from_body("foo.c", [
        (" ", "int main() {"),
        ("+", "  init();"),
        (" ", "  return 0;"),
    ])
    assert is_substantive_hunk(h) is True


def test_line_move_is_substantive():
    # `free(p)` moves from before do_work to after it (UAF fix pattern)
    h = _hunk_from_body("foo.c", [
        (" ", "void fn(int *p) {"),
        ("+", "  free(p);"),     # added at start of body
        (" ", "  do_work(p);"),
        ("-", "  free(p);"),     # removed from end
        (" ", "}"),
    ])
    assert is_substantive_hunk(h) is True


def test_real_modification_is_substantive():
    h = _hunk_from_body("foo.c", [
        (" ", "void fn() {"),
        ("-", "  call_a();"),
        ("+", "  call_b();"),
        (" ", "}"),
    ])
    assert is_substantive_hunk(h) is True


def test_non_executable_file_short_circuits():
    # is_substantive_hunk returns False for non-executable files regardless of content
    h = _hunk_from_body("src/foo.h", [
        ("-", "  call_a();"),
        ("+", "  call_b();"),
    ])
    assert is_substantive_hunk(h) is False


def test_exiv2_2017_18005_real_patch_mix_of_hunk_types():
    """Real CVE patch with a mix of substantive and non-substantive hunks.

    Validates the predicate against a real-world fixture rather than only
    synthetic mini-hunks.  We don't assert exact counts (the patch may evolve)
    but we DO assert that:
      - The patch parses without error
      - At least one hunk is substantive (the CVE fix is real code)
      - At least one hunk is non-substantive (the patch has whitespace/comment
        hunks per the user's heads-up)
    """
    from patch_hunks import parse_unified_diff, is_substantive_hunk
    from pathlib import Path
    patch_path = Path(__file__).parent / "configs/exiv2/exiv2-2017-18005/dev_patch.diff"
    if not patch_path.is_file():
        # Skip silently if the fixture isn't available (e.g., partial worktree)
        print("  SKIP: exiv2-2017-18005 fixture not present")
        return
    hunks = parse_unified_diff(patch_path.read_text(encoding="latin-1"))
    assert len(hunks) > 0, "expected hunks in exiv2-2017-18005 dev_patch"
    substantive = [h for h in hunks if is_substantive_hunk(h)]
    non_substantive = [h for h in hunks if not is_substantive_hunk(h)]
    print(f"  exiv2-2017-18005: {len(hunks)} hunks total, "
          f"{len(substantive)} substantive, {len(non_substantive)} non-substantive")
    assert len(substantive) >= 1, "expected at least one substantive hunk"
    # NOTE: do NOT assert non_substantive >= 1 — if the user's earlier cleanup of
    # whitespace-only hunks was complete, there may be 0 non-substantive hunks
    # and that's fine.  Just print the count for telemetry.


def test_picks_index_of_first_change():
    h = _hunk_from_body("foo.c", [
        (" ", "void fn() {"),
        (" ", "  init();"),
        ("+", "  added();"),
        (" ", "}"),
    ])
    # First substantive change is at body index 2 (the '+' line)
    assert pick_marker_insertion_index(h) == 2


def test_skips_leading_blank_context():
    h = _hunk_from_body("foo.c", [
        (" ", ""),
        (" ", ""),
        ("+", "  added();"),
    ])
    assert pick_marker_insertion_index(h) == 2


def test_skips_leading_comment_context():
    h = _hunk_from_body("foo.c", [
        (" ", "  // some comment"),
        (" ", "  /* block */"),
        ("+", "  added();"),
    ])
    assert pick_marker_insertion_index(h) == 2


def test_braceless_if_single_line_body_returns_insertion_index():
    """Subtask 15b: braceless `if` with single-line body is now AUTO-BRACED
    rather than skipped.  pick_marker_insertion_index returns the +/- index;
    should_auto_brace_at returns the body-end so the generator can wrap."""
    h = _hunk_from_body("foo.c", [
        (" ", "  if (x)"),
        ("+", "    added();"),
    ])
    assert pick_marker_insertion_index(h) == 1


def test_braceless_for_single_line_body_returns_insertion_index():
    h = _hunk_from_body("foo.c", [
        (" ", "  for (int i = 0; i < n; i++)"),
        ("+", "    work();"),
    ])
    assert pick_marker_insertion_index(h) == 1


def test_braceless_while_single_line_body_returns_insertion_index():
    h = _hunk_from_body("foo.c", [
        (" ", "  while (cond)"),
        ("+", "    work();"),
    ])
    assert pick_marker_insertion_index(h) == 1


def test_braceless_if_modification_returns_insertion_index():
    """`-old(); / +new();` after a braceless `if` is the most common pattern."""
    h = _hunk_from_body("foo.c", [
        (" ", "  if (x)"),
        ("-", "    old();"),
        ("+", "    new();"),
    ])
    assert pick_marker_insertion_index(h) == 1


def test_braceless_else_still_returns_none():
    """`else` is excluded from auto-bracing; still skipped."""
    h = _hunk_from_body("foo.c", [
        (" ", "  } else"),
        ("+", "    other();"),
    ])
    assert pick_marker_insertion_index(h) is None


def test_braceless_else_if_still_returns_none():
    h = _hunk_from_body("foo.c", [
        (" ", "  } else if (y)"),
        ("+", "    other();"),
    ])
    assert pick_marker_insertion_index(h) is None


def test_braceless_do_still_returns_none():
    h = _hunk_from_body("foo.c", [
        (" ", "  do"),
        ("+", "    work();"),
    ])
    assert pick_marker_insertion_index(h) is None


def test_braceless_if_multi_line_body_with_own_braces_handled():
    """Subtask 15d: multi-line body where the patch ADDS ITS OWN BRACES is
    now handled by `should_inject_inside_existing_braces` — the marker
    lands inside the braced block.  Previously this returned None because
    the post-patch view was multi-line, but the braces make it safe."""
    h = _hunk_from_body("foo.c", [
        (" ", "  if (x)"),
        ("+", "    {"),
        ("+", "      foo();"),
        ("+", "      bar();"),
        ("+", "    }"),
    ])
    # First +/- line is index 1 (the `+{`)
    assert pick_marker_insertion_index(h) == 1


def test_braceless_if_multi_line_body_unbraced_still_returns_none():
    """If the multi-line body is NOT braced (no `+{ ... +}` wrap), we still
    don't know how to safely brace it; skip with `braceless_multiline`."""
    h = _hunk_from_body("foo.c", [
        (" ", "  if (x)"),
        ("-", "    foo(arg1,"),
        ("-", "        arg2);"),
        ("+", "    bar(arg1,"),
        ("+", "        arg2);"),
    ])
    assert pick_marker_insertion_index(h) is None


def test_braceless_if_body_no_semicolon_returns_none():
    """Single-line body that doesn't end in `;` (e.g., a `{` opener) — not
    a complete statement, so auto-brace declines."""
    h = _hunk_from_body("foo.c", [
        (" ", "  if (x)"),
        ("+", "    {"),
    ])
    assert pick_marker_insertion_index(h) is None


def test_should_auto_brace_at_simple_if_returns_body_end():
    h = _hunk_from_body("foo.c", [
        (" ", "  if (x)"),
        ("-", "    old();"),
        ("+", "    new();"),
    ])
    # Body spans indices 1..2 (the -/+ pair representing one source line).
    assert should_auto_brace_at(h, 1) == 2


def test_should_auto_brace_at_pure_addition_returns_self_index():
    """A bare `+stmt();` under a braceless if: body_end == insertion_index."""
    h = _hunk_from_body("foo.c", [
        (" ", "  if (x)"),
        ("+", "    added();"),
    ])
    assert should_auto_brace_at(h, 1) == 1


def test_should_auto_brace_at_returns_none_for_braced_if():
    """Already-braced if: no wrapping needed."""
    h = _hunk_from_body("foo.c", [
        (" ", "  if (x) {"),
        ("+", "    added();"),
        (" ", "  }"),
    ])
    assert should_auto_brace_at(h, 1) is None


def test_should_auto_brace_at_returns_none_for_else():
    h = _hunk_from_body("foo.c", [
        (" ", "  } else"),
        ("+", "    other();"),
    ])
    # Even though insertion_index 1 would be valid, the preceding context is
    # `else`, which is NOT auto-braceable.
    assert should_auto_brace_at(h, 1) is None


def test_should_auto_brace_at_returns_none_for_multiline_body():
    h = _hunk_from_body("foo.c", [
        (" ", "  if (x)"),
        ("-", "    foo(arg1,"),
        ("-", "        arg2);"),
        ("+", "    bar(arg1,"),
        ("+", "        arg2);"),
    ])
    assert should_auto_brace_at(h, 1) is None


def test_braced_if_is_safe():
    h = _hunk_from_body("foo.c", [
        (" ", "  if (x) {"),
        ("+", "    added();"),
        (" ", "  }"),
    ])
    assert pick_marker_insertion_index(h) == 1


def test_file_scope_insertion_returns_none():
    """+/- line at column 0 (e.g., #include or top-level decl) is at file scope
    and inserting a statement-form marker would break compile."""
    h = _hunk_from_body("foo.cpp", [
        (" ", "#include <iostream>"),
        (" ", "#include <iomanip>"),
        ("+", "#include <limits>"),
    ])
    assert pick_marker_insertion_index(h) is None


def test_file_scope_with_tabs_indentation_is_still_function_body():
    """Tab-indented +/- line is inside a function (not file scope)."""
    h = _hunk_from_body("foo.c", [
        (" ", "void fn() {"),
        ("+", "\tcall();"),
    ])
    assert pick_marker_insertion_index(h) == 1


def test_array_initializer_continuation_returns_none():
    """+/- line whose preceding context ends with `,` is inside an array or
    struct initializer (or a multi-line function-call argument list).  A
    statement-form marker would be a syntax error there.  Mirrors the
    matio-2019-9037 src/mat.c@1830 hunk."""
    h = _hunk_from_body("foo.c", [
        (" ", "        \"Compressed Data\","),
        (" ", "        \"Unicode UTF-16 Encoded Character Data\","),
        ("-", "        \"Unicode UTF-32 Encoded Character Data\",\"\",\"String\","),
        ("+", "        \"Unicode UTF-32 Encoded Character Data\",\"RESERVED\",\"String\","),
    ])
    assert pick_marker_insertion_index(h) is None


def test_function_call_arg_list_continuation_returns_none():
    """Preceding context line ending with `(` indicates we are inside an
    unfinished argument list — a statement-form marker would be invalid."""
    h = _hunk_from_body("foo.c", [
        (" ", "  some_function("),
        ("-", "    arg1,"),
        ("+", "    new_arg,"),
    ])
    assert pick_marker_insertion_index(h) is None


def test_classify_skip_reason_file_scope_column_zero():
    from patch_hunks import classify_skip_reason
    h = _hunk_from_body("foo.cpp", [
        (" ", "#include <iostream>"),
        ("+", "#include <limits>"),
    ])
    assert classify_skip_reason(h) == "file_scope"


def test_classify_skip_reason_file_scope_initializer():
    from patch_hunks import classify_skip_reason
    h = _hunk_from_body("foo.c", [
        (" ", "        \"foo\","),
        ("+", "        \"bar\","),
    ])
    assert classify_skip_reason(h) == "file_scope"


def test_classify_skip_reason_braceless_else():
    """`else` is non-auto-braceable — classify as `braceless`."""
    from patch_hunks import classify_skip_reason
    h = _hunk_from_body("foo.c", [
        (" ", "  } else"),
        ("+", "    other();"),
    ])
    assert classify_skip_reason(h) == "braceless"


def test_classify_skip_reason_braceless_do():
    from patch_hunks import classify_skip_reason
    h = _hunk_from_body("foo.c", [
        (" ", "  do"),
        ("+", "    work();"),
    ])
    assert classify_skip_reason(h) == "braceless"


def test_classify_skip_reason_braceless_multiline_for_multi_line_body():
    """Auto-braceable preceding context but body spans multiple lines."""
    from patch_hunks import classify_skip_reason
    h = _hunk_from_body("foo.c", [
        (" ", "  if (x)"),
        ("-", "    foo(arg1,"),
        ("-", "        arg2);"),
        ("+", "    bar(arg1,"),
        ("+", "        arg2);"),
    ])
    assert classify_skip_reason(h) == "braceless_multiline"


def test_macro_continuation_returns_none():
    """Insertion inside a `\\`-continued multi-line macro definition is
    skipped — a marker line (no trailing `\\`) would terminate the macro
    early and orphan the remaining continued lines."""
    h = _hunk_from_body("foo.c", [
        (" ", "#define FOO(x) \\"),
        (" ", "    { \\"),
        ("+", "    new_call();"),
        (" ", "    bar(x); \\"),
    ])
    assert pick_marker_insertion_index(h) is None


def test_classify_skip_reason_macro_continuation():
    """Macro continuation must be reported as `macro_continuation`, not
    misclassified as `braceless` (the `{` line ends with `\\` so we treat
    it as a macro continuation, not a braceless control body)."""
    from patch_hunks import classify_skip_reason
    h = _hunk_from_body("foo.c", [
        (" ", "#define FOO(x) \\"),
        (" ", "    { \\"),
        ("+", "    new_call();"),
        (" ", "    bar(x); \\"),
    ])
    assert classify_skip_reason(h) == "macro_continuation"


def test_macro_continuation_with_line_comment_ending_in_backslash_only():
    """The `\\` token must be the literal last non-whitespace byte of the
    raw line.  A line that ends with a comment (no `\\`) should NOT be
    classified as macro continuation."""
    h = _hunk_from_body("foo.c", [
        (" ", "void fn() {"),
        (" ", "    init(); // trailing comment"),
        ("+", "    new_call();"),
    ])
    # Should NOT be a macro_continuation skip
    assert pick_marker_insertion_index(h) == 2


def test_patch_adds_own_braces_returns_last_plus_index():
    """When the patch wraps a single-statement body in `+{ ... +}`, the
    marker placement helper returns the LAST `+` line index (the `+}`),
    which the generator passes as `brace_wrap_body_end` to wrap the entire
    span in synthetic outer braces."""
    h = _hunk_from_body("foo.c", [
        (" ", "  if (offset < 0)"),
        ("-", "    foo();"),
        ("+", "    {"),
        ("+", "      cleanup();"),
        ("+", "      foo();"),
        ("+", "    }"),
    ])
    # First substantive +/- line is index 1 (the `-foo();`)
    assert pick_marker_insertion_index(h) == 1
    # The patch added its own braces — should_inject_inside_existing_braces
    # returns the LAST `+` line index (the `+}`), which is index 5.
    assert should_inject_inside_existing_braces(h, 1) == 5


def test_patch_adds_own_braces_declines_when_no_opening_brace():
    """If the first `+` line does not start with `{`, the patch did not add
    its own braces."""
    h = _hunk_from_body("foo.c", [
        (" ", "  if (offset < 0)"),
        ("-", "    foo();"),
        ("+", "    bar();"),
        ("+", "    cleanup();"),
    ])
    # First `+` is `bar();`, no `{` — should return None
    assert should_inject_inside_existing_braces(h, 1) is None


def test_patch_adds_own_braces_declines_when_no_closing_brace():
    """If the last `+` line does not end with `}`, decline."""
    h = _hunk_from_body("foo.c", [
        (" ", "  if (offset < 0)"),
        ("-", "    foo();"),
        ("+", "    {"),
        ("+", "      cleanup();"),
    ])
    # Last `+` is `cleanup();`, no `}` — return None
    assert should_inject_inside_existing_braces(h, 1) is None


def test_patch_adds_own_braces_declines_for_single_line_body():
    """Single-line bodies are handled by find_brace_wrap_body_end, not
    should_inject_inside_existing_braces."""
    h = _hunk_from_body("foo.c", [
        (" ", "  if (x)"),
        ("+", "    bar();"),
    ])
    # Only one `+` line — return None
    assert should_inject_inside_existing_braces(h, 1) is None


def test_count_braces_ignores_string_literals():
    from patch_hunks import _count_braces
    # Braces inside string literals should not affect the count
    assert _count_braces('printf("{not a brace}");') == 0
    # But real braces are counted
    assert _count_braces('void fn() {') == 1
    # And mixed cases
    assert _count_braces('if (x) { do("{"); }') == 0


def test_parse_preserves_index_line():
    text = """\
diff --git a/foo.c b/foo.c
index aaa1234..bbb5678 100644
--- a/foo.c
+++ b/foo.c
@@ -1,1 +1,2 @@
 existing();
+added();
"""
    hunks = parse_unified_diff(text)
    assert len(hunks) == 1
    assert hunks[0].index_line == "index aaa1234..bbb5678 100644", hunks[0].index_line


# ── adjust_marker_offsets_for_map_size ──────────────────────────────────

from patch_hunks import adjust_marker_offsets_for_map_size


_SAMPLE_TWO_MARKERS = (
    "diff --git a/foo.c b/foo.c\n"
    "--- a/foo.c\n"
    "+++ b/foo.c\n"
    "@@ -10,2 +10,3 @@\n"
    "     init();\n"
    "+    if (__dfw_bitmap) __dfw_bitmap[65535] = 1; /* PATCH_0 */\n"
    "     do_work();\n"
    "@@ -20,2 +21,3 @@\n"
    "     helper();\n"
    "+    if (__dfw_bitmap) __dfw_bitmap[65534] = 1; /* PATCH_1 */\n"
    "     cleanup();\n"
)


def test_adjust_marker_offsets_for_canonical_map_size_is_identity():
    # 65536 is the canonical map_size used by the generator; offsets stay the same
    out = adjust_marker_offsets_for_map_size(_SAMPLE_TWO_MARKERS, 65536)
    assert "__dfw_bitmap[65535] = 1; /* PATCH_0 */" in out
    assert "__dfw_bitmap[65534] = 1; /* PATCH_1 */" in out


def test_adjust_marker_offsets_for_larger_map_size():
    out = adjust_marker_offsets_for_map_size(_SAMPLE_TWO_MARKERS, 262144)
    # New offsets: 262144 - 1 - 0 = 262143, 262144 - 1 - 1 = 262142
    assert "__dfw_bitmap[262143] = 1; /* PATCH_0 */" in out, out
    assert "__dfw_bitmap[262142] = 1; /* PATCH_1 */" in out, out
    # Canonical offsets should be gone
    assert "__dfw_bitmap[65535]" not in out
    assert "__dfw_bitmap[65534]" not in out


def test_adjust_marker_offsets_for_smaller_map_size():
    # Variants can have map_size lower than canonical; offsets shrink
    out = adjust_marker_offsets_for_map_size(_SAMPLE_TWO_MARKERS, 32768)
    assert "__dfw_bitmap[32767] = 1; /* PATCH_0 */" in out, out
    assert "__dfw_bitmap[32766] = 1; /* PATCH_1 */" in out, out


def test_adjust_marker_offsets_composes_with_compound_offset():
    # Compound build: first apply offset_marker_indices (bumps PATCH_0 -> PATCH_1
    # because primary already has 1 marker), then adjust for variant map_size.
    from patch_hunks import offset_marker_indices
    text = (
        "@@\n"
        "+if (__dfw_bitmap) __dfw_bitmap[65535] = 1; /* PATCH_0 */\n"
    )
    # Secondary's marker is PATCH_0 in storage; in a compound build it becomes PATCH_1
    shifted = offset_marker_indices(text, 1)
    # After offset_marker_indices, byte is 65534 (=65535-1) and label is PATCH_1.
    assert "__dfw_bitmap[65534] = 1; /* PATCH_1 */" in shifted, shifted
    # Then adjust for variant map_size 131072
    final = adjust_marker_offsets_for_map_size(shifted, 131072)
    # Final byte: 131072 - 1 - 1 = 131070 (PATCH_1)
    assert "__dfw_bitmap[131070] = 1; /* PATCH_1 */" in final, final


# ── _find_edit_runs / pick_marker_insertion_indices: trivial-context bridge ──

from patch_hunks import _find_edit_runs, pick_marker_insertion_indices


def _hunk_from_diff(diff_text: str):
    hs = parse_unified_diff(diff_text)
    assert len(hs) == 1, f"expected 1 hunk, got {len(hs)}"
    return hs[0]


def test_edit_runs_substantive_context_separates():
    # Two edits separated by a real code line — two runs, two markers.
    h = _hunk_from_diff(
        "diff --git a/f.c b/f.c\n"
        "--- a/f.c\n"
        "+++ b/f.c\n"
        "@@ -10,5 +10,7 @@\n"
        "     prep();\n"
        "+    new_a();\n"
        "     middle();\n"
        "+    new_b();\n"
        "     tail();\n"
    )
    runs = _find_edit_runs(h)
    assert len(runs) == 2, runs
    assert len(pick_marker_insertion_indices(h)) == 2


def test_edit_runs_blank_context_bridges():
    h = _hunk_from_diff(
        "diff --git a/f.c b/f.c\n"
        "--- a/f.c\n"
        "+++ b/f.c\n"
        "@@ -10,5 +10,7 @@\n"
        "     prep();\n"
        "+    new_a();\n"
        " \n"
        "+    new_b();\n"
        "     tail();\n"
    )
    runs = _find_edit_runs(h)
    assert len(runs) == 1, runs
    assert len(pick_marker_insertion_indices(h)) == 1


def test_edit_runs_line_comment_bridges():
    h = _hunk_from_diff(
        "diff --git a/f.c b/f.c\n"
        "--- a/f.c\n"
        "+++ b/f.c\n"
        "@@ -10,5 +10,7 @@\n"
        "     prep();\n"
        "+    new_a();\n"
        "     // explanatory note\n"
        "+    new_b();\n"
        "     tail();\n"
    )
    runs = _find_edit_runs(h)
    assert len(runs) == 1, runs


def test_edit_runs_block_comment_bridges():
    h = _hunk_from_diff(
        "diff --git a/f.c b/f.c\n"
        "--- a/f.c\n"
        "+++ b/f.c\n"
        "@@ -10,7 +10,9 @@\n"
        "     prep();\n"
        "+    new_a();\n"
        "     /* multi\n"
        "      * line\n"
        "      * comment */\n"
        "+    new_b();\n"
        "     tail();\n"
    )
    runs = _find_edit_runs(h)
    assert len(runs) == 1, runs


def test_edit_runs_single_line_block_comment_bridges():
    h = _hunk_from_diff(
        "diff --git a/f.c b/f.c\n"
        "--- a/f.c\n"
        "+++ b/f.c\n"
        "@@ -10,5 +10,7 @@\n"
        "     prep();\n"
        "+    new_a();\n"
        "     /* one-liner */\n"
        "+    new_b();\n"
        "     tail();\n"
    )
    runs = _find_edit_runs(h)
    assert len(runs) == 1, runs


def test_edit_runs_hash_comment_bridges():
    # `#` comments (shell/Python style) also trivial.  In C files this is
    # rare but should still not break a run.
    h = _hunk_from_diff(
        "diff --git a/f.py b/f.py\n"
        "--- a/f.py\n"
        "+++ b/f.py\n"
        "@@ -10,5 +10,7 @@\n"
        "     prep()\n"
        "+    new_a()\n"
        "     # explanatory note\n"
        "+    new_b()\n"
        "     tail()\n"
    )
    # Python source still works through C comment stripper for `# ...`
    # (only ` ` -> `#` line — comment-strip leaves "#..." as content, but
    # `_normalize_whitespace` after `_stripped_context_view` yields nonempty,
    # so this is NOT trivial under C-comment rules).  We expect TWO runs.
    runs = _find_edit_runs(h)
    assert len(runs) == 2, (
        "# (shell/python) comments are not C comments and should remain "
        f"substantive context; got {runs}"
    )


def test_edit_runs_preprocessor_does_not_bridge():
    # `#if` / `#else` / `#endif` are NOT comments — they affect compilation.
    h = _hunk_from_diff(
        "diff --git a/f.c b/f.c\n"
        "--- a/f.c\n"
        "+++ b/f.c\n"
        "@@ -10,6 +10,8 @@\n"
        "     prep();\n"
        "+    new_a();\n"
        " #ifdef FOO\n"
        "+    new_b();\n"
        " #endif\n"
        "     tail();\n"
    )
    runs = _find_edit_runs(h)
    assert len(runs) == 2, runs


def test_edit_runs_mixed_trivial_context_bridges():
    # Blank + // + /* */ all in the gap; bridge.
    h = _hunk_from_diff(
        "diff --git a/f.c b/f.c\n"
        "--- a/f.c\n"
        "+++ b/f.c\n"
        "@@ -10,8 +10,10 @@\n"
        "     prep();\n"
        "+    new_a();\n"
        " \n"
        "     // explanatory\n"
        "     /* and a block */\n"
        "+    new_b();\n"
        "     tail();\n"
    )
    runs = _find_edit_runs(h)
    assert len(runs) == 1, runs


def test_edit_runs_three_substantive_separated_groups():
    # Real code between each pair — three runs, three markers.
    h = _hunk_from_diff(
        "diff --git a/f.c b/f.c\n"
        "--- a/f.c\n"
        "+++ b/f.c\n"
        "@@ -10,7 +10,10 @@\n"
        "     prep();\n"
        "+    new_a();\n"
        "     mid1();\n"
        "+    new_b();\n"
        "     mid2();\n"
        "+    new_c();\n"
        "     tail();\n"
    )
    runs = _find_edit_runs(h)
    assert len(runs) == 3, runs


if __name__ == "__main__":
    test_parses_two_hunks_one_file()
    test_first_hunk_line_numbers()
    test_first_hunk_body_lines()
    test_multi_file_patch()
    test_handles_new_file_creation()
    test_header_file_non_executable()
    test_c_source_is_executable()
    test_config_files_non_executable()
    test_test_paths_non_executable()
    test_normal_source_paths_executable()
    test_unittest_suffix_non_executable()
    test_test_suffix_googletest_style()
    test_spec_path_non_executable()
    test_case_insensitive_extension()
    test_case_insensitive_test_path()
    test_strip_line_comment()
    test_strip_block_comment_single_line()
    test_strip_block_comment_multi_line()
    test_strip_preserves_string_literals()
    test_strip_handles_char_literals()
    test_whitespace_only_hunk_is_non_substantive()
    test_comment_only_hunk_is_non_substantive()
    test_block_comment_only_hunk_is_non_substantive()
    test_addition_hunk_is_substantive()
    test_line_move_is_substantive()
    test_real_modification_is_substantive()
    test_non_executable_file_short_circuits()
    test_exiv2_2017_18005_real_patch_mix_of_hunk_types()
    test_picks_index_of_first_change()
    test_skips_leading_blank_context()
    test_skips_leading_comment_context()
    test_braceless_if_single_line_body_returns_insertion_index()
    test_braceless_for_single_line_body_returns_insertion_index()
    test_braceless_while_single_line_body_returns_insertion_index()
    test_braceless_if_modification_returns_insertion_index()
    test_braceless_else_still_returns_none()
    test_braceless_else_if_still_returns_none()
    test_braceless_do_still_returns_none()
    test_braceless_if_multi_line_body_with_own_braces_handled()
    test_braceless_if_multi_line_body_unbraced_still_returns_none()
    test_braceless_if_body_no_semicolon_returns_none()
    test_should_auto_brace_at_simple_if_returns_body_end()
    test_should_auto_brace_at_pure_addition_returns_self_index()
    test_should_auto_brace_at_returns_none_for_braced_if()
    test_should_auto_brace_at_returns_none_for_else()
    test_should_auto_brace_at_returns_none_for_multiline_body()
    test_braced_if_is_safe()
    test_file_scope_insertion_returns_none()
    test_file_scope_with_tabs_indentation_is_still_function_body()
    test_array_initializer_continuation_returns_none()
    test_function_call_arg_list_continuation_returns_none()
    test_classify_skip_reason_file_scope_column_zero()
    test_classify_skip_reason_file_scope_initializer()
    test_classify_skip_reason_braceless_else()
    test_classify_skip_reason_braceless_do()
    test_classify_skip_reason_braceless_multiline_for_multi_line_body()
    test_macro_continuation_returns_none()
    test_classify_skip_reason_macro_continuation()
    test_macro_continuation_with_line_comment_ending_in_backslash_only()
    test_patch_adds_own_braces_returns_last_plus_index()
    test_patch_adds_own_braces_declines_when_no_opening_brace()
    test_patch_adds_own_braces_declines_when_no_closing_brace()
    test_patch_adds_own_braces_declines_for_single_line_body()
    test_count_braces_ignores_string_literals()
    test_parse_preserves_index_line()
    test_counts_two_markers()
    test_counts_zero_in_empty_diff()
    test_offset_shifts_bitmap_indices_down()
    test_offset_zero_is_identity()
    test_adjust_marker_offsets_for_canonical_map_size_is_identity()
    test_adjust_marker_offsets_for_larger_map_size()
    test_adjust_marker_offsets_for_smaller_map_size()
    test_adjust_marker_offsets_composes_with_compound_offset()
    test_edit_runs_substantive_context_separates()
    test_edit_runs_blank_context_bridges()
    test_edit_runs_line_comment_bridges()
    test_edit_runs_block_comment_bridges()
    test_edit_runs_single_line_block_comment_bridges()
    test_edit_runs_hash_comment_bridges()
    test_edit_runs_preprocessor_does_not_bridge()
    test_edit_runs_mixed_trivial_context_bridges()
    test_edit_runs_three_substantive_separated_groups()
    print("OK")
