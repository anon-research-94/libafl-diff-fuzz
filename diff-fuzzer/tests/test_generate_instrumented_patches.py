"""End-to-end tests for configs/generate_instrumented_patches.py.

Run: python3 test_generate_instrumented_patches.py
Exits 0 on success, 1 on failure.
"""
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "configs"))
from generate_instrumented_patches import generate_for_patch


SIMPLE_PATCH = """\
diff --git a/foo.c b/foo.c
index aaa..bbb 100644
--- a/foo.c
+++ b/foo.c
@@ -10,3 +10,4 @@ int main()
     init();
+    new_call();
     do_work();
     cleanup();
"""


def write(td: Path, name: str, content: str) -> Path:
    p = td / name
    p.write_text(content, encoding="utf-8")
    return p


def test_emits_instr_and_markers_files():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        canonical = write(td, "dev_patch.diff", SIMPLE_PATCH)
        result = generate_for_patch(canonical, map_size=65536)
        assert (td / "dev_patch.instr.diff").exists()
        assert (td / "dev_patch.markers.diff").exists()
        assert result.marker_count == 1
        assert result.skipped_braceless == 0


def test_instr_diff_contains_marker_line():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        canonical = write(td, "dev_patch.diff", SIMPLE_PATCH)
        generate_for_patch(canonical, map_size=65536)
        instr = (td / "dev_patch.instr.diff").read_text(encoding="utf-8")
        assert "__dfw_bitmap[65535] = 1; /* PATCH_0 */" in instr, instr
        # And it should still contain the original patch's added line
        assert "new_call();" in instr


def test_markers_diff_has_only_marker_lines():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        canonical = write(td, "dev_patch.diff", SIMPLE_PATCH)
        generate_for_patch(canonical, map_size=65536)
        markers = (td / "dev_patch.markers.diff").read_text(encoding="utf-8")
        assert "__dfw_bitmap[65535] = 1; /* PATCH_0 */" in markers, markers
        # markers.diff must NOT contain the original patch's added line
        assert "new_call();" not in markers, markers


COMMENT_ONLY_PATCH = """\
diff --git a/foo.c b/foo.c
--- a/foo.c
+++ b/foo.c
@@ -1,2 +1,2 @@
-// old comment
+// new comment
 int main() { return 0; }
"""


def test_comment_only_hunk_skipped():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        canonical = write(td, "dev_patch.diff", COMMENT_ONLY_PATCH)
        result = generate_for_patch(canonical, map_size=65536)
        assert result.marker_count == 0
        markers = (td / "dev_patch.markers.diff").read_text(encoding="utf-8")
        assert "__dfw_bitmap" not in markers, markers


BRACELESS_PATCH = """\
diff --git a/foo.c b/foo.c
--- a/foo.c
+++ b/foo.c
@@ -1,3 +1,3 @@
 if (x)
-    call_a();
+    call_b();
 int y = 0;
"""


def test_braceless_single_line_body_auto_braced():
    """Subtask 15b: braceless `if` + single-line body modification is now
    auto-braced rather than skipped.  The generator wraps the body in
    `{ ... }` and inserts the marker inside the new block."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        canonical = write(td, "dev_patch.diff", BRACELESS_PATCH)
        result = generate_for_patch(canonical, map_size=65536)
        assert result.marker_count == 1, result
        assert result.auto_braced == 1, result
        assert result.skipped_braceless == 0, result
        assert result.skipped_braceless_multiline == 0, result
        instr = (td / "dev_patch.instr.diff").read_text(encoding="utf-8")
        # Generated patch should have `+{`, marker, original `-/+`, and `+}`
        assert "+{" in instr, instr
        assert "+}" in instr, instr
        assert "__dfw_bitmap[65535] = 1; /* PATCH_0 */" in instr, instr
        # Marker-only diff should have the brace pair too, otherwise the
        # closing `}` is missing and the marker is orphaned.
        markers = (td / "dev_patch.markers.diff").read_text(encoding="utf-8")
        assert "+{" in markers, markers
        assert "+}" in markers, markers
        assert "__dfw_bitmap[65535] = 1; /* PATCH_0 */" in markers, markers


BRACELESS_PURE_ADDITION_PATCH = """\
diff --git a/foo.c b/foo.c
--- a/foo.c
+++ b/foo.c
@@ -1,2 +1,3 @@
 if (x)
+    added();
 next_stmt();
"""


def test_braceless_pure_addition_auto_braced():
    """Pure-addition body under a braceless `if` (no `-` removal) — still
    auto-brace the new statement so it doesn't silently become an empty body."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        canonical = write(td, "dev_patch.diff", BRACELESS_PURE_ADDITION_PATCH)
        result = generate_for_patch(canonical, map_size=65536)
        assert result.marker_count == 1, result
        assert result.auto_braced == 1, result
        instr = (td / "dev_patch.instr.diff").read_text(encoding="utf-8")
        assert "+{" in instr and "+}" in instr, instr
        assert "added();" in instr


BRACELESS_FOR_PATCH = """\
diff --git a/foo.c b/foo.c
--- a/foo.c
+++ b/foo.c
@@ -1,3 +1,3 @@
 for (int i = 0; i < n; i++)
-    process(i);
+    process_v2(i);
 cleanup();
"""


def test_braceless_for_auto_braced():
    """`for` is in the auto-braceable set."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        canonical = write(td, "dev_patch.diff", BRACELESS_FOR_PATCH)
        result = generate_for_patch(canonical, map_size=65536)
        assert result.marker_count == 1, result
        assert result.auto_braced == 1, result


BRACELESS_MULTI_LINE_PATCH = """\
diff --git a/foo.c b/foo.c
--- a/foo.c
+++ b/foo.c
@@ -1,4 +1,4 @@
 if (x)
-    foo(arg1,
-        arg2);
+    bar(arg1,
+        arg2);
 int y = 0;
"""


def test_braceless_multi_line_body_still_skipped():
    """Multi-line braceless body is too risky to auto-brace (we'd have to
    know where the closing `)` sits to know where to put the closing `}`).
    Skipped with separate telemetry."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        canonical = write(td, "dev_patch.diff", BRACELESS_MULTI_LINE_PATCH)
        result = generate_for_patch(canonical, map_size=65536)
        assert result.marker_count == 0, result
        assert result.auto_braced == 0, result
        assert result.skipped_braceless_multiline == 1, result
        assert result.skipped_braceless == 0, result


ELSE_PATCH = """\
diff --git a/foo.c b/foo.c
--- a/foo.c
+++ b/foo.c
@@ -1,3 +1,3 @@
 } else
-    call_a();
+    call_b();
"""


def test_braceless_else_still_skipped():
    """`else` is excluded from auto-bracing (brace placement interacts with
    the preceding `if` arm's closing `}`).  Still skipped."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        canonical = write(td, "dev_patch.diff", ELSE_PATCH)
        result = generate_for_patch(canonical, map_size=65536)
        assert result.marker_count == 0, result
        assert result.auto_braced == 0, result
        assert result.skipped_braceless == 1, result


DO_PATCH = """\
diff --git a/foo.c b/foo.c
--- a/foo.c
+++ b/foo.c
@@ -1,3 +1,4 @@
 do
-    step();
+    step_v2();
 while (cond);
"""


def test_braceless_do_still_skipped():
    """`do` is excluded from auto-bracing (the `while (...)` trailer expects
    the body to end with `;`).  Still skipped."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        canonical = write(td, "dev_patch.diff", DO_PATCH)
        result = generate_for_patch(canonical, map_size=65536)
        assert result.marker_count == 0, result
        assert result.skipped_braceless == 1, result


MULTI_HUNK_PATCH = """\
diff --git a/foo.c b/foo.c
--- a/foo.c
+++ b/foo.c
@@ -10,2 +10,3 @@ void a()
     init_a();
+    added_a();
@@ -20,2 +21,3 @@ void b()
     init_b();
+    added_b();
"""


def test_multi_hunk_assigns_sequential_indices():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        canonical = write(td, "dev_patch.diff", MULTI_HUNK_PATCH)
        result = generate_for_patch(canonical, map_size=65536)
        assert result.marker_count == 2
        markers = (td / "dev_patch.markers.diff").read_text(encoding="utf-8")
        assert "__dfw_bitmap[65535] = 1; /* PATCH_0 */" in markers
        assert "__dfw_bitmap[65534] = 1; /* PATCH_1 */" in markers


INDEXED_PATCH = """\
diff --git a/foo.c b/foo.c
index aaa1234..bbb5678 100644
--- a/foo.c
+++ b/foo.c
@@ -10,3 +10,4 @@ int main()
     init();
+    new_call();
     do_work();
     cleanup();
"""


def test_generator_preserves_index_line_in_both_outputs():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        canonical = write(td, "dev_patch.diff", INDEXED_PATCH)
        generate_for_patch(canonical, map_size=65536)
        instr = (td / "dev_patch.instr.diff").read_text(encoding="utf-8")
        markers = (td / "dev_patch.markers.diff").read_text(encoding="utf-8")
        assert "index aaa1234..bbb5678 100644" in instr, instr
        assert "index aaa1234..bbb5678 100644" in markers, markers


ALL_NON_SUBSTANTIVE_PATCH = """\
diff --git a/foo.c b/foo.c
--- a/foo.c
+++ b/foo.c
@@ -1,2 +1,2 @@
-// old comment
+// new comment
 int main() { return 0; }
"""


def test_empty_markers_diff_when_all_hunks_skipped():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        canonical = write(td, "dev_patch.diff", ALL_NON_SUBSTANTIVE_PATCH)
        result = generate_for_patch(canonical, map_size=65536)
        assert result.marker_count == 0
        markers_path = td / "dev_patch.markers.diff"
        assert markers_path.exists()
        # File should be empty or contain only whitespace
        content = markers_path.read_text(encoding="utf-8")
        assert "__dfw_bitmap" not in content


FILE_SCOPE_PATCH = """\
diff --git a/foo.cpp b/foo.cpp
--- a/foo.cpp
+++ b/foo.cpp
@@ -1,3 +1,4 @@
 #include <iostream>
 #include <iomanip>
+#include <limits>
 namespace ns {
"""


def test_file_scope_hunk_skipped_with_telemetry():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        canonical = write(td, "dev_patch.diff", FILE_SCOPE_PATCH)
        result = generate_for_patch(canonical, map_size=65536)
        assert result.marker_count == 0
        assert result.skipped_file_scope == 1
        assert result.skipped_braceless == 0
        # And nothing should be emitted into .markers.diff
        markers = (td / "dev_patch.markers.diff").read_text(encoding="utf-8")
        assert "__dfw_bitmap" not in markers, markers


ARRAY_INITIALIZER_PATCH = """\
diff --git a/foo.c b/foo.c
--- a/foo.c
+++ b/foo.c
@@ -1830,4 +1830,4 @@ void fn()
            "Compressed Data","Unicode UTF-8 Encoded Character Data",
            "Unicode UTF-16 Encoded Character Data",
-           "Unicode UTF-32 Encoded Character Data","","String","Cell Array",
+           "Unicode UTF-32 Encoded Character Data","RESERVED","String","Cell Array",
"""


def test_array_initializer_hunk_skipped_with_telemetry():
    """Mirrors matio-2019-9037 hunk 3: +/- line inside a multi-line array
    initializer.  The preceding context line ends with a `,` so the file-scope
    heuristic flags it; no marker should be emitted."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        canonical = write(td, "dev_patch.diff", ARRAY_INITIALIZER_PATCH)
        result = generate_for_patch(canonical, map_size=65536)
        assert result.marker_count == 0
        assert result.skipped_file_scope == 1


STATIC_ARRAY_INITIALIZER_OPEN_PATCH = """\
diff --git a/foo.c b/foo.c
--- a/foo.c
+++ b/foo.c
@@ -1,8 +1,8 @@
 static const Capability Caps[] =
 {
 \tCAP_UINT(INPUT_STATIC, STREAM_TYPE, STREAM_FILE),
-\tCAP_STRING(INPUT_STATIC, FILE_EXT, "ts|m2t"),
-\tCAP_STRING(INPUT_STATIC, MIME, "video/mpeg-2"),
+\tCAP_STRING(INPUT_STATIC_OPT, FILE_EXT, "ts|m2t"),
+\tCAP_STRING(INPUT_STATIC_OPT, MIME, "video/mpeg-2"),
 \tCAP_UINT(OUTPUT, STREAM_TYPE, STREAM_AUDIO),
 };
"""


def test_static_array_initializer_open_hunk_skipped():
    """Mirrors gpac-2023-0819 dmx_m2ts.c: the backward search must not treat
    the initializer opening brace as an executable statement boundary."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        canonical = write(td, "dev_patch.diff", STATIC_ARRAY_INITIALIZER_OPEN_PATCH)
        result = generate_for_patch(canonical, map_size=65536)
        assert result.marker_count == 0, result
        assert result.skipped_file_scope == 1, result
        markers = (td / "dev_patch.markers.diff").read_text(encoding="utf-8")
        assert "__dfw_bitmap" not in markers, markers


PATCH_ADDS_OWN_BRACES = """\
diff --git a/foo.c b/foo.c
--- a/foo.c
+++ b/foo.c
@@ -1,4 +1,7 @@
   if (offset < 0)
-    ThrowError("oops");
+    {
+      cleanup();
+      ThrowError("oops");
+    }
   next_stmt();
"""


def test_patch_adds_own_braces_produces_marker_inside():
    """End-to-end: a hunk where the patch wraps its body in braces produces
    a marker inside the wrapped block.  Rescues imagemagick-2018-5247
    dev_patch from `skipped_braceless_multiline` (the post-patch view is
    multi-line, but it's BRACED, so safe to instrument)."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        canonical = write(td, "dev_patch.diff", PATCH_ADDS_OWN_BRACES)
        result = generate_for_patch(canonical, map_size=65536)
        assert result.marker_count == 1, result
        assert result.skipped_braceless_multiline == 0, result
        # Marker counts as auto-braced because we synthesized outer braces
        # around the body span (so the markers.diff has correct semantics).
        assert result.auto_braced == 1, result

        instr = (td / "dev_patch.instr.diff").read_text(encoding="utf-8")
        markers = (td / "dev_patch.markers.diff").read_text(encoding="utf-8")
        assert "__dfw_bitmap[65535] = 1" in instr, instr
        assert "__dfw_bitmap[65535] = 1" in markers, markers
        # Both diffs must have `+{` and `+}` (synthetic outer braces) so
        # the marker fires conditionally in both vuln and dev builds.
        assert "+{" in markers, markers
        assert "+}" in markers, markers
        # And the instr.diff retains the patch's original additions.
        assert "cleanup();" in instr, instr


MACRO_CONTINUATION_PATCH = """\
diff --git a/foo.c b/foo.c
--- a/foo.c
+++ b/foo.c
@@ -1,5 +1,6 @@
 #define FOO(x) \\
 { \\
+    new_step();
     bar(x); \\
     baz(x); \\
 }
"""


def test_macro_continuation_hunk_skipped():
    """Marker insertion inside a `\\`-continued macro is skipped with
    its own telemetry counter so it can be distinguished from the other
    skip categories.  Rescues gpac-2023-4758 dev_patch from a silent
    compile error."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        canonical = write(td, "dev_patch.diff", MACRO_CONTINUATION_PATCH)
        result = generate_for_patch(canonical, map_size=65536)
        assert result.marker_count == 0, result
        assert result.skipped_macro_continuation == 1, result
        # Should NOT be misclassified as braceless or braceless_multiline
        assert result.skipped_braceless == 0, result
        assert result.skipped_braceless_multiline == 0, result
        markers = (td / "dev_patch.markers.diff").read_text(encoding="utf-8")
        assert "__dfw_bitmap" not in markers, markers


if __name__ == "__main__":
    test_emits_instr_and_markers_files()
    test_instr_diff_contains_marker_line()
    test_markers_diff_has_only_marker_lines()
    test_comment_only_hunk_skipped()
    test_braceless_single_line_body_auto_braced()
    test_braceless_pure_addition_auto_braced()
    test_braceless_for_auto_braced()
    test_braceless_multi_line_body_still_skipped()
    test_braceless_else_still_skipped()
    test_braceless_do_still_skipped()
    test_multi_hunk_assigns_sequential_indices()
    test_generator_preserves_index_line_in_both_outputs()
    test_empty_markers_diff_when_all_hunks_skipped()
    test_file_scope_hunk_skipped_with_telemetry()
    test_array_initializer_hunk_skipped_with_telemetry()
    test_patch_adds_own_braces_produces_marker_inside()
    test_macro_continuation_hunk_skipped()
    print("OK")
