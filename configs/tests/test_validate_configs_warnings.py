"""Tests for new pre-flight WARNING checks added in Phase 2 Task 3.
These warnings surface W4-class issues (bare CC, mid-declaration markers)
at validate/derive time instead of at the ~20-min canary smoke."""
import sys
import tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def test_validate_warns_on_bare_cc():
    """Bare CC = 'afl-clang-fast' (not full path) should emit a WARNING."""
    from validate_configs import validate_build_config_text
    build_cfg = '''
src_dir = "/src/whatever"
patch_file = "/testcase/dev_patch.diff"
binary = "bin/whatever"
v1_bin = "/work/v1/bin/whatever"
v2_bin = "/work/v2/bin/whatever"
type = "autoconf"
configure_env = { CC = "afl-clang-fast", CFLAGS = "-w -fsanitize=address" }
configure_args = ["--disable-shared"]
'''
    errors, warnings = validate_build_config_text(build_cfg)
    assert any('CC' in w and ('afl-clang-fast' in w or 'full path' in w) for w in warnings), \
        f"expected bare-CC warning in {warnings}"


def test_validate_no_warn_on_full_path_cc():
    """Full path CC = '/src/aflplusplus/afl-clang-fast' should NOT emit the bare-CC warning."""
    from validate_configs import validate_build_config_text
    build_cfg = '''
src_dir = "/src/whatever"
patch_file = "/testcase/dev_patch.diff"
binary = "bin/whatever"
v1_bin = "/work/v1/bin/whatever"
v2_bin = "/work/v2/bin/whatever"
type = "autoconf"
configure_env = { CC = "/src/aflplusplus/afl-clang-fast", CFLAGS = "-w -fsanitize=address" }
configure_args = ["--disable-shared"]
'''
    errors, warnings = validate_build_config_text(build_cfg)
    assert not any('full path' in w and 'CC' in w for w in warnings), \
        f"unexpected bare-CC warning in {warnings}"


def test_check_markers_diff_mid_declaration_detected():
    """A .markers.diff line that lands between '<word>,' (continued declaration)
    and a continuation should emit a WARNING."""
    from create_variant import check_markers_diff_placement
    bad_diff = '''diff --git a/coders/tiff.c b/coders/tiff.c
--- a/coders/tiff.c
+++ b/coders/tiff.c
@@ -1275,7 +1275,8 @@
 register const unsigned char
   *p,
+if (__dfw_bitmap) __dfw_bitmap[65534] = 1; /* PATCH_1 */
   *pixels;
'''
    warnings = check_markers_diff_placement(bad_diff)
    assert warnings, f"expected mid-declaration warning, got {warnings}"
    assert any('PATCH_1' in w or 'mid-declaration' in w.lower() for w in warnings), \
        f"warning should identify marker # or mid-declaration: {warnings}"


def test_check_markers_diff_clean_placement_no_warning():
    """A .markers.diff line at a clean statement boundary should NOT warn."""
    from create_variant import check_markers_diff_placement
    good_diff = '''diff --git a/coders/tiff.c b/coders/tiff.c
--- a/coders/tiff.c
+++ b/coders/tiff.c
@@ -1987,7 +1987,8 @@
         number_pixels=(MagickSizeType) columns*rows;
         if (HeapOverflowSanityCheck(rows,sizeof(*tile_pixels)) != MagickFalse)
           ThrowTIFFException(ResourceLimitError,"MemoryAllocationFailed");
+if (__dfw_bitmap) __dfw_bitmap[65535] = 1; /* PATCH_0 */
         extent=MagickMax(rows*TIFFTileRowSize(tiff),TIFFTileSize(tiff));
'''
    warnings = check_markers_diff_placement(good_diff)
    assert not warnings, f"unexpected warning on clean placement: {warnings}"


def test_check_markers_diff_bare_type_token_detected():
    """W4 actual pattern: marker between bare type token (e.g. 'unsigned char')
    and the variable name. The preceding line has no terminator. This is the
    real-world W4 PATCH_0/PATCH_1/PATCH_7 failure mode."""
    from create_variant import check_markers_diff_placement
    w4_pattern = '''diff --git a/coders/tiff.c b/coders/tiff.c
--- a/coders/tiff.c
+++ b/coders/tiff.c
@@ -1275,7 +1275,8 @@
   register const unsigned char
+if (__dfw_bitmap) __dfw_bitmap[65535] = 1; /* PATCH_0 */
     *pixels;
'''
    warnings = check_markers_diff_placement(w4_pattern)
    assert warnings, f"expected non-statement-boundary warning, got {warnings}"
    assert any('PATCH_0' in w for w in warnings), \
        f"warning should identify PATCH_0: {warnings}"


def test_check_markers_diff_if_without_braces_detected():
    """Markers placed after a braceless `if (cond)` would break parsing too."""
    from create_variant import check_markers_diff_placement
    if_pattern = '''diff --git a/coders/x.c b/coders/x.c
--- a/coders/x.c
+++ b/coders/x.c
@@ -100,6 +100,7 @@
   if (cond)
+if (__dfw_bitmap) __dfw_bitmap[65530] = 1; /* PATCH_2 */
     do_thing();
'''
    warnings = check_markers_diff_placement(if_pattern)
    assert warnings, f"expected warning for marker after braceless if, got {warnings}"


def test_check_markers_diff_comment_on_clean_line_no_warning():
    """A line ending in `;  // comment` should still count as clean boundary
    (comment is stripped for the boundary check)."""
    from create_variant import check_markers_diff_placement
    commented = '''diff --git a/foo.c b/foo.c
--- a/foo.c
+++ b/foo.c
@@ -1,6 +1,7 @@
   foo();  /* a comment */
+if (__dfw_bitmap) __dfw_bitmap[65535] = 1; /* PATCH_0 */
   bar();
'''
    warnings = check_markers_diff_placement(commented)
    assert not warnings, f"unexpected warning on clean line with trailing comment: {warnings}"


def test_check_markers_diff_after_preprocessor_no_warning():
    """Markers placed after a `#define`/`#ifdef`/`#endif` line should NOT warn —
    preprocessor directives aren't C statements; tokens fall through to the
    next logical line cleanly."""
    from create_variant import check_markers_diff_placement
    preproc = '''diff --git a/foo.c b/foo.c
--- a/foo.c
+++ b/foo.c
@@ -1,6 +1,7 @@
 #ifdef HAVE_FOO
+if (__dfw_bitmap) __dfw_bitmap[65535] = 1; /* PATCH_0 */
   foo();
 #endif
'''
    warnings = check_markers_diff_placement(preproc)
    assert not warnings, f"unexpected warning after preprocessor directive: {warnings}"


def test_check_markers_diff_after_line_continuation_no_warning():
    """Markers placed after a line ending in `\\` (continuation, e.g. multi-line
    macro) should NOT warn — the marker tokenizes into the next logical line."""
    from create_variant import check_markers_diff_placement
    cont = '''diff --git a/foo.c b/foo.c
--- a/foo.c
+++ b/foo.c
@@ -1,6 +1,7 @@
 #define BIG_MACRO(x) do { \\
+if (__dfw_bitmap) __dfw_bitmap[65535] = 1; /* PATCH_0 */
   foo(x); \\
 } while(0)
'''
    warnings = check_markers_diff_placement(cont)
    assert not warnings, f"unexpected warning after line continuation: {warnings}"


def test_validate_warns_on_bare_cxx():
    """Bare CXX = 'afl-clang-fast++' should emit a WARNING (not just CC)."""
    from validate_configs import validate_build_config_text
    build_cfg = '''
configure_env = { CXX = "afl-clang-fast++", CFLAGS = "-w" }
'''
    errors, warnings = validate_build_config_text(build_cfg)
    assert any('CXX' in w and 'afl-clang-fast++' in w for w in warnings), \
        f"expected bare-CXX warning in {warnings}"


def test_validate_warns_on_bare_afl_gcc():
    """Bare CC = 'afl-gcc' should emit a WARNING (not just afl-clang-fast)."""
    from validate_configs import validate_build_config_text
    build_cfg = '''
configure_env = { CC = "afl-gcc", CFLAGS = "-w" }
'''
    errors, warnings = validate_build_config_text(build_cfg)
    assert any('afl-gcc' in w for w in warnings), \
        f"expected bare-afl-gcc warning in {warnings}"


def test_validate_warns_on_single_quoted_bare_cc():
    """TOML literal strings use single quotes; CC = 'afl-clang-fast' must also warn."""
    from validate_configs import validate_build_config_text
    build_cfg = """
configure_env = { CC = 'afl-clang-fast', CFLAGS = "-w" }
"""
    errors, warnings = validate_build_config_text(build_cfg)
    assert any('afl-clang-fast' in w for w in warnings), \
        f"expected bare-CC warning on single-quoted string in {warnings}"
