"""Tests for build_harness.py — patch-derived instrumentation flow.

Run: python3 test_build_harness.py
Exits 0 on success, 1 on failure.

These tests exercise the modular helpers in build_harness.py without doing
a full container build.  Full build flow is covered by tier1_harness.sh.
"""
import sys
import subprocess
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from build_harness import (
    apply_patches_for_variant,
    ensure_constructor_in_modified_files,
    capture_final_diff,
    _FILE_SCOPE_CONSTRUCTOR,
)


def _init_repo(td: Path, files: dict[str, str]) -> None:
    """Initialize a git repo at td with the given files committed."""
    subprocess.run(["git", "init", "-q"], cwd=td, check=True)
    subprocess.run(["git", "config", "user.email", "t@t"], cwd=td, check=True)
    subprocess.run(["git", "config", "user.name", "t"], cwd=td, check=True)
    for rel, content in files.items():
        p = td / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=td, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=td, check=True)


def test_apply_patches_for_variant_simple():
    """vuln_vs_dev v2 build: apply dev_patch.instr.diff (one patch)."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        _init_repo(td, {"src/foo.c": "int main() {\n    init();\n    return 0;\n}\n"})
        instr = td / "instr.diff"
        instr.write_text(
            "diff --git a/src/foo.c b/src/foo.c\n"
            "--- a/src/foo.c\n"
            "+++ b/src/foo.c\n"
            "@@ -1,4 +1,5 @@\n"
            " int main() {\n"
            "+    if (__dfw_bitmap) __dfw_bitmap[65535] = 1; /* PATCH_0 */\n"
            "     init();\n"
            "     return 0;\n"
            " }\n",
            encoding="utf-8",
        )
        applied = apply_patches_for_variant(
            src_dir=td,
            primary_instr=instr,
            secondary_markers=None,
            variant_map_size=65536,
        )
        # Source should now have the marker line (at offset 65535 = variant_map_size-1-0)
        out = (td / "src/foo.c").read_text(encoding="utf-8")
        assert "__dfw_bitmap[65535] = 1" in out, out
        assert applied == [instr]


def test_apply_patches_rewrites_offset_for_larger_map_size():
    """When variant_map_size > the canonical 65536 in the stored patch,
    apply_patches_for_variant rewrites the offset to variant_map_size-1-i.
    Regression test for the libredwg-2021-42586 vuln_vs_dev issue where
    the wrong (max-CVE) offset was baked in causing OOB writes."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        _init_repo(td, {"src/foo.c": "int main() {\n    init();\n    return 0;\n}\n"})
        # Stored patch uses canonical offset 65535 (=65536-1-0)
        instr = td / "instr.diff"
        instr.write_text(
            "diff --git a/src/foo.c b/src/foo.c\n"
            "--- a/src/foo.c\n"
            "+++ b/src/foo.c\n"
            "@@ -1,4 +1,5 @@\n"
            " int main() {\n"
            "+    if (__dfw_bitmap) __dfw_bitmap[65535] = 1; /* PATCH_0 */\n"
            "     init();\n"
            "     return 0;\n"
            " }\n",
            encoding="utf-8",
        )
        apply_patches_for_variant(
            src_dir=td, primary_instr=instr, secondary_markers=None,
            variant_map_size=262144,
        )
        out = (td / "src/foo.c").read_text(encoding="utf-8")
        # Rewritten to 262144 - 1 - 0 = 262143
        assert "__dfw_bitmap[262143] = 1; /* PATCH_0 */" in out, out
        # Canonical offset should be gone
        assert "__dfw_bitmap[65535]" not in out, out


def test_apply_patches_compound_offsets_secondary():
    """dev_vs_secbench v1: dev.instr (1 marker) + model.markers (1 marker offset by 1).
    Markers are rewritten for the variant's map_size before applying."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        _init_repo(td, {"src/foo.c": "int main() {\n    init();\n    other();\n    return 0;\n}\n"})
        dev_instr = td / "dev.instr.diff"
        # Stored at canonical offset 65535
        dev_instr.write_text(
            "diff --git a/src/foo.c b/src/foo.c\n"
            "--- a/src/foo.c\n"
            "+++ b/src/foo.c\n"
            "@@ -1,5 +1,6 @@\n"
            " int main() {\n"
            "+    if (__dfw_bitmap) __dfw_bitmap[65535] = 1; /* PATCH_0 */\n"
            "     init();\n"
            "     other();\n"
            "     return 0;\n"
            " }\n",
            encoding="utf-8",
        )
        model_markers = td / "model.markers.diff"
        # Pre-offset content: PATCH_0 at canonical byte 65535
        model_markers.write_text(
            "diff --git a/src/foo.c b/src/foo.c\n"
            "--- a/src/foo.c\n"
            "+++ b/src/foo.c\n"
            "@@ -2,3 +2,4 @@\n"
            "     init();\n"
            "+    if (__dfw_bitmap) __dfw_bitmap[65535] = 1; /* PATCH_0 */\n"
            "     other();\n"
            "     return 0;\n",
            encoding="utf-8",
        )
        applied = apply_patches_for_variant(
            src_dir=td,
            primary_instr=dev_instr,
            secondary_markers=model_markers,
            variant_map_size=65536,
        )
        out = (td / "src/foo.c").read_text(encoding="utf-8")
        # Dev's marker at byte 65535 (= 65536-1-0)
        assert "__dfw_bitmap[65535] = 1; /* PATCH_0 */" in out, out
        # Model's marker compound-offset by 1 (PATCH_1) and rewritten to 65536-1-1 = 65534
        assert "__dfw_bitmap[65534] = 1; /* PATCH_1 */" in out, out
        assert len(applied) == 2


def test_ensure_constructor_added_after_last_include():
    """Constructor inserted after the LAST #include line, not at the top."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        src = td / "src/foo.c"
        src.parent.mkdir(parents=True)
        src.write_text(
            "#define _LARGEFILE64_SOURCE 1\n"
            "#include <stdio.h>\n"
            "#include <zlib.h>\n"
            "\n"
            "int main() {\n"
            "    if (__dfw_bitmap) __dfw_bitmap[65535] = 1;\n"
            "    return 0;\n"
            "}\n",
            encoding="utf-8",
        )
        ensure_constructor_in_modified_files(src_dir=td, modified_files=[Path("src/foo.c")])
        out = src.read_text(encoding="utf-8")
        # Constructor appears AFTER <zlib.h> include, not at the top
        idx_define = out.find("#define _LARGEFILE64_SOURCE")
        idx_zlib = out.find("#include <zlib.h>")
        idx_stdlib_new = out.find("#include <stdlib.h>")  # from our constructor
        idx_init = out.find("__dfw_init")
        idx_main = out.find("int main()")
        assert idx_define < idx_zlib, "feature-test #define preserved at top"
        assert idx_zlib < idx_stdlib_new, "constructor's stdlib.h comes AFTER existing zlib.h"
        assert idx_stdlib_new < idx_init, "constructor block intact"
        assert idx_init < idx_main, "constructor appears before main"


def test_ensure_constructor_idempotent():
    """Two calls don't double-inject the constructor."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        src = td / "src/foo.c"
        src.parent.mkdir(parents=True)
        src.write_text(
            "#include <stdio.h>\n"
            "int main() {\n"
            "    if (__dfw_bitmap) __dfw_bitmap[65535] = 1;\n"
            "}\n",
            encoding="utf-8",
        )
        ensure_constructor_in_modified_files(src_dir=td, modified_files=[Path("src/foo.c")])
        ensure_constructor_in_modified_files(src_dir=td, modified_files=[Path("src/foo.c")])
        out = src.read_text(encoding="utf-8")
        assert out.count("__attribute__((constructor))") == 1, out


def test_ensure_constructor_skips_files_without_bitmap_writes():
    """File with no __dfw_bitmap usage doesn't get the constructor."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        src = td / "src/foo.c"
        src.parent.mkdir(parents=True)
        original = "#include <stdio.h>\nint main() { return 0; }\n"
        src.write_text(original, encoding="utf-8")
        ensure_constructor_in_modified_files(src_dir=td, modified_files=[Path("src/foo.c")])
        assert src.read_text(encoding="utf-8") == original


def test_ensure_constructor_no_includes_falls_back_to_prepend():
    """File with no #include lines (rare) falls back to prepending at top."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        src = td / "src/foo.c"
        src.parent.mkdir(parents=True)
        src.write_text(
            "int main() {\n"
            "    if (__dfw_bitmap) __dfw_bitmap[65535] = 1;\n"
            "}\n",
            encoding="utf-8",
        )
        ensure_constructor_in_modified_files(src_dir=td, modified_files=[Path("src/foo.c")])
        out = src.read_text(encoding="utf-8")
        # Constructor at the very top
        assert out.startswith("#include <stdlib.h>"), out[:50]


def test_ensure_constructor_uses_includes_before_first_marker():
    """Mid-file #include lines that come AFTER a bitmap reference don't
    pull the constructor below the use site (regression: gpac xml_parser.c
    has #include <gpac/base_coding.h> at line ~2144, well after marker
    insertions around line 700)."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        src = td / "src/foo.c"
        src.parent.mkdir(parents=True)
        src.write_text(
            "#define _LARGEFILE64_SOURCE 1\n"
            "#include <stdio.h>\n"
            "#include <zlib.h>\n"
            "\n"
            "void early() {\n"
            "    if (__dfw_bitmap) __dfw_bitmap[65535] = 1;\n"
            "}\n"
            "\n"
            "#include <late_header.h>\n"
            "\n"
            "int main() { return 0; }\n",
            encoding="utf-8",
        )
        ensure_constructor_in_modified_files(src_dir=td, modified_files=[Path("src/foo.c")])
        out = src.read_text(encoding="utf-8")
        idx_zlib = out.find("#include <zlib.h>")
        idx_init = out.find("__dfw_init")
        idx_marker = out.find("__dfw_bitmap[65535]")
        idx_late = out.find("#include <late_header.h>")
        assert idx_zlib < idx_init, "constructor after the top include block"
        assert idx_init < idx_marker, "constructor declared BEFORE the marker use site"
        assert idx_marker < idx_late, "mid-file include stays where it was"


def test_ensure_constructor_skips_conditional_include():
    """Constructor must NOT be inserted inside a #if/#ifdef block, otherwise
    it disappears when the macro is undefined.  Regression test for matio
    mat.c which had `#if defined(MAT73)\n#   include \"mat73.h\"\n#endif`
    as the last include before the marker site."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        src = td / "src/foo.c"
        src.parent.mkdir(parents=True)
        src.write_text(
            "#include <stdio.h>\n"            # top-level include 1
            "#include \"main.h\"\n"            # top-level include 2 (the real "last")
            "#if defined(OPTIONAL_FEATURE)\n"  # depth +1
            "#   include \"optional.h\"\n"     # depth 1 — must NOT be used
            "#endif\n"                         # depth 0
            "\n"
            "int main() {\n"
            "    if (__dfw_bitmap) __dfw_bitmap[65535] = 1;\n"
            "    return 0;\n"
            "}\n",
            encoding="utf-8",
        )
        ensure_constructor_in_modified_files(src_dir=td, modified_files=[Path("src/foo.c")])
        out = src.read_text(encoding="utf-8")
        # Constructor must be inserted at depth 0, between #include "main.h" and #if
        idx_main = out.find('#include "main.h"')
        idx_ctor = out.find("static unsigned char *__dfw_bitmap")
        idx_if = out.find("#if defined(OPTIONAL_FEATURE)")
        idx_endif = out.find("#endif")
        assert idx_main < idx_ctor, "constructor must come AFTER #include \"main.h\""
        assert idx_ctor < idx_if, f"constructor must come BEFORE the #if block, but ctor={idx_ctor} #if={idx_if}"


def test_ensure_constructor_nested_conditional_depth_tracking():
    """Depth tracking must correctly handle nested #if blocks."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        src = td / "src/foo.c"
        src.parent.mkdir(parents=True)
        src.write_text(
            "#include <stdio.h>\n"           # depth 0 — top-level
            "#if defined(A)\n"                # +1
            "#  if defined(B)\n"              # +2
            "#    include <inner.h>\n"        # depth 2 — must NOT be used
            "#  endif\n"                      # +1
            "#endif\n"                        # 0
            "#include <other.h>\n"            # depth 0 — top-level (THIS is the last)
            "\n"
            "void fn() {\n"
            "    if (__dfw_bitmap) __dfw_bitmap[65535] = 1;\n"
            "}\n",
            encoding="utf-8",
        )
        ensure_constructor_in_modified_files(src_dir=td, modified_files=[Path("src/foo.c")])
        out = src.read_text(encoding="utf-8")
        # Constructor should land after #include <other.h>, before void fn
        idx_other = out.find("#include <other.h>")
        idx_ctor = out.find("static unsigned char *__dfw_bitmap")
        idx_fn = out.find("void fn()")
        assert idx_other < idx_ctor < idx_fn, f"other={idx_other} ctor={idx_ctor} fn={idx_fn}"


def test_ensure_constructor_skips_include_inside_brace_initializer():
    """#include inside a `{ }` array initializer (mruby codegen.c's
    `static uint8_t arr[] = { #include "ops.h" }`) is at brace-depth 1 and must
    be skipped; the block goes at the last top-level include before the marker."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        src = td / "src/foo.c"
        src.parent.mkdir(parents=True)
        src.write_text(
            "#include <stdio.h>\n"             # top-level include 1
            "#include \"internal.h\"\n"        # top-level include 2 (the real "last")
            "\n"
            "static uint8_t arr[] = {\n"       # opens C brace -> depth 1
            "#include \"ops.h\"\n"             # brace-depth 1 — must NOT be used
            "};\n"                             # closes C brace -> depth 0
            "\n"
            "void fn(void) {\n"
            "    if (cond) {\n"
            "        if (__dfw_bitmap) __dfw_bitmap[65535] = 1;\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        ensure_constructor_in_modified_files(src_dir=td, modified_files=[Path("src/foo.c")])
        out = src.read_text(encoding="utf-8")
        idx_internal = out.find('#include "internal.h"')
        idx_arr = out.find("static uint8_t arr[]")
        idx_ops = out.find('#include "ops.h"')
        idx_ctor = out.find("static unsigned char *__dfw_bitmap")
        idx_marker = out.find("__dfw_bitmap[65535]")
        assert idx_internal < idx_ctor, "constructor after the last top-level include"
        assert idx_ctor < idx_arr, (
            f"constructor must be BEFORE the array initializer (not inside its "
            f"braces): ctor={idx_ctor} arr={idx_arr}")
        assert idx_ctor < idx_ops, "constructor must not land after the in-brace include"
        assert idx_ctor < idx_marker, "constructor declared before the marker use site"


def test_capture_final_diff():
    """git diff of a modified file is captured to the output path."""
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        _init_repo(td, {"src/foo.c": "int main() { return 0; }\n"})
        (td / "src/foo.c").write_text("int main() { return 1; }\n", encoding="utf-8")
        out_path = td / "final.diff"
        capture_final_diff(src_dir=td, out_path=out_path)
        diff = out_path.read_text(encoding="utf-8")
        assert "-int main() { return 0; }" in diff
        assert "+int main() { return 1; }" in diff


if __name__ == "__main__":
    test_apply_patches_for_variant_simple()
    test_apply_patches_rewrites_offset_for_larger_map_size()
    test_apply_patches_compound_offsets_secondary()
    test_ensure_constructor_added_after_last_include()
    test_ensure_constructor_idempotent()
    test_ensure_constructor_skips_files_without_bitmap_writes()
    test_ensure_constructor_no_includes_falls_back_to_prepend()
    test_ensure_constructor_uses_includes_before_first_marker()
    test_ensure_constructor_skips_conditional_include()
    test_ensure_constructor_nested_conditional_depth_tracking()
    test_ensure_constructor_skips_include_inside_brace_initializer()
    test_capture_final_diff()
    print("OK")
