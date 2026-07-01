#!/usr/bin/env python3
"""In-container SOURCE PREP for the regression-test runner.

Resets the source tree to a clean HEAD (same mechanism build_harness uses) and,
for --code patched, applies the candidate patch. Does NOT build — building is a
separate, build-mode-dependent step (build_target.py for prebuilt+fuzzer, or the
registry's shell commands otherwise).

    prepare_source.py <build_config.json> <code> <instrumentation> [patch_path]
        code            = vuln | patched
        instrumentation = clean | instrumented   (instrumented = Phase 2)
        patch_path      = in-container path to the canonical patch (patched only)

build_config.json is the build_config.toml pre-parsed on the host. build_harness.py
+ configs/ are copied in alongside this script.
"""
import json
import sys
import types
from pathlib import Path

# build_harness's import guard wants tomllib/tomli; we pass config as JSON and
# never call load_config(), so a stub satisfies the import without installing.
sys.modules.setdefault("tomllib", types.ModuleType("tomllib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_harness as bh  # noqa: E402


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) < 3:
        print(__doc__)
        return 2
    cfg = json.loads(Path(argv[0]).read_text())
    code = argv[1]
    instrumentation = argv[2]
    patch = Path(argv[3]) if len(argv) > 3 and argv[3] != "none" else None
    src_dir = Path(cfg["source"]["src_dir"]).resolve()

    # Clean baseline — reset --hard (not checkout) so a prior --3way apply that
    # staged into the index is also wiped.
    print(f"=== reset {src_dir} to clean HEAD ===", flush=True)
    bh.run(["git", "reset", "--hard", "HEAD"], cwd=src_dir)

    if instrumentation == "instrumented":
        # Runner selects the variant (X.instr.diff for patched, dev_patch.markers.diff
        # for vuln); apply it + inject the __dfw_bitmap constructor (same as the fuzzer build).
        if patch is None:
            sys.exit("instrumentation=instrumented requires a variant patch path")
        map_size = int(cfg.get("harness", {}).get("map_size", 65536))
        print(f"=== apply instrumented variant {patch} (map_size={map_size}) ===", flush=True)
        applied = bh.apply_patches_for_variant(src_dir, patch, None, map_size)
        bh.ensure_constructor_in_modified_files(src_dir, bh.files_modified_by_patches(applied))
    elif code == "patched":
        if patch is None:
            sys.exit("code=patched requires a patch path")
        print(f"=== git apply (clean) {patch} ===", flush=True)
        bh.run(["git", "apply", "--recount", "--3way", str(patch)], cwd=src_dir)
    elif code != "vuln":
        sys.exit(f"unknown code: {code!r}")

    print("SOURCE_PREP_OK", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
