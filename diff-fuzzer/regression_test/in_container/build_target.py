#!/usr/bin/env python3
"""In-container BUILD of the target binary with the fuzzer toolchain.

Builds the target using the afl-clang-fast+ASAN settings from build_config (the
differential fuzzer's build), reusing build_harness's per-build-system functions —
so the binary the regression suite tests matches what the fuzzer builds. Used only
for prebuilt-binary harnesses in --build fuzzer mode. Assumes the source has already
been prepped (prepare_source.py ran first).

Uses the image's stock AFL++ (provision_runtime.sh is NOT run): its only change,
FS_OPT_STDOUT, is a forkserver-only runtime detail never hit by standalone tests.

    build_target.py <build_config.json> <code>
        code = vuln | patched   (selects v1_bin / v2_bin output path)
"""
import json
import sys
import types
from pathlib import Path

sys.modules.setdefault("tomllib", types.ModuleType("tomllib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_harness as bh  # noqa: E402


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    cfg = json.loads(Path(sys.argv[1]).read_text())
    code = sys.argv[2]
    src_dir = Path(cfg["source"]["src_dir"]).resolve()
    out_key = "v2_bin" if code == "patched" else "v1_bin"
    out_bin = Path(cfg["output"][out_key]).resolve()
    bs_type = cfg["build_system"]["type"]
    build_fn = bh.BUILD_SYSTEMS.get(bs_type)
    if build_fn is None:
        sys.exit(f"Unknown build_system.type: {bs_type!r}")

    print(f"=== build ({bs_type}, fuzzer toolchain) -> {out_bin} ===", flush=True)
    build_fn(cfg, src_dir, out_bin, code)
    print(f"BUILD_OK {out_bin}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
