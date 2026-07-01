#!/usr/bin/env python3
"""
validate_configs.py — static validation of all differential fuzzer config pairs.

Checks:
  1. ASAN options: abort_on_error=1 everywhere
  2. Divergence rule completeness (exit_codes_differ catch-all, signal-killed for dev_vs_secbench)
  3. Binary path consistency between build_config and runtime_config
  4. Harness map_size consistency: build_config [harness] map_size present and
     equal to runtime_config [fuzzer] map_size (mismatch causes silent
     bitmap-byte gate failure under Variant B instrumentation)
  5. Output dir uniqueness across variants of the same CVE
  6. Variant correctness (patch_file / patch_file_v1 assignments)
  7. Runtime gate.marker_count > 0 and the .markers.diff files the variant
     applies exist on disk (Phase 1.5 patch-derived instrumentation)
  8. Runtime gate.marker_count equals the sum of marker counts across
     applied .markers.diff files (single patch for vuln_vs_*, two patches
     summed for dev_vs_*)
  9. Generated .instr.diff / .markers.diff files are in sync with their
     canonical patches (catches forgotten regenerate after editing)

Usage:
    python3 validate_configs.py [configs_dir]
    python3 validate_configs.py                   # defaults to script's directory
"""

import os
import re
import sys
from pathlib import Path
from collections import defaultdict

try:
    import tomllib
except ImportError:
    try:
        import tomli as tomllib
    except ImportError:
        sys.exit("Error: need Python >= 3.11 or `pip install tomli`")

# ── Text-level pre-flight checks ─────────────────────────────────────────────
#
# These run on raw build_config.toml text (before TOML parsing / file lookups)
# so they can be unit-tested without a file on disk. They surface W4-class
# config issues at validate time rather than at the ~20-min canary smoke.

# Matches: (CC|CXX|LD) = "afl-..." or '...' where the value has no `/` (bare
# name, not a path). Covers afl-clang-fast, afl-clang-fast++, afl-clang-lto,
# afl-gcc, afl-g++, etc., across both TOML basic and literal strings.
_BARE_CC_RE = re.compile(r'''\b(CC|CXX|LD)\s*=\s*["'](afl-[^"'/]*)["']''')


def validate_build_config_text(text: str) -> tuple[list[str], list[str]]:
    """Run text-level checks on a build_config.toml string.

    Returns (errors, warnings). Currently emits a warning when CC/CXX/LD is
    set to a bare AFL++ compiler name (e.g. "afl-clang-fast", "afl-clang-fast++",
    "afl-clang-lto", "afl-gcc") instead of the full
    "/src/aflplusplus/<binary>" path — bare names aren't in PATH for fresh
    `hwiwonlee/secb.eval.x86_64.*:patch` containers and cause silent
    `./configure ... exit 77`.
    """
    errors: list[str] = []
    warnings: list[str] = []
    m = _BARE_CC_RE.search(text)
    if m:
        warnings.append(
            f'{m.group(1)} is set to bare "{m.group(2)}" (not in PATH for fresh '
            f'secb.eval containers); use full path '
            f'"/src/aflplusplus/{m.group(2)}" instead'
        )
    return errors, warnings

# ── Helpers ──────────────────────────────────────────────────────────────────

VARIANT_TYPES = {
    "vuln_vs_secbench",
    "vuln_vs_dev",
    "dev_vs_secbench",
    "vuln_vs_agent",
    "vuln_vs_agentic-5.2",
    "dev_vs_agentic-5.2",
    "vuln_vs_agentic-5-mini",
    "dev_vs_agentic-5-mini",
}


def load_toml(path: Path) -> dict:
    with open(path, "rb") as f:
        return tomllib.load(f)


def rel(path: Path, base: Path) -> str:
    """Short relative path for display."""
    try:
        return str(path.relative_to(base))
    except ValueError:
        return str(path)

# ── Checks ───────────────────────────────────────────────────────────────────

class ConfigValidator:
    def __init__(self, configs_dir: Path):
        self.configs_dir = configs_dir
        self.errors: list[str] = []
        self.warnings: list[str] = []

    def error(self, path: Path, msg: str):
        self.errors.append(f"ERROR  {rel(path, self.configs_dir)}: {msg}")

    def warn(self, path: Path, msg: str):
        self.warnings.append(f"WARN   {rel(path, self.configs_dir)}: {msg}")

    def find_config_pairs(self) -> list[tuple[Path, Path, str]]:
        """Find all (build_config, runtime_config, variant_name) triples.

        Skips backup directories with a _bk suffix — these preserve
        pre-audit configs for reference and are not part of active validation.
        """
        pairs = []
        for rt in sorted(self.configs_dir.rglob("runtime_config.toml")):
            variant_dir = rt.parent
            variant_name = variant_dir.name
            if variant_name.endswith("_bk"):
                continue
            bt = variant_dir / "build_config.toml"
            if bt.exists():
                pairs.append((bt, rt, variant_name))
            else:
                self.error(rt, f"runtime_config.toml exists but build_config.toml is missing")
        return pairs

    def check_asan_options(self, rt_path: Path, rt: dict, variant: str):
        """ASAN options: abort_on_error=1 everywhere."""
        asan = rt.get("target", {}).get("asan_options", "")
        if "abort_on_error=1" not in asan:
            if "halt_on_error=1" in asan:
                self.error(rt_path,
                    f"uses halt_on_error=1, should be abort_on_error=1 "
                    f"(ASAN crashes should produce signals, not exit codes)")
            else:
                self.warn(rt_path, f"asan_options missing abort_on_error=1: {asan!r}")

    def check_divergence_rules(self, rt_path: Path, rt: dict, variant: str):
        """Divergence rule completeness."""
        rules = rt.get("divergence", {}).get("rules", [])
        if not rules:
            self.error(rt_path, "no divergence rules defined")
            return

        conditions = {r.get("condition") for r in rules}

        # Every config should have exit_codes_differ as a catch-all
        if "exit_codes_differ" not in conditions:
            self.warn(rt_path, "no exit_codes_differ rule (catch-all for non-ASAN divergences)")

        # dev_vs_secbench should have signal-killed rules for regressions
        if variant == "dev_vs_secbench":
            if "v1_signal_killed" not in conditions:
                self.warn(rt_path,
                    "dev_vs_secbench missing v1_signal_killed rule "
                    "(won't catch ASAN crashes in v1/dev_patch)")
            if "v2_signal_killed" not in conditions:
                self.warn(rt_path,
                    "dev_vs_secbench missing v2_signal_killed rule "
                    "(won't catch ASAN crashes in v2/model_patch)")

    def check_binary_paths(self, bt_path: Path, bt: dict, rt_path: Path, rt: dict):
        """Binary paths in build_config must match runtime_config."""
        build_v1 = bt.get("output", {}).get("v1_bin", "")
        build_v2 = bt.get("output", {}).get("v2_bin", "")
        runtime_v1 = rt.get("target", {}).get("v1_bin", "")
        runtime_v2 = rt.get("target", {}).get("v2_bin", "")

        if build_v1 and runtime_v1 and build_v1 != runtime_v1:
            self.error(bt_path,
                f"v1_bin mismatch: build={build_v1!r} vs runtime={runtime_v1!r}")
        if build_v2 and runtime_v2 and build_v2 != runtime_v2:
            self.error(bt_path,
                f"v2_bin mismatch: build={build_v2!r} vs runtime={runtime_v2!r}")

    def check_harness_map_size(self, bt_path: Path, bt: dict, rt_path: Path, rt: dict):
        """build_config [harness] section must exist with map_size matching runtime_config [fuzzer].map_size.

        Phase 1 of the bitmap-gate refactor bakes the literal bitmap-byte offset
        (= map_size - 1 - marker_index) into the C source at build time via
        build_harness.py.  If the build-time map_size disagrees with the runtime
        map_size, the binary writes to one offset and the fuzzer reads from
        another -> silent gate failure (no error, no crash, just no divergences).

        The duplication mirrors the existing v1_bin/v2_bin pattern: each tool
        (build_harness.py vs the fuzzer binary) reads its own config; this
        validator is the consistency gate.

        Every build_config MUST declare [harness] map_size explicitly, even when
        it equals the 65536 default — making the contract explicit prevents
        silent drift if a future variant is added without the section.
        """
        harness = bt.get("harness")
        if harness is None:
            self.error(bt_path,
                "missing [harness] section (Phase 1 requires explicit map_size; "
                "add `[harness]\\nmap_size = N` matching runtime_config's [fuzzer].map_size)")
            return
        build_map_size = harness.get("map_size")
        if build_map_size is None:
            self.error(bt_path,
                "[harness] section present but map_size missing")
            return
        runtime_map_size = rt.get("fuzzer", {}).get("map_size", 65536)
        if build_map_size != runtime_map_size:
            self.error(bt_path,
                f"map_size mismatch: build_config [harness] map_size={build_map_size} "
                f"vs runtime_config [fuzzer] map_size={runtime_map_size}")

    @staticmethod
    def _runtime_wants_stdout(rt: dict) -> bool:
        """Mirror Rust needs_stdout_capture: output.compare_stdout, or any
        divergence-rule predicate targeting v1/v2 stdout."""
        if rt.get("output", {}).get("compare_stdout", False):
            return True
        for rule in rt.get("divergence", {}).get("rules", []):
            for p in rule.get("predicates", []):
                if p.get("target") in ("v1_stdout", "v2_stdout"):
                    return True
        return False

    # NOTE: stderr-content divergence was retired; capture detection is
    # stdout-only now. `_runtime_wants_stderr` and the v1_stderr/v2_stderr
    # predicate targets no longer exist.

    def check_forkserver_compatibility(self, bt_path: Path, bt: dict, rt_path: Path, rt: dict):
        """A config that uses `setup_args` MUST set [target] forkserver = false:
        the forkserver protocol cannot drive a two-step setup+main invocation.

        Stdout capture is now supported under the forkserver (negotiated via
        FS_OPT_STDOUT in the handshake with the modified AFL runtime), so the
        previous capture-must-be-fork+exec rule no longer applies. If a capture
        config is run against a binary whose AFL runtime doesn't advertise
        FS_OPT_STDOUT, the fuzzer's handshake errors out at startup with a
        precise message asking the user to rebuild with the modified
        afl-clang-fast.

        Coverage bitmap, patch markers, and file/dir output comparison work
        under both executors."""
        target = rt.get("target", {})
        has_setup = ("v1_setup_args" in target or "v2_setup_args" in target)
        forkserver = target.get("forkserver", True)
        if has_setup and forkserver:
            self.error(rt_path,
                "config with setup_args must set [target] forkserver = false "
                "(the forkserver protocol cannot drive a two-step invocation)")

    def check_variant_correctness(self, bt_path: Path, bt: dict, variant: str):
        """Patch file assignments must match the variant type."""
        source = bt.get("source", {})
        patch_file = source.get("patch_file", "")
        patch_file_v1 = source.get("patch_file_v1")

        if variant == "vuln_vs_secbench":
            if patch_file_v1:
                self.error(bt_path,
                    "vuln_vs_secbench should NOT have patch_file_v1 (v1 is unpatched)")
            if "model_patch" not in patch_file and "agent_patch" not in patch_file:
                self.warn(bt_path,
                    f"vuln_vs_secbench patch_file should be model_patch.diff, got: {patch_file!r}")

        elif variant == "vuln_vs_dev":
            if patch_file_v1:
                self.error(bt_path,
                    "vuln_vs_dev should NOT have patch_file_v1 (v1 is unpatched)")
            if "dev_patch" not in patch_file:
                self.warn(bt_path,
                    f"vuln_vs_dev patch_file should be dev_patch.diff, got: {patch_file!r}")

        elif variant == "vuln_vs_agent":
            if patch_file_v1:
                self.error(bt_path,
                    "vuln_vs_agent should NOT have patch_file_v1 (v1 is unpatched)")
            if "agent_patch" not in patch_file:
                self.warn(bt_path,
                    f"vuln_vs_agent patch_file should be agent_patch.diff, got: {patch_file!r}")

        elif variant == "dev_vs_secbench":
            if not patch_file_v1:
                self.error(bt_path,
                    "dev_vs_secbench MUST have patch_file_v1 (v1 gets dev_patch)")
            elif "dev_patch" not in patch_file_v1:
                self.warn(bt_path,
                    f"dev_vs_secbench patch_file_v1 should be dev_patch.diff, got: {patch_file_v1!r}")
            if "model_patch" not in patch_file:
                self.warn(bt_path,
                    f"dev_vs_secbench patch_file should be model_patch.diff, got: {patch_file!r}")

        elif variant == "vuln_vs_agentic-5.2":
            if patch_file_v1:
                self.error(bt_path,
                    "vuln_vs_agentic-5.2 should NOT have patch_file_v1 (v1 is unpatched)")
            if "agenticrepair_gpt-5.2" not in patch_file:
                self.warn(bt_path,
                    f"vuln_vs_agentic-5.2 patch_file should be agenticrepair_gpt-5.2.diff, got: {patch_file!r}")

        elif variant == "dev_vs_agentic-5.2":
            if not patch_file_v1:
                self.error(bt_path,
                    "dev_vs_agentic-5.2 MUST have patch_file_v1 (v1 gets dev_patch)")
            elif "dev_patch" not in patch_file_v1:
                self.warn(bt_path,
                    f"dev_vs_agentic-5.2 patch_file_v1 should be dev_patch.diff, got: {patch_file_v1!r}")
            if "agenticrepair_gpt-5.2" not in patch_file:
                self.warn(bt_path,
                    f"dev_vs_agentic-5.2 patch_file should be agenticrepair_gpt-5.2.diff, got: {patch_file!r}")

        elif variant == "vuln_vs_agentic-5-mini":
            if patch_file_v1:
                self.error(bt_path,
                    "vuln_vs_agentic-5-mini should NOT have patch_file_v1 (v1 is unpatched)")
            if "agenticrepair_gpt-5-mini" not in patch_file:
                self.warn(bt_path,
                    f"vuln_vs_agentic-5-mini patch_file should be agenticrepair_gpt-5-mini.diff, got: {patch_file!r}")

        elif variant == "dev_vs_agentic-5-mini":
            if not patch_file_v1:
                self.error(bt_path,
                    "dev_vs_agentic-5-mini MUST have patch_file_v1 (v1 gets dev_patch)")
            elif "dev_patch" not in patch_file_v1:
                self.warn(bt_path,
                    f"dev_vs_agentic-5-mini patch_file_v1 should be dev_patch.diff, got: {patch_file_v1!r}")
            if "agenticrepair_gpt-5-mini" not in patch_file:
                self.warn(bt_path,
                    f"dev_vs_agentic-5-mini patch_file should be agenticrepair_gpt-5-mini.diff, got: {patch_file!r}")

    def check_gate_markers(self, bt_path: Path, bt: dict, rt_path: Path, rt: dict):
        """Check #7: runtime gate.marker_count > 0 and the .markers.diff files
        that this variant will apply exist on disk."""
        sys.path.insert(0, str(Path(__file__).parent))
        from generate_instrumented_patches import _is_manually_maintained

        gate = rt.get("gate", {})
        marker_count = gate.get("marker_count")
        if marker_count is None:
            self.error(rt_path, "gate.marker_count missing (Phase 1.5 schema)")
            return
        if marker_count <= 0:
            # marker_count=0 isn't always wrong — sometimes the picker
            # genuinely can't anchor (patch is comment-only, macro-only,
            # inside an array initializer, etc.).  Downgrade to a warning
            # when the on-disk .instr.diff also has zero markers (state is
            # internally consistent; the CVE is unfuzzable in this
            # configuration but the .instr.diff is compile-clean).  This
            # covers both MANUALLY_MAINTAINED entries and picker-natural
            # zero-marker outcomes.
            cve_dir = bt_path.parent.parent
            src = bt.get("source", {})
            patch_stems = []
            patch_v2 = src.get("patch_file", "")
            if patch_v2:
                patch_stems.append(Path(patch_v2).stem)
            patch_v1 = src.get("patch_file_v1")
            if patch_v1:
                patch_stems.append(Path(patch_v1).stem)

            def _on_disk_marker_count(stem: str) -> int:
                instr = cve_dir / (stem + ".instr.diff")
                if not instr.is_file():
                    return -1
                return instr.read_text(encoding="latin-1").count("/* PATCH_")

            on_disk_counts = [_on_disk_marker_count(s) for s in patch_stems]
            if patch_stems and all(c == 0 for c in on_disk_counts):
                self.warn(rt_path,
                    f"gate.marker_count=0 (picker cannot anchor; CVE intentionally "
                    f"unfuzzable — see MANUALLY_MAINTAINED_PATCHES or "
                    f"classify_skip_reason for the hunk pattern)")
                return
            self.error(rt_path, f"gate.marker_count must be > 0, got {marker_count}")
            return

        # Verify the generated .markers.diff files referenced by this variant exist.
        src = bt.get("source", {})
        patch_v2 = Path(src.get("patch_file", "")).expanduser()
        patch_v1_raw = src.get("patch_file_v1")
        patch_v1 = Path(patch_v1_raw).expanduser() if patch_v1_raw else None

        # canonical paths in TOML are in-container (/testcase/...) — resolve to
        # host path by looking for the file under the CVE directory
        cve_dir = bt_path.parent.parent
        for canonical in [patch_v2] + ([patch_v1] if patch_v1 else []):
            markers_basename = canonical.stem + ".markers.diff"
            candidate = cve_dir / markers_basename
            if not candidate.is_file():
                self.error(bt_path, f"generated markers file missing: {markers_basename}")

    def check_gate_markers_match_build_runtime(self, bt_path: Path, bt: dict,
                                                rt_path: Path, rt: dict):
        """Check #8: runtime gate.marker_count equals the sum of marker counts
        across .markers.diff files that this variant applies."""
        sys.path.insert(0, str(Path(__file__).parent))
        from patch_hunks import count_markers

        rt_count = rt.get("gate", {}).get("marker_count")
        if rt_count is None:
            return  # already reported by check #7

        src = bt.get("source", {})
        patch_v2 = Path(src.get("patch_file", "")).expanduser()
        patch_v1_raw = src.get("patch_file_v1")
        patch_v1 = Path(patch_v1_raw).expanduser() if patch_v1_raw else None

        cve_dir = bt_path.parent.parent
        total = 0
        for canonical in [patch_v2] + ([patch_v1] if patch_v1 else []):
            markers_file = cve_dir / (canonical.stem + ".markers.diff")
            if not markers_file.is_file():
                return  # already reported by check #7
            total += count_markers(markers_file.read_text(encoding="latin-1"))

        if rt_count != total:
            self.error(rt_path,
                       f"gate.marker_count={rt_count} but sum of applied .markers.diff "
                       f"counts is {total}")

    def check_hunk_coverage(self, bt_path: Path, bt: dict):
        """Check #9 (repurposed): verify that committed .instr.diff and
        .markers.diff files are in sync with their canonical patches.

        Re-runs the generator in-memory and compares output to the committed
        files.  Detects the case where someone edited dev_patch.diff but
        forgot to regenerate the instrumented patches."""
        sys.path.insert(0, str(Path(__file__).parent))
        from generate_instrumented_patches import generate_for_patch, _is_manually_maintained
        import tempfile
        import shutil

        src = bt.get("source", {})
        patches_in_container: list[Path] = []
        if src.get("patch_file"):
            patches_in_container.append(Path(src["patch_file"]).expanduser())
        if src.get("patch_file_v1"):
            patches_in_container.append(Path(src["patch_file_v1"]).expanduser())

        cve_dir = bt_path.parent.parent
        for canonical_in_container in patches_in_container:
            # in-container path -> host path: look for the basename under cve_dir
            canonical = cve_dir / canonical_in_container.name
            if not canonical.is_file():
                continue  # check #3 (binary paths) and others already cover this
            committed_instr = cve_dir / (canonical.stem + ".instr.diff")
            committed_markers = cve_dir / (canonical.stem + ".markers.diff")
            if not committed_instr.is_file() or not committed_markers.is_file():
                continue  # check #7 catches the missing-file case
            # Skip staleness check for hand-maintained patches (picker
            # cannot anchor; .instr.diff is intentionally not regen output).
            if _is_manually_maintained(canonical):
                continue

            # Regenerate to a temp dir and compare
            with tempfile.TemporaryDirectory() as td:
                td = Path(td)
                tmp_canonical = td / canonical.name
                shutil.copy(canonical, tmp_canonical)
                generate_for_patch(tmp_canonical, map_size=65536)
                regen_instr = (td / (canonical.stem + ".instr.diff")).read_text(encoding="latin-1")
                regen_markers = (td / (canonical.stem + ".markers.diff")).read_text(encoding="latin-1")
                if regen_instr != committed_instr.read_text(encoding="latin-1"):
                    self.error(bt_path,
                               f"{canonical.stem}.instr.diff is stale "
                               f"(does not match regenerated output)")
                if regen_markers != committed_markers.read_text(encoding="latin-1"):
                    self.error(bt_path,
                               f"{canonical.stem}.markers.diff is stale "
                               f"(does not match regenerated output)")

    def check_output_dir_uniqueness(self, pairs_by_cve: dict[str, list[tuple[Path, dict, str]]]):
        """No two variants in the same CVE should write to the same output_dir."""
        for cve, variants in pairs_by_cve.items():
            output_dirs: dict[str, list[str]] = defaultdict(list)
            for rt_path, rt, variant in variants:
                out_dir = rt.get("corpus", {}).get("output_dir", "")
                if out_dir:
                    output_dirs[out_dir].append(variant)
            for out_dir, variant_list in output_dirs.items():
                if len(variant_list) > 1:
                    self.error(
                        Path(cve),
                        f"output_dir collision: {out_dir!r} used by {variant_list}")

    def run(self) -> bool:
        """Run all checks. Returns True if no errors."""
        pairs = self.find_config_pairs()
        if not pairs:
            print(f"No config pairs found in {self.configs_dir}")
            return True

        print(f"Validating {len(pairs)} config pairs...\n")

        # Group by CVE for output dir uniqueness check
        pairs_by_cve: dict[str, list[tuple[Path, dict, str]]] = defaultdict(list)

        for bt_path, rt_path, variant in pairs:
            # Text-level pre-flight checks (run on raw bytes so the warnings
            # surface even if the file later fails to parse).
            try:
                bt_text = bt_path.read_text(encoding="utf-8")
            except Exception:
                bt_text = ""
            if bt_text:
                text_errs, text_warns = validate_build_config_text(bt_text)
                for e in text_errs:
                    self.error(bt_path, e)
                for w in text_warns:
                    self.warn(bt_path, w)

            try:
                bt = load_toml(bt_path)
            except Exception as e:
                self.error(bt_path, f"failed to parse: {e}")
                continue
            try:
                rt = load_toml(rt_path)
            except Exception as e:
                self.error(rt_path, f"failed to parse: {e}")
                continue

            # Determine CVE directory (parent of variant dir)
            cve_dir = bt_path.parent.parent
            cve_key = rel(cve_dir, self.configs_dir)
            pairs_by_cve[cve_key].append((rt_path, rt, variant))

            self.check_asan_options(rt_path, rt, variant)
            self.check_divergence_rules(rt_path, rt, variant)
            self.check_binary_paths(bt_path, bt, rt_path, rt)
            self.check_harness_map_size(bt_path, bt, rt_path, rt)
            self.check_forkserver_compatibility(bt_path, bt, rt_path, rt)
            self.check_variant_correctness(bt_path, bt, variant)
            self.check_gate_markers(bt_path, bt, rt_path, rt)
            self.check_gate_markers_match_build_runtime(bt_path, bt, rt_path, rt)
            self.check_hunk_coverage(bt_path, bt)

        self.check_output_dir_uniqueness(pairs_by_cve)

        # Print results
        if self.warnings:
            print("─── Warnings ───")
            for w in sorted(self.warnings):
                print(w)
            print()

        if self.errors:
            print("─── Errors ───")
            for e in sorted(self.errors):
                print(e)
            print()

        print(f"Result: {len(self.errors)} errors, {len(self.warnings)} warnings across {len(pairs)} config pairs")
        return len(self.errors) == 0


def main():
    if len(sys.argv) > 1:
        configs_dir = Path(sys.argv[1]).resolve()
    else:
        configs_dir = Path(__file__).parent.resolve()

    validator = ConfigValidator(configs_dir)
    ok = validator.run()
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
