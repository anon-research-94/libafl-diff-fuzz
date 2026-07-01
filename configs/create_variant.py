#!/usr/bin/env python3
"""Derive a new variant config dir for a CVE from a same-comparison-base sibling.

A variant differs from its sibling only in: build_config [source] patch_file
(+ patch_file_v1 for compound dev_vs_*), runtime_config [corpus] output_dir,
[gate] marker_count, the divergence-rule set, and the header comment. Everything
else (binary, build system, args, asan, file_extension, seeds, map_size) is
copied verbatim from the base variant.

The base variant must share the comparison base: a vuln_vs_* base for a new
vuln_vs_* variant (no v1_signal_killed rule), a dev_vs_* base for a new
dev_vs_* variant (has v1_signal_killed). That guarantees the rule set is
correct by construction.

Returns a record dict: {"variant","status","reason","marker_count"} where
status in {"created","skipped_markers0","error"}.
"""
import argparse, json, re, subprocess, sys
from pathlib import Path
from typing import Optional

CONFIGS = Path(__file__).resolve().parent
GEN = CONFIGS / "generate_instrumented_patches.py"

_MARKER_LINE_RE = re.compile(r'^\+if \(__dfw_bitmap\) __dfw_bitmap\[\d+\] = 1; /\* (PATCH_\d+) \*/$')

# Characters/sequences that indicate a clean C statement boundary at end of line
_CLEAN_STATEMENT_END = (';', '}', '{', '*/', ':')


def check_markers_diff_placement(diff_text: str) -> list[str]:
    """Heuristic: warn if a marker line lands at a non-statement-boundary
    position in C source, which would cause a parse error at compile time
    (the W4 PATCH_1/PATCH_7 class of bug).

    A marker line is suspicious if the preceding non-blank context line
    does NOT end with one of: ';', '}', '{', '*/', ':'.

    Examples that warn:
      `register const unsigned char` (bare type, multi-line declaration)
      `*p,` (continued declaration with comma)
      `if (cond)` (single-statement if without braces — marker would break it)

    Examples that DO NOT warn:
      `foo();` (statement boundary)
      `}` (block end)
      `{` (block start)

    Heuristic — false positives possible (e.g., multi-line function calls
    spanning many lines), but reliable for the W4 patterns. Caller treats
    warnings as informational, not errors.

    Returns list of warning strings (empty if no issues found)."""
    warnings: list[str] = []
    lines = diff_text.splitlines()
    for i, line in enumerate(lines):
        m = _MARKER_LINE_RE.match(line)
        if not m:
            continue
        patch_id = m.group(1)
        # Walk backward to the closest non-blank context line
        prev_ctx = None
        for j in range(i - 1, -1, -1):
            cand = lines[j]
            if not cand.startswith((' ', '+', '-')):
                break  # hunk header or non-content line
            content = cand[1:].rstrip()
            if not content:
                continue
            prev_ctx = content
            break
        if prev_ctx is None:
            continue
        # Preprocessor directives (`#define`, `#ifdef`, etc.) and line-continuation
        # lines (trailing `\`) are not C statements — markers placed after them
        # are tokenized into the next logical line, so don't warn.
        if prev_ctx.lstrip().startswith('#') or prev_ctx.rstrip().endswith('\\'):
            continue
        # Strip trailing C-line comments (// ... or /* ... */) for the boundary check
        # so we don't false-positive on `foo(); // comment`
        ctx_no_comment = re.sub(r'\s*//.*$', '', prev_ctx)
        ctx_no_comment = re.sub(r'\s*/\*.*?\*/\s*$', '', ctx_no_comment).rstrip()
        if not ctx_no_comment:
            continue
        if not ctx_no_comment.endswith(_CLEAN_STATEMENT_END):
            warnings.append(
                f"marker {patch_id} appears to land at a non-statement-boundary: "
                f"preceding line {ctx_no_comment[-60:]!r} doesn't end with ';', '}}', '{{', '*/', or ':'. "
                f"Build may fail with 'expected identifier' or 'use of undeclared identifier'. "
                f"Consider using pre_inject_transforms in build_config to manufacture a clean insertion point."
            )
    return warnings


def _ensure_instr(cve_dir: Path, canonical: str) -> int:
    """Generate <canonical>.instr.diff/.markers.diff next to the canonical patch
    if missing; return the marker count. The generator (single-patch mode) always
    emits canonical map_size=65536 offsets and IGNORES map size — build_harness
    rewrites offsets per-variant at apply time. The marker COUNT is offset-
    independent, so counting `__dfw_bitmap[` occurrences is correct regardless."""
    canon = cve_dir / canonical
    markers = cve_dir / f"{Path(canonical).stem}.markers.diff"
    if not markers.exists():
        subprocess.run([sys.executable, str(GEN), str(canon)],
                       check=True, stdout=subprocess.DEVNULL)
    if not markers.exists():
        return 0
    markers_text = markers.read_text(encoding="latin-1")
    # Heuristic pre-flight: surface W4-class mid-declaration markers before build.
    for w in check_markers_diff_placement(markers_text):
        print(f"  ⚠ WARNING: {w}", file=sys.stderr)
    return len(re.findall(r"__dfw_bitmap\[", markers_text))

def _findings_suffix(new_variant_name: str) -> str:
    # vuln_vs_smola-5-mini -> libafl-findings-vuln-smola-5-mini
    base, _, patch = new_variant_name.partition("_vs_")
    return f"libafl-findings-{base}-{patch}"

def create_variant(cve_dir: Path, base_variant_dir: Path, target_patch: str,
                   new_variant_name: str, patch_v1: Optional[str], dest_dir: Path) -> dict:
    rec = {"variant": f"{cve_dir.name}/{new_variant_name}", "status": "error",
           "reason": "", "marker_count": 0}
    bc_path = base_variant_dir / "build_config.toml"
    rc_path = base_variant_dir / "runtime_config.toml"
    if not bc_path.is_file() or not rc_path.is_file():
        rec["reason"] = f"base variant '{base_variant_dir.name}' has no build/runtime config"
        return rec
    bc = bc_path.read_text()
    rc = rc_path.read_text()

    # marker_count = markers from the patch(es) this variant applies. map_size is
    # NOT needed here (see _ensure_instr); the base runtime_config already carries
    # the correct map_size and is copied verbatim.
    total_markers = _ensure_instr(cve_dir, target_patch)
    if patch_v1 is not None:
        total_markers += _ensure_instr(cve_dir, patch_v1)
    if total_markers == 0:
        rec["status"] = "skipped_markers0"
        rec["reason"] = f"{target_patch} produced 0 instrumentable markers"
        return rec

    # ---- build_config: swap patch_file (+ patch_file_v1 for compound) ----
    bc = re.sub(r'^(\s*patch_file\s*=\s*)"[^"]*"',
                rf'\g<1>"/testcase/{target_patch}"', bc, count=1, flags=re.MULTILINE)
    if patch_v1 is not None:
        if re.search(r"^\s*patch_file_v1\s*=", bc, re.MULTILINE):
            bc = re.sub(r'^(\s*patch_file_v1\s*=\s*)"[^"]*"',
                        rf'\g<1>"/testcase/{patch_v1}"', bc, count=1, flags=re.MULTILINE)
        else:
            bc = re.sub(r'^(\s*patch_file\s*=\s*"[^"]*"\s*)$',
                        rf'\g<1>\npatch_file_v1 = "/testcase/{patch_v1}"',
                        bc, count=1, flags=re.MULTILINE)

    # ---- runtime_config: output_dir + marker_count + header comment ----
    rc = re.sub(r'^(\s*output_dir\s*=\s*)"[^"]*"',
                rf'\g<1>"/testcase/{_findings_suffix(new_variant_name)}"',
                rc, count=1, flags=re.MULTILINE)
    rc = re.sub(r'^(\s*marker_count\s*=\s*)\d+',
                rf'\g<1>{total_markers}', rc, count=1, flags=re.MULTILINE)
    # Replace the first comment line (line 1 or 2) with a variant header.
    rc = re.sub(r'\A(#[^\n]*\n)',
                f"# {cve_dir.name} {new_variant_name}: v1 vs v2 = "
                f"{new_variant_name.replace('_vs_', ' / ')}\n",
                rc, count=1)

    dest_dir.mkdir(parents=True, exist_ok=True)
    (dest_dir / "build_config.toml").write_text(bc)
    (dest_dir / "runtime_config.toml").write_text(rc)
    rec["status"] = "created"
    rec["marker_count"] = total_markers
    return rec

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cve-dir", required=True, type=Path)
    ap.add_argument("--base-variant", required=True, help="sibling variant dir name")
    ap.add_argument("--target-patch", required=True, help="canonical .diff filename")
    ap.add_argument("--new-variant", required=True, help="new variant dir name")
    ap.add_argument("--patch-v1", default=None, help="canonical .diff for v1 (compound dev_vs_*)")
    ap.add_argument("--record", type=Path, default=None, help="append JSON record to this file")
    a = ap.parse_args()
    cve_dir = a.cve_dir.resolve()
    rec = create_variant(cve_dir, cve_dir / a.base_variant, a.target_patch,
                         a.new_variant, a.patch_v1, cve_dir / a.new_variant)
    print(json.dumps(rec))
    if a.record:
        with a.record.open("a") as f:
            f.write(json.dumps(rec) + "\n")
    sys.exit(0 if rec["status"] in ("created", "skipped_markers0") else 1)

if __name__ == "__main__":
    main()
