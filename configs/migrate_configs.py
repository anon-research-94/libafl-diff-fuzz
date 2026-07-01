"""One-shot Phase 1.5 config migration.

Updates every build_config.toml and runtime_config.toml in the configs tree:
  - Strips [[instrumentation_v1]], [[instrumentation_v2]] blocks
  - Strips pre_inject_transforms (anywhere it appears)
  - Replaces `[gate] markers = [...]` with `[gate] marker_count = N`
  - Leaves all other sections untouched

This is a one-shot script.  After it runs successfully, it can stay in the
repo as documentation of the migration but should not be re-invoked.

Usage:
  migrate_configs.py <configs_dir>           # dry-run + summary
  migrate_configs.py --apply <configs_dir>   # actually rewrite files
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from patch_hunks import count_markers


# Variant directory -> list of canonical patches it applies.  Used to compute
# marker_count for each variant's runtime_config.
def patches_for_variant(variant: str) -> list[str]:
    """Return canonical patch filenames applied by this variant.

    `_cond4` alt-variants (compare_stdout / output_diff rules) share the
    parent variant's build, so they get the same marker set.  Strip the
    suffix before resolving.
    """
    if variant.endswith("_cond4"):
        variant = variant[:-len("_cond4")]
    if variant == "vuln_vs_dev":
        return ["dev_patch.diff"]
    if variant == "vuln_vs_secbench":
        return ["model_patch.diff"]
    if variant == "vuln_vs_agentic-5.2":
        return ["agenticrepair_gpt-5.2.diff"]
    if variant == "vuln_vs_agentic-5-mini":
        return ["agenticrepair_gpt-5-mini.diff"]
    if variant in ("vuln_vs_agent", "vuln_vs_agentic"):
        # legacy variant names; treat same as 5.2 if present
        return ["agenticrepair_gpt-5.2.diff"]
    if variant == "dev_vs_secbench":
        return ["dev_patch.diff", "model_patch.diff"]
    if variant == "dev_vs_agentic-5.2":
        return ["dev_patch.diff", "agenticrepair_gpt-5.2.diff"]
    if variant == "dev_vs_agentic-5-mini":
        return ["dev_patch.diff", "agenticrepair_gpt-5-mini.diff"]
    return []


# A line is a TOML section header iff it begins at column 0 with `[`.  Used
# both to detect the start of an [[instrumentation_v*]] block and to find
# where one ends (the next top-level header line).  We can't use a single
# regex with `[^\[]*` because `after = "...["` string values legitimately
# contain `[` characters and the greedy form swallows everything up to that.
_INSTR_HEADER_RE = re.compile(r"^\[\[instrumentation_v[12]\]\]\s*$")
_TOML_HEADER_LINE_RE = re.compile(r"^\[")

# Matches a `[gate]` block's `markers = [...]` line (single-line array form).
# Multi-line form is handled by a state machine below.
_GATE_MARKERS_SINGLE_LINE_RE = re.compile(
    r"^markers\s*=\s*\[[^\]]*\]\s*\n",
    re.MULTILINE,
)


def strip_instrumentation_blocks(text: str) -> str:
    """Remove all [[instrumentation_v1]] and [[instrumentation_v2]] blocks.

    Line-oriented: when we see `[[instrumentation_v1|v2]]` at column 0, drop
    that line plus all following lines until we hit either EOF or another
    line starting with `[` at column 0 (which begins the next section).  This
    correctly handles `after = "...["` values containing `[` characters in
    string literals, which a naive `[^\\[]*` regex would mis-anchor on.
    """
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if _INSTR_HEADER_RE.match(line):
            # Drop header + body
            i += 1
            while i < len(lines) and not _TOML_HEADER_LINE_RE.match(lines[i]):
                i += 1
            continue
        out.append(line)
        i += 1
    return "".join(out)


def strip_pre_inject_transforms(text: str) -> str:
    """Remove `pre_inject_transforms = [...]` lines.  Handles multi-line
    array values by scanning for balanced brackets."""
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.lstrip().startswith("pre_inject_transforms"):
            # Skip until brackets balanced
            depth = line.count("[") - line.count("]")
            i += 1
            while i < len(lines) and depth > 0:
                depth += lines[i].count("[") - lines[i].count("]")
                i += 1
            continue
        out.append(line)
        i += 1
    return "".join(out)


def replace_gate_markers_with_count(text: str, marker_count: int) -> str:
    """Replace the gate.markers = [...] line with marker_count = N.

    Only operates inside a `[gate]` section.  If no `markers = [...]` line is
    found, inserts `marker_count = N` after the [gate] header (idempotent for
    re-runs)."""
    # Find the [gate] section bounds
    gate_match = re.search(r"^\[gate\]\s*$", text, re.MULTILINE)
    if gate_match is None:
        return text  # no gate section; leave alone

    start = gate_match.end()
    # Find the next [section] header or EOF
    next_hdr = re.search(r"^\[", text[start:], re.MULTILINE)
    end = start + next_hdr.start() if next_hdr else len(text)
    gate_body = text[start:end]

    # Drop existing markers = [...] and marker_count = N lines
    gate_body = _GATE_MARKERS_SINGLE_LINE_RE.sub("", gate_body)
    gate_body = re.sub(r"^marker_count\s*=.*\n", "", gate_body, flags=re.MULTILINE)

    # Insert marker_count at the top of the body
    new_body = f"\nmarker_count = {marker_count}\n" + gate_body.lstrip("\n")
    return text[:start] + new_body + text[end:]


def migrate_build_config(path: Path, apply: bool) -> tuple[int, str]:
    """Strip instrumentation blocks + pre_inject_transforms from a build_config.

    Returns (lines_removed, new_text) for dry-run reporting."""
    orig = path.read_text(encoding="utf-8")
    new = strip_instrumentation_blocks(orig)
    new = strip_pre_inject_transforms(new)
    # Collapse runs of 3+ blank lines that result from block removal
    new = re.sub(r"\n{3,}", "\n\n", new)
    if apply and new != orig:
        path.write_text(new, encoding="utf-8")
    return (orig.count("\n") - new.count("\n"), new)


def migrate_runtime_config(path: Path, cve_dir: Path, apply: bool) -> tuple[int, str]:
    """Replace gate.markers with gate.marker_count in a runtime_config."""
    variant = path.parent.name  # e.g. "vuln_vs_dev"
    patches = patches_for_variant(variant)
    total_markers = 0
    for canonical_name in patches:
        markers_file = cve_dir / (canonical_name.removesuffix(".diff") + ".markers.diff")
        if markers_file.is_file():
            total_markers += count_markers(markers_file.read_text(encoding="latin-1"))

    orig = path.read_text(encoding="utf-8")
    new = replace_gate_markers_with_count(orig, total_markers)
    if apply and new != orig:
        path.write_text(new, encoding="utf-8")
    return (total_markers, new)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("configs_dir", help="Path to configs/ directory")
    ap.add_argument("--apply", action="store_true",
                    help="Actually rewrite files (default: dry-run)")
    args = ap.parse_args()

    configs_dir = Path(args.configs_dir).resolve()
    build_configs = list(configs_dir.rglob("build_config.toml"))
    runtime_configs = list(configs_dir.rglob("runtime_config.toml"))

    print(f"Found {len(build_configs)} build_configs, {len(runtime_configs)} runtime_configs")
    print(f"Mode: {'APPLY' if args.apply else 'DRY-RUN'}")
    print()

    total_lines_removed = 0
    for bp in build_configs:
        lines_changed, _ = migrate_build_config(bp, args.apply)
        total_lines_removed += lines_changed

    for rp in runtime_configs:
        cve_dir = rp.parent.parent  # configs/<proj>/<cve>/<variant>/runtime -> up 2
        count, _ = migrate_runtime_config(rp, cve_dir, args.apply)
        print(f"{rp.relative_to(configs_dir)}: marker_count = {count}")

    print()
    print(f"build_configs: {total_lines_removed} lines removed total")


if __name__ == "__main__":
    main()
