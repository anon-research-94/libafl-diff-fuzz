#!/usr/bin/env python3
"""Build the RQ 3.1 tidy table: one row per patch over the 79-CVE common subset.

Output: data/rq31_table.csv  (474 rows = 79 CVEs x 6 sources).

Size-metric normalization (`normalized_metrics`) mirrors
diff-fuzzer/patch_analysis/analyze_patches.py::analyze_patch (lines 61-88) exactly,
so only `unidiff` is needed here (that module also pulls in datasets/seaborn/etc,
which are irrelevant to building the table).

Semantic outcome counts only the three rules the project treats as real divergences
(cond1_v2_crash, cond3_exit_code, cond4_output_diff). parse_results.py:285 excludes only
cond2_both_crash (BothCrash); v1_signal_killed (V1CrashOnly) is also dropped here but never
appears in any vuln_vs_* record, so excluding it is vacuous (zero impact). See SEC-bench-progress.docx.

Run from anywhere:  .venv/bin/python diff-fuzzer/patch_analysis/build_rq31_table.py
"""
import csv
import json
import math
import os
import sys
from typing import Optional

import unidiff

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIGS = os.path.join(REPO, "configs")
SUMMARY = os.path.join(REPO, "data", "summary_2026-06-11.json")
VALID_DIR = os.path.join(REPO, "diff-fuzzer", "patch_analysis", "validation")
INSTANCE_SUBSETS = os.path.join(REPO, "diff-fuzzer", "instance_subsets", "instance_subsets.json")
OUT_CSV = os.path.join(REPO, "rq3_1", "rq31_table.csv")

CVES = """
exiv2.cve-2017-14859 exiv2.cve-2017-14864 exiv2.cve-2017-18005 exiv2.cve-2020-18899
faad2.cve-2018-20194 faad2.cve-2018-20195 faad2.cve-2018-20362 faad2.cve-2021-32272
gpac.cve-2021-32438 gpac.cve-2021-32439 gpac.cve-2021-32440 gpac.cve-2021-40566
gpac.cve-2021-40575 gpac.cve-2022-2453 gpac.cve-2022-2454 gpac.cve-2022-3178
gpac.cve-2023-0358 gpac.cve-2023-0760 gpac.cve-2023-0770 gpac.cve-2023-0841
gpac.cve-2023-0866 gpac.cve-2023-3291 gpac.cve-2023-42298 gpac.cve-2023-46001
gpac.cve-2023-46927 gpac.cve-2023-46928 gpac.cve-2023-46930 gpac.cve-2023-4721
gpac.cve-2023-4755 gpac.cve-2023-48014 gpac.cve-2023-5586 gpac.cve-2024-0321
gpac.cve-2024-0322 gpac.cve-2024-50665 imagemagick.cve-2017-14400 imagemagick.cve-2018-5246
imagemagick.cve-2018-5247 imagemagick.cve-2018-6405 imagemagick.cve-2019-17541 imagemagick.cve-2021-3962
jq.cve-2023-50246 libarchive.cve-2020-21674 libdwarf.cve-2022-32200 libdwarf.cve-2022-34299
libheif.cve-2023-49460 libheif.cve-2023-49464 libplist.cve-2017-5545 libredwg.cve-2020-21816
libredwg.cve-2020-21827 libredwg.cve-2020-6614 libredwg.cve-2020-6615 libredwg.cve-2021-42586
matio.cve-2019-9036 matio.cve-2019-9037 mruby.cve-2018-10199 mruby.cve-2018-11743
mruby.cve-2018-12248 mruby.cve-2018-12249 mruby.cve-2022-0240 mruby.cve-2022-0326
mruby.cve-2022-0570 mruby.cve-2022-0623 mruby.cve-2022-0631 mruby.cve-2022-0717
mruby.cve-2022-0890 mruby.cve-2022-1201 mruby.cve-2022-1276 mruby.cve-2022-1427
mruby.cve-2022-1934 njs.cve-2022-28049 njs.cve-2022-29780 njs.cve-2022-31306
njs.cve-2022-31307 njs.cve-2022-43284 njs.cve-2023-27727 openjpeg.cve-2016-10507
openjpeg.cve-2016-7445 openjpeg.cve-2021-3575 wabt.cve-2022-43282
""".split()

# source -> (patch file under configs/<project>/<cve>/, vuln_vs_* variant in summary JSON)
SOURCES = {
    "developer":                ("dev_patch.diff",                "vuln_vs_dev"),
    "secbench":                 ("model_patch.diff",              "vuln_vs_secbench"),
    "agenticrepair_gpt-5-mini": ("agenticrepair_gpt-5-mini.diff", "vuln_vs_agentic-5-mini"),
    "agenticrepair_gpt-5.2":    ("agenticrepair_gpt-5.2.diff",    "vuln_vs_agentic-5.2"),
    "smola_gpt-5-mini":         ("smola_gpt-5-mini.diff",         "vuln_vs_smola-5-mini"),
    "smola_gpt-5.2":            ("smola_gpt-5.2.diff",            "vuln_vs_smola-5.2"),
}

# Divergence rules that count as a real semantic difference. parse_results.py:285 excludes
# cond2_both_crash (BothCrash) from "has divergence"; v1_signal_killed (V1CrashOnly) is also
# dropped here but never appears in vuln_vs_* records (vacuous). See SEC-bench-progress.docx.
COUNTED_RULES = ("cond1_v2_crash", "cond3_exit_code", "cond4_output_diff")
COMMENT_PREFIXES = ("/*", "* ", "//")

AGENT_VALIDATION = {
    "agentic-5.2":    "agenticrepair_gpt-5.2_05_20.json",
    "agentic-5-mini": "agenticrepair_gpt-5-mini_05_20.json",
    "smola-5.2":      "smola_gpt-5.2_05_20.json",
    "smola-5-mini":   "smola_gpt-5-mini_05_20.json",
}


def patch_path(instance_id: str, fname: str) -> str:
    """configs/<project>/<project>-YYYY-NNNN/<fname> for an id like 'exiv2.cve-2017-14859'."""
    project, id_num = instance_id.split(".cve")   # 'exiv2', '-2017-14859'
    return os.path.join(CONFIGS, project, project + id_num, fname)


def _is_counted_change_line(line_value: str) -> bool:
    stripped = line_value.strip()
    return stripped != "" and not stripped.startswith(COMMENT_PREFIXES)


def _filtered_hunk(p_hunk: unidiff.Hunk) -> unidiff.Hunk:
    new_hunk = unidiff.Hunk()
    for line in p_hunk:
        if line.is_context or _is_counted_change_line(line.value):
            new_hunk.append(line)
    return new_hunk


def _is_whitespace_only_hunk(hunk: unidiff.Hunk) -> bool:
    removed = [
        (line.value.strip(), line.source_line_no)
        for line in hunk.source_lines()
        if line.is_removed
    ]
    added = [
        (line.value.strip(), line.target_line_no)
        for line in hunk.target_lines()
        if line.is_added
    ]
    return removed == added


def _semantic_hunk(p_hunk: unidiff.Hunk) -> Optional[unidiff.Hunk]:
    new_hunk = _filtered_hunk(p_hunk)
    if not (new_hunk.added or new_hunk.removed):
        return None
    if _is_whitespace_only_hunk(new_hunk):
        return None
    return new_hunk


def _semantic_file(p_file: unidiff.PatchedFile) -> Optional[unidiff.PatchedFile]:
    new_file = unidiff.PatchedFile(source=f"a/{p_file.path}", target=f"b/{p_file.path}")
    for p_hunk in p_file:
        new_hunk = _semantic_hunk(p_hunk)
        if new_hunk is not None:
            new_file.append(new_hunk)
    if not (new_file.added or new_file.removed):
        return None
    return new_file


def normalized_metrics(patch_text: str) -> tuple[int, int, int, int]:
    """(files_edited, num_hunks, loc_added, loc_removed) after dropping comment-only and
    whitespace-only changes. Mirror of analyze_patches.py::analyze_patch (lines 61-88)."""
    updated = unidiff.PatchSet("")
    for p_file in unidiff.PatchSet(patch_text):
        semantic_file = _semantic_file(p_file)
        if semantic_file is not None:
            updated.append(semantic_file)
    return len(updated), sum(len(f) for f in updated), updated.added, updated.removed


def verify_subset() -> None:
    """Guard: 79 == (all 4 agents PoC-resolving, minus no_input_file) intersect
    (all 6 vuln_vs_* records present). Fails loudly if data or the embedded list drift."""
    no_input = set(json.load(open(INSTANCE_SUBSETS))["no_input_file"])

    def agent_pass(fname: str) -> set[str]:
        data = json.load(open(os.path.join(VALID_DIR, fname)))
        return {cve for cve, v in data.items()
                if (v.get("verdict") or v.get("validate_patch")) in ("PASS", "success")}

    validation_pass = set.intersection(*(agent_pass(f) for f in AGENT_VALIDATION.values())) - no_input

    by_variant: dict[str, set[str]] = {v: set() for _, v in SOURCES.values()}
    for r in json.load(open(SUMMARY))["records"]:
        if r["variant"] in by_variant:
            by_variant[r["variant"]].add(f"{r['project']}.{r['cve'].lower()}")
    fuzz_complete = set.intersection(*by_variant.values())

    derived = validation_pass & fuzz_complete
    embedded = set(CVES)
    if derived != embedded:
        sys.exit(f"subset guard FAILED: derived={len(derived)} embedded={len(embedded)} "
                 f"only_in_derived={sorted(derived - embedded)} "
                 f"only_in_embedded={sorted(embedded - derived)}")
    print(f"subset guard OK: validation_pass={len(validation_pass)} "
          f"fuzz_complete={len(fuzz_complete)} intersection={len(derived)}")


def build_rows() -> list[dict]:
    records = json.load(open(SUMMARY))["records"]
    by_key = {(f"{r['project']}.{r['cve'].lower()}", r["variant"]): r for r in records}

    rows = []
    for cve in sorted(CVES):
        for source, (fname, variant) in SOURCES.items():
            path = patch_path(cve, fname)
            with open(path) as f:
                files, hunks, added, removed = normalized_metrics(f.read())

            divergences = by_key[(cve, variant)]["divergences"]
            categories = [k for k in COUNTED_RULES if divergences.get(k, 0) > 0]

            rows.append({
                "cve_id": cve,
                "source": source,
                "files_edited": files,
                "num_hunks": hunks,
                "loc_added": added,
                "loc_removed": removed,
                "log_loc_added": round(math.log1p(added), 6),
                "log_loc_removed": round(math.log1p(removed), 6),
                "div_binary": int(len(categories) > 0),
                "div_diversity": len(categories),
            })
    return rows


def main() -> None:
    verify_subset()
    rows = build_rows()
    if len(rows) != 474:
        sys.exit(f"expected 474 rows (79 x 6), got {len(rows)}")

    with open(OUT_CSV, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

    positives = sum(r["div_binary"] for r in rows)
    print(f"wrote {len(rows)} rows -> {os.path.relpath(OUT_CSV, REPO)}")
    print(f"div_binary positives: {positives}/{len(rows)} ({positives / len(rows) * 100:.1f}%)")


if __name__ == "__main__":
    main()
