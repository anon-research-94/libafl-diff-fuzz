#!/usr/bin/env python
"""Generate vuln_vs_repaired variant configs from the RQ4.2 OpenHands repaired
patches. Wraps configs/create_variant.py; no shared tooling is modified."""
import argparse, hashlib, json, re, subprocess, sys
from pathlib import Path

# arm dir -> (source token, variant dir name). Order = report/column order.
ARMS = [
    ("arm_a_with_fuzzing", "rq4-oh-5.2-fuzz", "vuln_vs_rq4-oh-5.2-fuzz"),
    ("arm_b_without_fuzzing", "rq4-oh-5.2-nofuzz", "vuln_vs_rq4-oh-5.2-nofuzz"),
]
BASE_VARIANT = "vuln_vs_agentic-5.2"

_CAMPAIGN_RE = re.compile(r"__campaign_(.+?)_fuzz_\d+hr$")
_DATE_RE = re.compile(r"(\d{2})[-_](\d{2})$")          # trailing MM-DD / MM_DD
_CVE_RE = re.compile(r"(\d{4}-\d+)$")                   # year-number suffix

# Source-filter: repaired_full.patch is a full-workspace `git diff`, so it can
# capture non-source files (build trees, generated config headers, autotools
# output, PoC inputs, compiled binaries). git apply is atomic, so any one of
# those rejects the whole patch. Keep only real source files.
_SRC_EXT = re.compile(r"\.(c|cc|cpp|cxx|c\+\+|h|hh|hpp|hxx|h\+\+|m|mm|inc)$", re.I)
_GEN_DIR = re.compile(r"(^|/)(build|autom4te\.cache|\.deps|\.libs|CMakeFiles)/")
_GEN_BASE = {
    "config.h", "config.h.in", "svn_version.h", "aclocal.m4", "configure",
    "Makefile", "Makefile.in", "config.guess", "config.sub", "config.status",
    "config.log", "libtool", "ltmain.sh", "INSTALL", "missing", "install-sh",
    "depcomp", "compile", "ar-lib", "test-driver", "stamp-h1",
    "CMakeCache.txt", "cmake_install.cmake",
    "jconfig.h", "jconfigint.h",                 # libjpeg-turbo generated config headers
}
_GEN_SUFFIX = re.compile(r"(_config|_config_private|conf)\.h$")   # opj_config.h, exv_conf.h
_DIFF_HDR = re.compile(r"^diff --git a/(.+?) b/(.+?)\s*$")


def _is_source_path(path: str) -> bool:
    """True for a real source file; False for build trees, generated config
    headers, autotools output, PoC inputs, and binaries."""
    base = path.rsplit("/", 1)[-1]
    if _GEN_DIR.search(path):
        return False
    if base in _GEN_BASE or _GEN_SUFFIX.search(base):
        return False
    return bool(_SRC_EXT.search(path))


def filter_patch_to_source(patch_text: str) -> tuple[str, list[str]]:
    """Keep only per-file diff sections for real source files; drop the rest.
    Returns (filtered_text, dropped_paths). Unparseable headers are kept (so a
    real source change is never lost to a parse miss)."""
    sections: list[tuple[str, list[str]]] = []
    cur: list[str] | None = None
    target = ""
    for ln in patch_text.splitlines(keepends=True):
        if ln.startswith("diff --git "):
            if cur is not None:
                sections.append((target, cur))
            mt = _DIFF_HDR.match(ln)
            target = mt.group(2) if mt else ""   # b/ path; "" => unparseable, keep
            cur = [ln]
        elif cur is not None:
            cur.append(ln)
        # any preamble before the first 'diff --git' is dropped
    if cur is not None:
        sections.append((target, cur))
    kept, dropped = [], []
    for tgt, lines in sections:
        if tgt == "" or _is_source_path(tgt):
            kept.append("".join(lines))
        else:
            dropped.append(tgt)
    return "".join(kept), dropped


def parse_campaign_date(instance_name: str) -> tuple[int, int]:
    """(month, day) from the campaign segment; the date is the TRAILING MM-DD
    so a prefix like 'vva52_06-02' yields (6, 2), not (52, 6)."""
    seg = _CAMPAIGN_RE.search(instance_name)
    if not seg:
        raise ValueError(f"no campaign segment in {instance_name!r}")
    d = _DATE_RE.search(seg.group(1))
    if not d:
        raise ValueError(f"no MM-DD date in campaign segment {seg.group(1)!r}")
    return int(d.group(1)), int(d.group(2))


def split_proj_cve(pc: str) -> tuple[str, str]:
    """'gpac-2023-4682' -> ('gpac', '2023-4682')."""
    m = _CVE_RE.search(pc)
    if not m:
        raise ValueError(f"no CVE id suffix in {pc!r}")
    return pc[:m.start()].rstrip("-"), m.group(1)


def dedup_instances(instance_names: list[str]) -> dict[str, str]:
    """Group by '<proj>-<cve>', keep the newest campaign date; tie-break on the
    lexicographically largest full name for determinism."""
    chosen: dict[str, str] = {}
    for name in instance_names:
        pc = name.split("__", 1)[0]
        key = (parse_campaign_date(name), name)
        if pc not in chosen or key > (parse_campaign_date(chosen[pc]), chosen[pc]):
            chosen[pc] = name
    return chosen


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _hand_maintained_checker(configs_root: Path):
    """Predicate(canonical_patch)->bool from the shared generator's
    MANUALLY_MAINTAINED_PATCHES, so we never clobber hand-fixed .instr/.markers
    on regen. Falls back to always-False if the module isn't importable."""
    try:
        if str(configs_root) not in sys.path:
            sys.path.insert(0, str(configs_root))
        from generate_instrumented_patches import _is_manually_maintained
        return _is_manually_maintained
    except Exception:
        return lambda _p: False


def run_create_variant(create_variant_py: Path, cve_dir: Path, base: str,
                       target: str, variant: str) -> dict:
    """Shell out to create_variant.py (same interpreter, so it stays in the conda
    env). Returns the JSON record it prints on stdout."""
    proc = subprocess.run(
        [sys.executable, str(create_variant_py),
         "--cve-dir", str(cve_dir), "--base-variant", base,
         "--target-patch", target, "--new-variant", variant],
        capture_output=True, text=True)
    out = proc.stdout.strip().splitlines()
    if out:
        try:
            return json.loads(out[-1])
        except json.JSONDecodeError:
            pass
    return {"variant": f"{cve_dir.name}/{variant}", "status": "error",
            "reason": f"create_variant rc={proc.returncode}: {proc.stderr.strip()[:200]}",
            "marker_count": 0}


def _report_md(report: dict, arms=ARMS) -> str:
    lines = ["# RQ4.2 repaired-config generation report", ""]
    t = report["totals"]
    lines.append(f"- CVEs: {report['n_cves']}  |  arms attempted: {t['attempted']}")
    lines.append(f"- created: {t['created']}  skipped_markers0: {t['skipped_markers0']}  "
                 f"missing_patch: {t['missing_patch']}  error: {t['error']}  "
                 f"no_source_after_filter: {t.get('no_source_after_filter', 0)}")
    lines.append(f"- identical-arm CVEs: {t['identical_arms']}  |  "
                 f"non-source files dropped (build/PoC/generated): {t.get('dropped_files', 0)}")
    lines.append("")
    lines.append("| CVE | kept campaign | arm | token | status | markers | dropped |")
    lines.append("|-----|---------------|-----|-------|--------|---------|---------|")
    for pc in sorted(report["cves"]):
        row = report["cves"][pc]
        for arm_dir, token, _variant in arms:
            a = row["arms"][token]
            lines.append(f"| {pc} | {row['kept_date']} | {arm_dir} | {token} | "
                         f"{a['status']} | {a['marker_count']} | {a.get('dropped', '-')} |")
    non_created = [(pc, tok, a["status"], a["reason"])
                   for pc, row in sorted(report["cves"].items())
                   for tok, a in row["arms"].items() if a["status"] != "created"]
    if non_created:
        lines += ["", "## Non-created arms (need follow-up)", ""]
        for pc, tok, st, reason in non_created:
            lines.append(f"- {pc} / {tok}: **{st}** — {reason}")
    return "\n".join(lines) + "\n"


def generate(instances_dir: Path, configs_root: Path, out_dir: Path,
             create_variant_py: Path, dry_run: bool, exclude=frozenset(),
             arms=ARMS) -> dict:
    names = [p.name for p in instances_dir.iterdir() if p.is_dir()]
    chosen = dedup_instances(names)
    # Drop CVEs to skip (e.g. cross-batch overlaps already configured elsewhere).
    chosen = {pc: inst for pc, inst in chosen.items() if pc not in set(exclude)}
    is_hand_maintained = _hand_maintained_checker(configs_root)
    totals = dict(attempted=0, created=0, skipped_markers0=0, missing_patch=0,
                  error=0, identical_arms=0)
    cves: dict[str, dict] = {}
    manifest: dict[str, dict] = {}
    subset_lines: list[str] = []

    for pc in sorted(chosen):
        inst_name = chosen[pc]
        proj, cve = split_proj_cve(pc)
        cve_dir = configs_root / proj / pc
        month, day = parse_campaign_date(inst_name)
        row = {"kept_instance": inst_name, "kept_date": f"{month:02d}-{day:02d}",
               "arms": {}, "identical_arms": False}
        manifest[pc] = {"kept_instance": inst_name, "arms": {}}
        subset_lines.append(f"{proj}.cve-{cve}")
        shas = {}
        for arm_dir, token, variant in arms:
            totals["attempted"] += 1
            src = instances_dir / inst_name / arm_dir / "repaired_full.patch"
            if not src.is_file():
                row["arms"][token] = {"status": "missing_patch",
                                      "reason": f"no {src}", "marker_count": 0}
                totals["missing_patch"] += 1
                continue
            shas[token] = _sha256(src)
            manifest[pc]["arms"][token] = {"source": str(src), "sha256": shas[token]}
            if dry_run:
                row["arms"][token] = {"status": "dry_run", "reason": "",
                                      "marker_count": 0}
                continue
            # Idempotent: clear stale plain/instr/markers so they regenerate.
            # Hand-maintained patches keep their (hand-fixed) .instr/.markers —
            # create_variant's _ensure_instr preserves existing markers, and the
            # shared generator skips regen for MANUALLY_MAINTAINED entries.
            hand = bool(is_hand_maintained(cve_dir / f"{token}.diff"))
            clear_suffixes = (".diff",) if hand else (".diff", ".instr.diff", ".markers.diff")
            for suffix in clear_suffixes:
                stale = cve_dir / f"{token}{suffix}"
                if stale.exists():
                    stale.unlink()
            # repaired_full.patch is a full-workspace diff; curate to source only.
            filtered, dropped = filter_patch_to_source(src.read_bytes().decode("latin-1"))
            manifest[pc]["arms"][token]["dropped_nonsource"] = dropped
            if not filtered.strip():
                row["arms"][token] = {"status": "no_source_after_filter",
                                      "reason": f"all {len(dropped)} files non-source",
                                      "marker_count": 0, "dropped": len(dropped)}
                totals["no_source_after_filter"] = totals.get("no_source_after_filter", 0) + 1
                continue
            (cve_dir / f"{token}.diff").write_text(filtered, encoding="latin-1")
            rec = run_create_variant(create_variant_py, cve_dir, BASE_VARIANT,
                                     f"{token}.diff", variant)
            row["arms"][token] = {"status": rec["status"],
                                  "reason": rec.get("reason", ""),
                                  "marker_count": rec.get("marker_count", 0),
                                  "dropped": len(dropped),
                                  "hand_maintained": hand}
            totals[rec["status"]] = totals.get(rec["status"], 0) + 1
            totals["dropped_files"] = totals.get("dropped_files", 0) + len(dropped)
        if len(shas) == 2 and len(set(shas.values())) == 1:
            row["identical_arms"] = True
            totals["identical_arms"] += 1
        cves[pc] = row

    report = {"n_cves": len(chosen), "totals": totals, "cves": cves}
    if not dry_run:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "subset_rq42_repaired.txt").write_text("\n".join(subset_lines) + "\n")
        (out_dir / "dedup_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        (out_dir / "generation_report.jsonl").write_text(
            "".join(json.dumps({"cve": pc, **cves[pc]}) + "\n" for pc in sorted(cves)))
        (out_dir / "generation_report.md").write_text(_report_md(report, arms))
    return report


def main():
    here = Path(__file__).resolve()
    repo_root = here.parents[2]            # rq42_repaired -> diff-fuzzer -> repo root
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--instances", required=True, type=Path)
    ap.add_argument("--configs-root", type=Path, default=repo_root / "configs")
    ap.add_argument("--out-dir", type=Path, default=here.parent)
    ap.add_argument("--exclude", default="",
                    help="comma-separated <proj>-<cve> dirs to skip (e.g. cross-batch overlaps)")
    # Arm/token scheme — defaults match the original rounds (arm_a_*/arm_b_*). Later
    # rounds use flat `with_fuzzing`/`without_fuzzing` dirs and a distinct token base.
    ap.add_argument("--arm-with", default="arm_a_with_fuzzing",
                    help="instance subdir for the with-fuzzing repair")
    ap.add_argument("--arm-without", default="arm_b_without_fuzzing",
                    help="instance subdir for the without-fuzzing repair")
    ap.add_argument("--token-base", default="rq4-oh-5.2",
                    help="token base; arms become <base>-fuzz / <base>-nofuzz")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    create_variant_py = a.configs_root / "create_variant.py"
    exclude = {x.strip() for x in a.exclude.split(",") if x.strip()}
    arms = [(a.arm_with, f"{a.token_base}-fuzz", f"vuln_vs_{a.token_base}-fuzz"),
            (a.arm_without, f"{a.token_base}-nofuzz", f"vuln_vs_{a.token_base}-nofuzz")]
    report = generate(a.instances.resolve(), a.configs_root.resolve(),
                      a.out_dir.resolve(), create_variant_py, a.dry_run, exclude, arms)
    print(json.dumps(report["totals"], indent=2))
    sys.exit(0)


if __name__ == "__main__":
    main()
