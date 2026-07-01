#!/usr/bin/env python3
"""parse_regression_results.py — Docker-free, read-only interpreter that turns
the regression runner's raw output into a vuln-vs-patched regression report plus
a cross-patch safety ranking.

Tier 1 (project-agnostic core) walks `regression-results/`, reads each run's
`result.json`, and compares runs. Tier 2 (extractors.py) names failing tests for
a finer diff; missing extraction degrades to count- then exit-code comparison.
"""
from __future__ import annotations
import argparse
import datetime as dt
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from extractors import extract, NormalizedResult


def compare_results(vuln: NormalizedResult, patched: NormalizedResult) -> dict:
    """Diff a vuln run against a patched run. Prefer named-failure set diff;
    fall back to failed-count delta. regression = fails on patched, not on vuln."""
    notes: list[str] = []
    if vuln.failures is not None and patched.failures is not None:
        regressions = sorted(patched.failures - vuln.failures)
        improvements = sorted(vuln.failures - patched.failures)
        common = len(vuln.failures & patched.failures)
        confidence = "high"
        vt, pt = vuln.counts.get("total"), patched.counts.get("total")
        if vt is not None and pt is not None and vt != pt:
            confidence = "low"
            notes.append(f"test totals differ (vuln={vt}, patched={pt}); "
                         "same-suite assumption may be violated")
        return {"method": "failures", "regressions": regressions,
                "improvements": improvements, "regression_count": len(regressions),
                "improvement_count": len(improvements), "common_failures": common,
                "confidence": confidence, "notes": notes}

    vf, pf = vuln.counts.get("failed"), patched.counts.get("failed")
    if vf is not None and pf is not None:
        return {"method": "counts", "regressions": None, "improvements": None,
                "regression_count": max(0, pf - vf),
                "improvement_count": max(0, vf - pf),
                "common_failures": None, "confidence": "low",
                "notes": ["count-only comparison (failing tests not individually named)"]}

    return {"method": "none", "regressions": None, "improvements": None,
            "regression_count": 0, "improvement_count": 0, "common_failures": None,
            "confidence": "none", "notes": ["insufficient data to compare"]}


# ── discovery ─────────────────────────────────────────────────────────────────

@dataclass
class RunRecord:
    project: str
    cve: str
    code: str
    patch_stem: str
    instrumentation: str
    build: str
    status: str
    run_dir: Path

    @property
    def cell(self) -> tuple:
        return (self.code, self.patch_stem, self.instrumentation, self.build)


def discover_runs(results_root: Path) -> list[RunRecord]:
    """One RunRecord per cell (latest run dir wins, sorted by dir name)."""
    results_root = Path(results_root)
    by_cell: dict[tuple, RunRecord] = {}
    for rj in results_root.glob("*/*/*/*/result.json"):
        try:
            d = json.loads(rj.read_text())
        except (ValueError, OSError):
            continue
        rec = RunRecord(d.get("project", ""), d.get("cve", ""), d.get("code", ""),
                        d.get("patch_stem", "none"), d.get("instrumentation", "clean"),
                        d.get("build", ""), d.get("status", ""), rj.parent)
        key = (rec.project, rec.cve) + rec.cell
        cur = by_cell.get(key)
        if cur is None or rec.run_dir.name > cur.run_dir.name:
            by_cell[key] = rec
    return sorted(by_cell.values(),
                  key=lambda r: (r.project, r.cve, r.patch_stem, r.build, r.instrumentation))


# Only runs that produced test results are comparable; skipped/errored runs carry
# no data and must not create spurious diffs (e.g. a skipped fuzzer cell).
_DATA_BEARING = {"pass", "fail"}


# ── per-CVE comparison + cross-patch ranking ──────────────────────────────────

def compare_cve(records: list[RunRecord], project: str, cve: str) -> dict:
    """For each patched run, diff it against the vuln run at the same
    (instrumentation, build); rank patches by fewest regressions per axis."""
    full = [r for r in records if r.project == project and r.cve == cve]
    group = [r for r in full if r.status in _DATA_BEARING]
    vuln = {(r.instrumentation, r.build): r for r in group if r.code == "vuln"}
    patched = [r for r in group if r.code == "patched"]

    comparisons = []
    for pr_rec in patched:
        base = vuln.get((pr_rec.instrumentation, pr_rec.build))
        if base is None:
            continue
        diff = compare_results(extract(project, base.run_dir),
                               extract(project, pr_rec.run_dir))
        comparisons.append({"patch": pr_rec.patch_stem,
                            "instrumentation": pr_rec.instrumentation,
                            "build": pr_rec.build, **diff})

    # Surface patched cells that ran but produced no comparable data (build/run
    # failed) so a non-building patch isn't silently dropped from the ranking.
    # "skipped" is an intended no-op (unsupported build mode), not a failure.
    evaluated = {(c["patch"], c["instrumentation"], c["build"]) for c in comparisons}
    excluded = [{"patch": r.patch_stem, "instrumentation": r.instrumentation,
                 "build": r.build, "status": r.status}
                for r in full
                if r.code == "patched" and r.status not in _DATA_BEARING
                and r.status != "skipped"
                and (r.patch_stem, r.instrumentation, r.build) not in evaluated]

    ranking: dict[tuple, list] = {}
    for c in comparisons:
        ranking.setdefault((c["instrumentation"], c["build"]), []).append(c)
    for axis in ranking:
        ranking[axis].sort(key=lambda c: (c["regression_count"], c["patch"]))

    return {"project": project, "cve": cve, "comparisons": comparisons,
            "ranking": ranking, "excluded": excluded}


# ── opportunistic fidelity comparisons ────────────────────────────────────────

def fidelity_comparisons(records: list[RunRecord], project: str, cve: str) -> list[dict]:
    """native-vs-fuzzer (same code,patch,instr) and clean-vs-instrumented
    (same code,patch,build), computed only where both sides exist."""
    group = [r for r in records if r.project == project and r.cve == cve
             and r.status in _DATA_BEARING]
    out = []
    by = {r.cell: r for r in group}

    for r in group:
        code, patch, instr, build = r.cell
        if build == "native":
            other = by.get((code, patch, instr, "fuzzer"))
            if other:
                out.append({"axis": "native_vs_fuzzer", "code": code, "patch": patch,
                            "instrumentation": instr,
                            **compare_results(extract(project, r.run_dir),
                                              extract(project, other.run_dir))})
        if instr == "clean":
            other = by.get((code, patch, "instrumented", build))
            if other:
                out.append({"axis": "clean_vs_instrumented", "code": code, "patch": patch,
                            "build": build,
                            **compare_results(extract(project, r.run_dir),
                                              extract(project, other.run_dir))})
    return out


# ── report assembly ───────────────────────────────────────────────────────────

def build_report(results_root: Path) -> dict:
    records = discover_runs(results_root)
    cve_keys = sorted({(r.project, r.cve) for r in records})
    cves = []
    for project, cve in cve_keys:
        cmp = compare_cve(records, project, cve)
        fid = fidelity_comparisons(records, project, cve)
        ranking_table = [{"instrumentation": k[0], "build": k[1], "ranked": v}
                         for k, v in cmp["ranking"].items()]
        cves.append({"project": project, "cve": cve,
                     "comparisons": cmp["comparisons"],
                     "ranking_table": ranking_table,
                     "excluded": cmp["excluded"],
                     "fidelity": fid})
    return {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "results_root": str(Path(results_root).resolve()),
        "summary": {"total_cves": len(cve_keys),
                    "total_projects": len({p for p, _ in cve_keys})},
        "cves": cves,
    }


# ── human table ───────────────────────────────────────────────────────────────

def render_table(report: dict, detailed: bool = False) -> str:
    """default → regressions per (cve,patch) + cross-patch ranking;
    detailed → full symmetric diff + fidelity comparisons."""
    lines: list[str] = []
    for cve in report["cves"]:
        lines.append(f"== {cve['project']} {cve['cve']} ==")
        for rt in cve["ranking_table"]:
            lines.append(f"  [{rt['instrumentation']}/{rt['build']}] cross-patch ranking "
                         "(fewest regressions first):")
            for r in rt["ranked"]:
                lines.append(f"    {r['regression_count']:>3} regressions  {r['patch']}")
        for c in cve["comparisons"]:
            flag = "" if c["confidence"] == "high" else f"  (confidence={c['confidence']})"
            lines.append(f"  patch={c['patch']} [{c['instrumentation']}/{c['build']}]: "
                         f"{c['regression_count']} regressions{flag}")
            if detailed:
                if c.get("regressions"):
                    lines.append(f"      regressed: {', '.join(c['regressions'])}")
                if c.get("improvements"):
                    lines.append(f"      improved:  {', '.join(c['improvements'])}")
                for n in c.get("notes", []):
                    lines.append(f"      note: {n}")
        for e in cve.get("excluded", []):
            lines.append(f"  patch={e['patch']} [{e['instrumentation']}/{e['build']}]: "
                         f"NOT EVALUATED (build/run {e['status']})")
        if detailed and cve["fidelity"]:
            lines.append("  fidelity:")
            for f in cve["fidelity"]:
                # same-code build comparison: total divergence, with +reg/-impr breakdown
                diff = f["regression_count"] + f["improvement_count"]
                lines.append(f"    {f['axis']} patch={f['patch']}: {diff} differ "
                             f"(+{f['regression_count']}/-{f['improvement_count']})")
    return "\n".join(lines) + "\n"


# ── CLI ───────────────────────────────────────────────────────────────────────

def default_results_root() -> Path:
    """Mirror regression_run.results_root(): $DFW_REGRESSION_RESULTS_ROOT, else
    <differential-fuzzing>/regression-results, derived via git-common-dir so it
    stays correct when invoked from a linked worktree."""
    env = os.environ.get("DFW_REGRESSION_RESULTS_ROOT")
    if env:
        return Path(env)
    repo = Path(__file__).resolve().parent.parent       # diff-fuzzer/
    try:
        common = subprocess.run(["git", "rev-parse", "--git-common-dir"], cwd=repo,
                                capture_output=True, text=True, check=True).stdout.strip()
        main_repo = Path(common).resolve().parent       # .../libafl-diff-fuzz
        return main_repo.parent / "regression-results"  # .../differential-fuzzing
    except Exception:  # noqa: BLE001 — fall back outside a git tree
        return repo.parent.parent / "regression-results"


def parse_args(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Interpret regression-runner results.")
    p.add_argument("--input", type=Path, default=None,
                   help="results root (default: $DFW_REGRESSION_RESULTS_ROOT or sibling)")
    p.add_argument("--output", type=Path, default=None, help="write JSON report here")
    p.add_argument("--detailed", action="store_true", help="verbose table")
    return p.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    root = args.input or default_results_root()
    if not Path(root).is_dir():
        print(f"[error] results root not found: {root}", file=sys.stderr)
        return 1
    report = build_report(root)
    if args.output:
        Path(args.output).write_text(json.dumps(report, indent=2, default=list) + "\n")
    print(render_table(report, detailed=args.detailed))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
