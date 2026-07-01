#!/usr/bin/env python3
"""regression_batch.py — expand a CVE list into a vuln + all-patches x {native,
fuzzer} job matrix and run them through regression_run.py with a rolling
concurrency window. Generates runs for the interpreter; decides nothing itself.
"""
from __future__ import annotations
import argparse
import concurrent.futures
import datetime as dt
import fnmatch
import json
import subprocess
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

import regression_run  # reuse derive_label, CONFIGS_ROOT, results_root

HERE = Path(__file__).resolve().parent
REGRESSION_RUN_PY = HERE / "regression_run.py"


def normalize_cve_entry(line: str) -> tuple[str, str] | None:
    """('gpac','2023-0760') from 'gpac.cve-2023-0760' or 'gpac/gpac-2023-0760';
    None for blank/comment/unrecognized lines."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    if "/" in line:                          # dir-slug form: project/project-cve
        project, cve_dir = line.split("/", 1)
        prefix = f"{project}-"
        cve = cve_dir[len(prefix):] if cve_dir.startswith(prefix) else cve_dir
        return (project, cve)
    if ".cve-" in line:                      # container form: project.cve-id
        project, cve = line.split(".cve-", 1)
        return (project, cve)
    return None


def parse_cve_list(path: Path) -> list[tuple[str, str]]:
    out = []
    for line in Path(path).read_text().splitlines():
        entry = normalize_cve_entry(line)
        if entry:
            out.append(entry)
    return out


def discover_patches(cve_dir: Path, patch_glob: str | None = None) -> list[Path]:
    """Canonical candidate patches: *.diff minus .instr.diff / .markers.diff,
    optionally filtered to filenames matching patch_glob (vuln is added separately)."""
    pats = sorted(p for p in Path(cve_dir).glob("*.diff")
                  if not p.name.endswith((".instr.diff", ".markers.diff")))
    if patch_glob:
        pats = [p for p in pats if fnmatch.fnmatch(p.name, patch_glob)]
    return pats


@dataclass(frozen=True)
class Job:
    project: str
    cve: str
    code: str                       # "vuln" | "patched"
    patch: Path | None              # None for vuln
    build: str                      # "native" | "fuzzer"
    instrumentation: str = "clean"  # "clean" | "instrumented"

    @property
    def patch_stem(self) -> str:
        return "none" if self.patch is None else self.patch.stem

    @property
    def label(self) -> str:
        return regression_run.derive_label(self.code, self.patch_stem,
                                           self.instrumentation, self.build)

    @property
    def log_name(self) -> str:
        return (f"regression_batch-{self.project}-{self.cve}-"
                f"{self.code}-{self.patch_stem}-{self.instrumentation}-{self.build}.log")

    def runner_argv(self, timeout: int) -> list[str]:
        argv = ["--project", self.project, "--cve", self.cve, "--code", self.code,
                "--build", self.build, "--instrumentation", self.instrumentation,
                "--timeout", str(timeout)]
        if self.patch is not None:
            argv += ["--patch", str(self.patch)]
        return argv


def expand_jobs(entries: list[tuple[str, str]], builds: list[str],
                configs_root: Path, instrumentation: str = "clean",
                patch_glob: str | None = None) -> tuple[list[Job], list[str], list[str]]:
    """One Job per (code-state x build). code-states = vuln + each canonical patch
    (optionally narrowed to patch_glob). Instrumented cells are fuzzer-only (the
    codegen-fidelity audit axis). Missing config dirs and projects with no regression
    registry are collected and skipped, not fatal (the latter aren't regression-testable
    — no test suite — so erroring on every cell would be noise)."""
    jobs: list[Job] = []
    missing: list[str] = []
    no_registry: list[str] = []
    eff_builds = ["fuzzer"] if instrumentation == "instrumented" else builds
    for project, cve in entries:
        cve_dir = Path(configs_root) / project / f"{project}-{cve}"
        if not cve_dir.is_dir():
            missing.append(f"{project}/{project}-{cve}")
            continue
        if not (regression_run.REGISTRY_DIR / f"{project}.toml").is_file():
            no_registry.append(f"{project}/{project}-{cve}")
            continue
        states: list[tuple[str, Path | None]] = [("vuln", None)]
        states += [("patched", p) for p in discover_patches(cve_dir, patch_glob)]
        for code, patch in states:
            for build in eff_builds:
                jobs.append(Job(project, cve, code, patch, build, instrumentation))
    return jobs, missing, no_registry


def already_done(job: Job, results_root: Path) -> bool:
    """True iff a real (pass/fail) result already exists for this cell. Errored
    runs return False so a restart retries them."""
    cell = Path(results_root) / job.project / f"{job.project}-{job.cve}" / job.label
    if not cell.is_dir():
        return False
    for rj in cell.glob("*/result.json"):
        try:
            # skipped = terminal (unsupported build mode won't change on retry)
            if json.loads(rj.read_text()).get("status") in ("pass", "fail", "skipped"):
                return True
        except (ValueError, OSError):
            continue
    return False


def run_job(job: Job, logdir: Path, timeout: int) -> dict:
    """Subprocess regression_run.py for one cell; tee output to a per-job log and
    return a result record. No subprocess timeout — the runner manages its own
    per-command timeout and guarantees container cleanup."""
    log_path = Path(logdir) / job.log_name
    argv = [sys.executable, str(REGRESSION_RUN_PY), *job.runner_argv(timeout)]
    rec = {"project": job.project, "cve": job.cve, "code": job.code,
           "patch": job.patch_stem, "build": job.build,
           "status": "error", "run_dir": None}
    try:
        proc = subprocess.run(argv, capture_output=True, text=True)
        Path(log_path).write_text((proc.stdout or "") + (proc.stderr or ""))
        try:
            summary = json.loads(proc.stdout)
            rec["status"] = summary.get("status", "error")
            rec["run_dir"] = summary.get("run_dir")
        except (ValueError, TypeError):
            pass
    except Exception as e:  # noqa: BLE001 — record infra failure, keep sweeping
        Path(log_path).write_text(f"[regression_batch] {type(e).__name__}: {e}\n")
    return rec


def summarize(records: list[dict], skipped: list[Job]) -> str:
    """Per-CVE PASS/FAIL/ERROR/SKIP counts + totals (smoke_batch style)."""
    counts: dict = defaultdict(lambda: {"PASS": 0, "FAIL": 0, "ERROR": 0, "SKIP": 0})
    bucket = {"pass": "PASS", "fail": "FAIL", "skipped": "SKIP"}
    for r in records:
        counts[(r["project"], r["cve"])][bucket.get(r["status"], "ERROR")] += 1
    for j in skipped:
        counts[(j.project, j.cve)]["SKIP"] += 1

    lines, tot = [], {"PASS": 0, "FAIL": 0, "ERROR": 0, "SKIP": 0}
    for project, cve in sorted(counts):
        c = counts[(project, cve)]
        for k in tot:
            tot[k] += c[k]
        lines.append(f"  {project}/{project}-{cve:<20} PASS={c['PASS']:>2} "
                     f"FAIL={c['FAIL']:>2} ERROR={c['ERROR']:>2} SKIP={c['SKIP']:>2}")
    lines.append("")
    lines.append(f"  TOTAL: PASS={tot['PASS']} FAIL={tot['FAIL']} "
                 f"ERROR={tot['ERROR']} SKIP={tot['SKIP']}")
    return "\n".join(lines) + "\n"


def parse_args(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Batch-run regression cells across a CVE list.")
    p.add_argument("cve_list", type=Path,
                   help="file: one CVE per line (project.cve-ID or project/project-ID)")
    p.add_argument("--build", default="native,fuzzer", help="comma list of build axes")
    p.add_argument("--instrumentation", choices=["clean", "instrumented"], default="clean",
                   help="instrumented = fuzzer-only audit axis (codegen fidelity)")
    p.add_argument("--patch-glob", default=None,
                   help="only build patches whose filename matches this glob "
                        "(e.g. 'rq4-oh-*'); vuln is always included")
    p.add_argument("--parallel", type=int, default=12, help="max concurrent jobs (default 12)")
    p.add_argument("--results-out", type=Path, default=None, help="aggregate JSONL (default dated)")
    p.add_argument("--skip-existing", action="store_true",
                   help="skip cells with an existing pass/fail result")
    p.add_argument("--timeout", type=int, default=3600,
                   help="per-command timeout (s), passed to the runner")
    p.add_argument("--logdir", type=Path, default=None, help="per-job log dir (default dated)")
    p.add_argument("--dry-run", action="store_true", help="print the job matrix, run nothing")
    return p.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    builds = [b for b in args.build.split(",") if b]
    if args.instrumentation == "instrumented":
        builds = ["fuzzer"]                 # instrumented is fuzzer-only (header + jobs agree)
    entries = parse_cve_list(args.cve_list)
    jobs, missing, no_registry = expand_jobs(entries, builds, regression_run.CONFIGS_ROOT,
                                             instrumentation=args.instrumentation,
                                             patch_glob=args.patch_glob)

    rroot = regression_run.results_root()
    stamp = dt.datetime.now().strftime("%m_%d-%H%M%S")
    logdir = args.logdir or (rroot / "_batch_logs" / stamp)
    results_out = args.results_out or (rroot / "_batch_logs" / f"regression_batch_{stamp}.jsonl")

    skipped: list[Job] = []
    if args.skip_existing:
        kept = []
        for j in jobs:
            (skipped if already_done(j, rroot) else kept).append(j)
        jobs = kept

    print(f"[regression_batch] {len(entries)} CVEs, {len(jobs)} jobs, "
          f"{len(skipped)} skipped, parallel={args.parallel}, builds={builds}")
    if missing:
        print(f"[regression_batch] missing config dirs: {', '.join(missing)}")
    if no_registry:
        print(f"[regression_batch] skipped (no regression registry): {', '.join(no_registry)}")
    if args.dry_run:
        for j in jobs:
            print(f"  DRY {j.project}/{j.project}-{j.cve} {j.code}/{j.patch_stem}/{j.build}")
        return 0
    if not jobs:
        print("[regression_batch] nothing to run.")
        return 0

    Path(logdir).mkdir(parents=True, exist_ok=True)
    Path(results_out).parent.mkdir(parents=True, exist_ok=True)
    records: list[dict] = []
    with open(results_out, "w") as out, \
         concurrent.futures.ThreadPoolExecutor(max_workers=args.parallel) as ex:
        futs = {ex.submit(run_job, j, logdir, args.timeout): j for j in jobs}
        for i, fut in enumerate(concurrent.futures.as_completed(futs), 1):
            rec = fut.result()
            records.append(rec)
            out.write(json.dumps(rec) + "\n"); out.flush()
            print(f"  [{i}/{len(jobs)}] {rec['project']}-{rec['cve']} "
                  f"{rec['code']}/{rec['patch']}/{rec['build']} -> {rec['status']}")

    print()
    print(summarize(records, skipped))
    print(f"[regression_batch] results: {results_out}")
    print(f"[regression_batch] logs:    {logdir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
