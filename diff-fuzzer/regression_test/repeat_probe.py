#!/usr/bin/env python3
"""Repeat-probe a project's regression suite to find flaky tests.

Holds code constant (one fixed build of the image source) and runs the suite N times in
the same container; any test whose verdict varies across identical runs is flaky. Output
goes to a SEPARATE tree (regression-probe/, never regression-results/) so the interpreter
never discovers it. Classify with probe_classify.py.
"""
from __future__ import annotations
import argparse
import datetime as dt
import json
import os
import posixpath
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from regression_run import (
    _docker, _docker_exec_capture, _remove_container,
    resolve_cve_dir, pick_build_config, _load_toml, load_registry,
    build_block, resolve_build_action, config_key_is_safe, results_root,
    IMAGE_FMT, CONFIGS_ROOT,
)

DEFAULT_RUNS = 15
SUITE_PROJECTS = [   # projects with a regression suite, minus gpac (already probed)
    "exiv2", "imagemagick", "jq", "libarchive", "libdwarf", "libheif",
    "libjpeg-turbo", "liblouis", "libplist", "libredwg", "libsndfile",
    "matio", "mruby", "njs", "wabt",
]


def probe_root() -> Path:
    """Probe output root — SEPARATE from results_root() so the interpreter (which globs
    results_root for result.json) never discovers probe runs. $DFW_REGRESSION_PROBE_ROOT
    overrides; default is a sibling of regression-results."""
    env = os.environ.get("DFW_REGRESSION_PROBE_ROOT")
    return Path(env) if env else results_root().parent / "regression-probe"


def probe_run_dir(project: str, stamp: str) -> Path:
    return probe_root() / project / stamp


def probe_container(project: str) -> str:
    return f"regprobe-{project}"


def pick_probe_cve(project: str) -> str:
    """First CVE dir under configs/<project>/ (sorted). The suite is project-wide, so any
    one container builds it."""
    cves = sorted(d.name[len(project) + 1:] for d in (CONFIGS_ROOT / project).glob(f"{project}-*")
                  if d.is_dir())
    if not cves:
        sys.exit(f"[probe] no CVE configs under {CONFIGS_ROOT / project}")
    return cves[0]


def probe_one(project: str, cve: str | None, runs: int,
              sleep_seconds: int = 36000, cmd_timeout: int = 1800) -> dict:
    """Build one fixed build of `project` and run its suite `runs` times in the same
    container, writing each iteration's logs to probe_root/<project>/<stamp>/iter_NN/."""
    cve = cve or pick_probe_cve(project)
    registry = load_registry(project)
    build_cfg = _load_toml(pick_build_config(resolve_cve_dir(project, cve)))
    src_dir = build_cfg["source"]["src_dir"]
    image = registry.get("image") or IMAGE_FMT.format(project=project, cve=cve)
    ctr = probe_container(project)
    stamp = dt.datetime.now().strftime("%Y_%m_%d-%H%M%S")
    out = probe_run_dir(project, stamp)
    out.mkdir(parents=True, exist_ok=True)
    meta = {"project": project, "cve": cve, "runs": runs, "build": "native",
            "src_dir": src_dir, "image": image, "container": ctr, "stamp": stamp,
            "status": "ok",
            "started_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")}

    def finish(status: str) -> dict:
        meta["status"] = status
        meta["finished_at"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        (out / "probe_meta.json").write_text(json.dumps(meta, indent=2) + "\n")
        return meta

    def run_cmd(command: str, log_path: Path) -> int:
        rc, _ = _docker_exec_capture(ctr, src_dir, command, log_path, cmd_timeout)
        return rc

    try:
        _docker(["rm", "-f", ctr], timeout=60)
        r = _docker(["run", "-d", "--platform", "linux/amd64", "--network", "host",
                     "--name", ctr, image, "sleep", str(sleep_seconds)], timeout=900)
        if r.returncode != 0:
            meta["error"] = f"docker run failed: {r.stderr[-300:]}"
            return finish("error")

        # One fixed build: clear drift, materialize config_files, build.
        run_cmd("git reset --hard HEAD", out / "reset.log")
        for name, content in build_block(registry, "native").get("config_files", {}).items():
            if not config_key_is_safe(name):
                meta["error"] = f"unsafe config_files key: {name}"
                return finish("error")
            host_tmp = out / f".cfgfile-{Path(name).name}"
            host_tmp.write_text(content)
            cp = _docker(["cp", str(host_tmp), f"{ctr}:{posixpath.join(src_dir, name)}"],
                         timeout=60)
            if cp.returncode != 0:
                meta["error"] = f"config file copy failed: {name}"
                return finish("error")
        action = resolve_build_action(registry, "native")
        if action[0] == "commands":
            for i, cmd in enumerate(action[1]):
                if run_cmd(cmd, out / f"build_{i:02d}.log") != 0:
                    meta["error"] = f"build failed at step {i}: {cmd}"
                    return finish("build_failed")
        # else 'none' (rebuild-from-source, e.g. mruby): build folds into the test step.

        # pre_test once — a setup failure must not feed the flaky loop a broken env.
        for i, cmd in enumerate(registry.get("pre_test_commands", [])):
            if run_cmd(cmd, out / f"pretest_{i:02d}.log") != 0:
                meta["error"] = f"pre_test failed at step {i}: {cmd}"
                return finish("setup_error")

        # N test iterations -> per-iter logs the extractor reads.
        test_cmds = registry.get("test_commands", [])
        for k in range(runs):
            it = out / f"iter_{k:02d}"
            it.mkdir(exist_ok=True)
            for i, cmd in enumerate(test_cmds):
                run_cmd(cmd, it / f"test_{i:02d}.log")
        return finish("ok")
    finally:
        _remove_container(ctr)


def parse_args(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Repeat-probe regression suites for flaky tests.")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--project", action="append", help="project to probe (repeatable)")
    g.add_argument("--all", action="store_true", help="probe all suite-bearing projects")
    p.add_argument("--cve", default=None,
                   help="pin a CVE container (default: first under configs/<project>/)")
    p.add_argument("-n", "--runs", type=int, default=DEFAULT_RUNS)
    p.add_argument("-j", "--jobs", type=int, default=8,
                   help="parallel projects for --all (~10-12 is fine for non-gpac)")
    return p.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    if args.all and args.cve:
        sys.exit("[probe] --cve cannot be combined with --all")
    projects = SUITE_PROJECTS if args.all else args.project
    results: dict = {}
    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as ex:
        futs = {ex.submit(probe_one, p, args.cve, args.runs): p for p in projects}
        for fut in as_completed(futs):
            p = futs[fut]
            try:
                m = fut.result()
                results[p] = m["status"]
                print(f"[probe] {p}: {m['status']} ({m.get('stamp')})")
            except Exception as e:  # noqa: BLE001 — one project failing must not abort the rest
                results[p] = f"error: {e}"
                print(f"[probe] {p}: ERROR {e}")
    print("\n=== probe summary ===")
    for p, s in sorted(results.items()):
        print(f"  {p:16} {s}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
