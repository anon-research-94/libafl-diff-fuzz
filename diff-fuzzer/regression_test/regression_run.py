#!/usr/bin/env python3
"""regression_run.py — run a project's regression testsuite against a chosen
source state inside its SEC-bench container, save the output, and clean up.

A single run = (project, cve, candidate patch) + axes:
    --code            vuln | patched
    --instrumentation clean | instrumented   (instrumented = Phase 2)
    --build           native | fuzzer

Flow: source-prep -> [build per (harness_type, --build)] -> write mode config
files -> pre_test -> test -> copy artifacts -> guaranteed `docker rm -f`.

Build-mode handling (see registry/<project>.toml):
  - prebuilt-binary harness (njs/gpac/imagemagick): the toolchain is fixed at
    build time. fuzzer => config-derived build_harness build; native =>
    registry [build.native].commands. test_commands then run the built binary.
  - rebuild-from-source harness (mruby): no separate build; test_commands build
    + test, and the toolchain is selected by a per-mode config file
    ([build.<mode>].config_files) the test command references at a fixed path.

Test-invocation commands come from registry/<project>.toml and are the SAME
across build modes (mode-variance lives entirely in [build.<mode>]).
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import posixpath
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path

# diff-fuzzer/regression_test/regression_run.py → REPO = diff-fuzzer/
REPO = Path(__file__).resolve().parent.parent
CONFIGS_ROOT = REPO.parent / "configs"
BUILD_HARNESS = REPO / "build_harness.py"
IN_CONTAINER = Path(__file__).resolve().parent / "in_container"
REGISTRY_DIR = Path(__file__).resolve().parent / "registry"

IMAGE_FMT = "hwiwonlee/secb.eval.x86_64.{project}.cve-{cve}:patch"
CTR_DIR = "/testcase/regression"            # self-contained in-container workspace
SLEEP_SECONDS = 21600                       # container keep-alive (6h); rm -f at end anyway.


# ── shell / docker helpers ────────────────────────────────────────────────────

def _run(cmd: list[str], timeout: int | None = None) -> subprocess.CompletedProcess:
    # errors="replace": build output isn't always UTF-8 (e.g. libredwg emits Windows-1252
    # bytes) and strict decoding would crash the runner.
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout)


def _docker(args: list[str], timeout: int | None = None) -> subprocess.CompletedProcess:
    return _run(["docker", *args], timeout=timeout)


def _as_text(x) -> str:
    """A timed-out subprocess.run hands back UNDECODED bytes even under text=True,
    so normalize bytes/None to str before concatenating."""
    if isinstance(x, (bytes, bytearray)):
        return x.decode(errors="replace")
    return x or ""


_ARTIFACT_STAGE = "/dfw_artifact_stage"


def _copy_artifacts(ctr: str, src_dir: str, artifacts: list[str], adir: Path) -> list[dict]:
    """Copy named artifacts out of the container. Non-fatal: this is the last step, so a
    slow/failed copy must not discard a test run that already completed.

    `docker cp` CANNOT read files inside a --tmpfs mount (gpac RAM-backs testsuite/), so
    first stage each artifact onto the container's own layer via `docker exec cp` (which
    sees the tmpfs), then `docker cp` from the staging path.

    Artifacts are keyed by basename (both the stage and the destination), so a registry
    must not declare two with the same basename. Only gpac uses `artifacts` today, and
    it's a single file (all_results.xml)."""
    adir.mkdir(exist_ok=True)
    saved = []
    for rel in artifacts:
        full = posixpath.join(src_dir, rel)
        name = Path(rel).name
        try:
            ex = _docker(["exec", ctr, "sh", "-c",
                          f"mkdir -p {_ARTIFACT_STAGE} && cp -a {shlex.quote(full)} {_ARTIFACT_STAGE}/"],
                         timeout=600)
            ok = ex.returncode == 0 and _docker(
                ["cp", f"{ctr}:{posixpath.join(_ARTIFACT_STAGE, name)}", str(adir / name)],
                timeout=600).returncode == 0
        except (subprocess.TimeoutExpired, OSError):
            ok = False
        saved.append({"path": rel, "ok": ok})
    return saved


def _tmpfs_args(registry: dict, src_dir: str) -> list[str]:
    """`--tmpfs` flags for registry-declared write-heavy dirs (RAM-backed, size-capped).
    Relieves disk-write saturation from suites that emit GBs of output (e.g. gpac's
    testsuite/results). Opt-in: empty unless the registry sets `tmpfs`."""
    size = registry.get("tmpfs_size", "16g")
    out = []
    for rel in registry.get("tmpfs", []):
        # exec: override Docker's default noexec so scripts/binaries that live on the
        # mount (e.g. gpac's testsuite checkout) can run.
        out += ["--tmpfs", f"{posixpath.join(src_dir, rel)}:exec,size={size}"]
    return out


def _docker_exec_capture(ctr: str, workdir: str, command: str, log_path: Path,
                         timeout: int) -> tuple[int, float]:
    """Run `command` in the container under `workdir`, tee combined stdout+stderr
    to log_path, and return (exit_code, duration_seconds)."""
    full = f"cd {shlex.quote(workdir)} && {command}"
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            ["docker", "exec", ctr, "bash", "-lc", full],
            capture_output=True, text=True, errors="replace", timeout=timeout,
        )
        out, rc = proc.stdout + proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as e:
        out = _as_text(e.stdout) + _as_text(e.stderr) + f"\n[regression_run] TIMEOUT after {timeout}s\n"
        rc = 124
    dur = time.monotonic() - t0
    log_path.write_text(out)
    return rc, dur


def _remove_container(ctr: str) -> None:
    """Best-effort force-remove. Always safe to call (harmless if absent), and
    never raises — cleanup must not mask the run's result."""
    try:
        _docker(["rm", "-f", ctr], timeout=120)
    except Exception:  # noqa: BLE001 — best-effort cleanup
        pass


# ── config / registry resolution ──────────────────────────────────────────────

def _load_toml(path: Path) -> dict:
    import tomllib
    with path.open("rb") as f:
        return tomllib.load(f)


def resolve_cve_dir(project: str, cve: str) -> Path:
    d = CONFIGS_ROOT / project / f"{project}-{cve}"
    if not d.is_dir():
        sys.exit(f"[error] no config dir: {d}")
    return d


def pick_build_config(cve_dir: Path) -> Path:
    """Build info is CVE-level (identical across variants); prefer a stable
    variant, else the first one that has a build_config.toml."""
    preferred = ["vuln_vs_secbench", "vuln_vs_dev"]
    variants = sorted(p for p in cve_dir.iterdir() if p.is_dir())
    for name in preferred:
        bc = cve_dir / name / "build_config.toml"
        if bc.is_file():
            return bc
    for v in variants:
        bc = v / "build_config.toml"
        if bc.is_file():
            return bc
    sys.exit(f"[error] no build_config.toml under any variant of {cve_dir}")


def load_registry(project: str) -> dict:
    path = REGISTRY_DIR / f"{project}.toml"
    if not path.is_file():
        sys.exit(f"[error] no registry entry: {path}")
    return _load_toml(path)


def build_block(registry: dict, mode: str) -> dict:
    """The [build.<mode>] block (commands + config_files), or empty."""
    return registry.get("build", {}).get(mode, {}) or {}


def is_unsupported_mode(registry: dict, mode: str) -> bool:
    """True if the registry marks this build mode unsupported (clean-skip, not an
    error). E.g. libredwg fuzzer: afl-clang-fast defines __AFL_COMPILER, which
    strips the dwg_ent_* API that the unit suite links against."""
    return mode in (registry.get("unsupported_build_modes") or [])


def resolve_build_action(registry: dict, mode: str) -> tuple:
    """Decide the build step for (registry, --build mode):
      ('commands', [...])  — run these shell commands as the build
      ('build_harness',)   — config-derived fuzzer build via build_target.py
      ('none',)            — no build (rebuild-from-source folds build into tests)
    """
    cmds = build_block(registry, mode).get("commands", [])
    if cmds:
        return ("commands", cmds)
    if registry.get("harness_type", "prebuilt") == "prebuilt" and mode == "fuzzer":
        return ("build_harness",)
    return ("none",)


def derive_label(code: str, patch_stem: str, instrumentation: str, build: str) -> str:
    return f"{code}__{patch_stem}__{instrumentation}__{build}"


def resolve_instrumented_variant(code: str, patch_path: Path | None, cve_dir: Path) -> Path:
    """Host path of the instrumented variant: patched -> sibling <stem>.instr.diff
    (markers + fix); vuln -> <cve_dir>/dev_patch.markers.diff (reference markers).
    Caller checks existence (missing -> setup_error; no generation/fallback)."""
    if code == "patched" and patch_path is not None:
        return patch_path.with_name(patch_path.stem + ".instr.diff")
    return Path(cve_dir) / "dev_patch.markers.diff"


def derive_container(project: str, cve: str, code: str, patch_stem: str,
                     instrumentation: str, build: str) -> str:
    # patch_stem + 8-char hash keep parallel cells (same cve+build, different patch)
    # from colliding even when the 55-char cap truncates the name.
    cve_num = cve.split("-")[-1]
    base = re.sub(r"[^a-zA-Z0-9_.-]", "-",
                  f"regtest-{project}-{cve_num}-{code}-{patch_stem}-{instrumentation}-{build}")
    h = hashlib.sha1(base.encode()).hexdigest()[:8]
    return f"{base[:46]}-{h}"


def config_key_is_safe(name: str) -> bool:
    """config_files keys must stay inside src_dir (no absolute / .. paths)."""
    return not name.startswith("/") and ".." not in Path(name).parts


# ── results layout ────────────────────────────────────────────────────────────

def results_root() -> Path:
    env = os.environ.get("DFW_REGRESSION_RESULTS_ROOT")
    if env:
        return Path(env)
    # Default: <differential-fuzzing>/regression-results, beside fuzz-results.
    # Derive the MAIN repo via git-common-dir so this stays correct from a linked
    # worktree (REPO.parent.parent points into .claude/worktrees there).
    try:
        common = subprocess.run(
            ["git", "rev-parse", "--git-common-dir"],
            cwd=REPO, capture_output=True, text=True, check=True,
        ).stdout.strip()
        main_repo = Path(common).resolve().parent       # .../libafl-diff-fuzz
        return main_repo.parent / "regression-results"  # .../differential-fuzzing
    except Exception:  # noqa: BLE001 — fall back if not in a git tree
        return REPO.parent.parent / "regression-results"


def make_run_dir(project: str, cve: str, label: str) -> Path:
    stamp = dt.datetime.now().strftime("%Y_%m_%d-%H%M%S")   # %Y -> year-safe latest-wins sort
    d = results_root() / project / f"{project}-{cve}" / label / stamp
    d.mkdir(parents=True, exist_ok=True)
    return d


# ── main single-run ───────────────────────────────────────────────────────────

def run_single(args: argparse.Namespace) -> dict:
    project, cve, mode = args.project, args.cve, args.build
    cve_dir = resolve_cve_dir(project, cve)
    build_cfg_path = Path(args.build_config) if args.build_config else pick_build_config(cve_dir)
    build_cfg = _load_toml(build_cfg_path)
    registry = load_registry(project)
    harness_type = registry.get("harness_type", "prebuilt")

    src_dir = build_cfg["source"]["src_dir"]
    bs_type = build_cfg["build_system"]["type"]

    patch_path = None
    patch_stem = "none"
    if args.code == "patched":
        if not args.patch or args.patch == "none":
            sys.exit("[error] --code patched requires --patch <path>")
        patch_path = Path(args.patch).resolve()
        if not patch_path.is_file():
            sys.exit(f"[error] patch not found: {patch_path}")
        patch_stem = patch_path.stem

    image = registry.get("image") or IMAGE_FMT.format(project=project, cve=cve)
    label = derive_label(args.code, patch_stem, args.instrumentation, mode)
    ctr = derive_container(project, cve, args.code, patch_stem, args.instrumentation, mode)
    cmd_timeout = args.timeout

    run_dir = make_run_dir(project, cve, label)
    bl = build_block(registry, mode)
    record: dict = {
        "project": project, "cve": cve, "code": args.code,
        "instrumentation": args.instrumentation, "build": mode,
        "harness_type": harness_type,
        "patch": str(patch_path) if patch_path else None, "patch_stem": patch_stem,
        "image": image, "container": ctr, "src_dir": src_dir,
        "build_system": bs_type, "build_config": str(build_cfg_path),
        "started_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "steps": [], "status": "error", "run_dir": str(run_dir),
    }

    def finalize(status: str) -> dict:
        record["status"] = status
        record["finished_at"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        (run_dir / "result.json").write_text(json.dumps(record, indent=2) + "\n")
        if args.results_out:
            with open(args.results_out, "a") as f:
                f.write(json.dumps(record) + "\n")
        return record

    def step(phase: str, index: int, command: str, log_name: str) -> int:
        rc, dur = _docker_exec_capture(ctr, src_dir, command, run_dir / log_name, cmd_timeout)
        record["steps"].append({"phase": phase, "index": index, "command": command,
                                "exit_code": rc, "duration_s": round(dur, 1), "log": log_name})
        return rc

    # Clean-skip unsupported build modes before any container work (e.g. libredwg
    # fuzzer — the test suite can't link under afl-clang-fast).
    if is_unsupported_mode(registry, mode):
        record["error"] = (f"build mode '{mode}' unsupported for {project} "
                           f"(registry.unsupported_build_modes)")
        return finalize("skipped")

    # The file handed to prepare_source: the clean patch, or (instrumented) the
    # marker variant. Missing variant -> setup_error, no generation, no fallback.
    in_source = patch_path
    if args.instrumentation == "instrumented":
        in_source = resolve_instrumented_variant(args.code, patch_path, cve_dir)
        if not in_source.is_file():
            record["error"] = f"instrumented variant not found: {in_source} (not generated)"
            return finalize("setup_error")

    container_up = False
    try:
        _docker(["rm", "-f", ctr], timeout=60)
        r = _docker(["run", "-d", "--platform", "linux/amd64", "--network", "host",
                     *_tmpfs_args(registry, src_dir),
                     "--name", ctr, image, "sleep", str(args.sleep_seconds)],
                    timeout=args.start_timeout)
        if r.returncode != 0:
            record["error"] = f"docker run failed: {r.stderr[-300:]}"
            return finalize("error")
        container_up = True

        # Copy in the self-contained workspace.
        _docker(["exec", ctr, "mkdir", "-p", f"{CTR_DIR}/configs"], timeout=30)
        bc_json = run_dir / "build_config.json"
        bc_json.write_text(json.dumps(build_cfg))
        copies = [
            (str(BUILD_HARNESS), f"{CTR_DIR}/build_harness.py"),
            (str(IN_CONTAINER / "prepare_source.py"), f"{CTR_DIR}/prepare_source.py"),
            (str(IN_CONTAINER / "build_target.py"), f"{CTR_DIR}/build_target.py"),
            (str(CONFIGS_ROOT / "patch_hunks.py"), f"{CTR_DIR}/configs/patch_hunks.py"),
            (str(CONFIGS_ROOT / "generate_instrumented_patches.py"),
             f"{CTR_DIR}/configs/generate_instrumented_patches.py"),
            (str(bc_json), f"{CTR_DIR}/build_config.json"),
        ]
        if in_source:
            copies.append((str(in_source), f"{CTR_DIR}/{in_source.name}"))
        for host, dst in copies:
            cp = _docker(["cp", host, f"{ctr}:{dst}"], timeout=120)
            if cp.returncode != 0:
                record["error"] = f"docker cp {host} failed: {cp.stderr[-200:]}"
                return finalize("error")

        # 1. Source prep (reset + apply patch/variant). Always. quote the patch path
        # (a config-derived filename) defensively.
        in_patch = f"{CTR_DIR}/{in_source.name}" if in_source else "none"
        prep_cmd = (f"python3 {CTR_DIR}/prepare_source.py "
                    f"{CTR_DIR}/build_config.json {args.code} {args.instrumentation} "
                    f"{shlex.quote(in_patch)}")
        if step("prepare", 0, prep_cmd, "prepare_00.log") != 0:
            return finalize("setup_error")

        # 2. Materialize per-mode config files (e.g. mruby regression.rb).
        cfg_files = bl.get("config_files", {})
        written = []
        for name, content in cfg_files.items():
            if not config_key_is_safe(name):
                record["error"] = f"unsafe config_files key: {name}"
                return finalize("setup_error")
            host_tmp = run_dir / f".cfgfile-{Path(name).name}"
            host_tmp.write_text(content)
            dst = f"{ctr}:{posixpath.join(src_dir, name)}"
            cp = _docker(["cp", str(host_tmp), dst], timeout=60)
            written.append({"name": name, "ok": cp.returncode == 0})
            if cp.returncode != 0:
                record["config_files_written"] = written
                record["error"] = f"failed to write config file {name}: {cp.stderr[-200:]}"
                return finalize("setup_error")
        if written:
            record["config_files_written"] = written

        # 3. Build (mode-dependent).
        action = resolve_build_action(registry, mode)
        if action[0] == "commands":
            for i, cmd in enumerate(action[1]):
                if step("build", i, cmd, f"build_{i:02d}.log") != 0:
                    return finalize("setup_error")
        elif action[0] == "build_harness":
            # Cap build_harness's make -j (default $(nproc)) to avoid disk-I/O
            # saturation under parallel cells; host-overridable via DFW_BUILD_JOBS.
            jobs = os.environ.get("DFW_BUILD_JOBS", "8")
            bcmd = (f"DFW_BUILD_JOBS={jobs} python3 {CTR_DIR}/build_target.py "
                    f"{CTR_DIR}/build_config.json {args.code}")
            if step("build", 0, bcmd, "build_00.log") != 0:
                return finalize("setup_error")
        # else "none": rebuild-from-source — build folded into test_commands.

        # 4. pre_test_commands (toolchain-independent setup).
        for i, cmd in enumerate(registry.get("pre_test_commands", [])):
            if step("pre_test", i, cmd, f"pretest_{i:02d}.log") != 0:
                return finalize("setup_error")

        # 5. test_commands (shared across build modes).
        test_status = "pass"
        test_cmds = registry.get("test_commands", [])
        if not test_cmds:
            record["error"] = "registry has no test_commands"
            return finalize("error")
        for i, cmd in enumerate(test_cmds):
            if step("test", i, cmd, f"test_{i:02d}.log") != 0:
                test_status = "fail"

        # 6. Copy out named artifacts.
        artifacts = registry.get("artifacts", [])
        if artifacts:
            record["artifacts"] = _copy_artifacts(ctr, src_dir, artifacts,
                                                  run_dir / "artifacts")

        return finalize(test_status)

    except Exception as e:  # noqa: BLE001 — record infra failures, still clean up
        record["error"] = f"{type(e).__name__}: {e}"
        return finalize("error")
    finally:
        # Always remove (not just when container_up): a timed-out `docker run` may
        # have left a container the daemon created after the CLI client was killed,
        # and container_up would still be False -> orphan. rm -f is harmless if absent.
        if not args.keep_container:
            _remove_container(ctr)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--project", required=True)
    p.add_argument("--cve", required=True, help="e.g. 2017-14400")
    p.add_argument("--patch", default="none", help="path to canonical patch, or 'none' (vuln)")
    p.add_argument("--code", choices=["vuln", "patched"], default="vuln")
    p.add_argument("--instrumentation", choices=["clean", "instrumented"], default="clean")
    p.add_argument("--build", choices=["native", "fuzzer"], default="native",
                   help="build toolchain: native (project default) or fuzzer (afl-clang-fast+ASAN)")
    p.add_argument("--build-config", default=None, help="override build_config.toml path")
    p.add_argument("--results-out", default=None, help="append the JSON record to this JSONL")
    p.add_argument("--timeout", type=int, default=3600, help="per-command timeout (seconds)")
    p.add_argument("--start-timeout", type=int, default=900,
                   help="timeout (s) for `docker run` incl. image pull; raise under "
                        "heavy parallel load where many large images pull at once. "
                        "Default %(default)s.")
    p.add_argument("--sleep-seconds", type=int, default=SLEEP_SECONDS,
                   help="container keep-alive budget (seconds); must exceed the "
                        "sum of all step durations. Default %(default)s (6h).")
    p.add_argument("--keep-container", action="store_true")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    rec = run_single(args)
    print(json.dumps({k: rec[k] for k in
                      ("project", "cve", "code", "instrumentation", "build", "status", "run_dir")},
                     indent=2))
    # skipped = deliberate no-op (unsupported build mode), not a failure -> exit 0.
    return 0 if rec["status"] in ("pass", "fail", "skipped") else 1


if __name__ == "__main__":
    raise SystemExit(main())
