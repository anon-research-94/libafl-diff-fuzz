#!/usr/bin/env python3
from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import textwrap
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


RQ42_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = RQ42_DIR.parent
DEFAULT_PANEL = RQ42_DIR / "agent_generated_tests_prep_20260629_132350" / "targets" / "full_panel.jsonl"
DEFAULT_FIXTURE_DIR = RQ42_DIR / "fixtures"  # bundled in-repo copy (67 SEC-bench CVE fixtures)
DEFAULT_OUTPUT_ROOT = RQ42_DIR / "agent_generated_tests_runs"
DEFAULT_EXISTING_REPO_ROOT = Path("/private/tmp/rq42_input_repos/rq42_full_gpt52_20260627_040001")
DEFAULT_WORK_ROOT = Path("/private/tmp/rq42_agent_generated_tests")
DEFAULT_MODEL = "openai/gpt-5.2"
DEFAULT_REASONING_EFFORT = "medium"
DEFAULT_MAX_ITERATIONS = 50
DEFAULT_BW_ITEM = "OPENAI_API_KEY (arise-sec-lion)"
SOURCE_ORDER = [
    "dev_patch",
    "model_patch",
    "agenticrepair_gpt-5-mini",
    "agenticrepair_gpt-5.2",
    "smola_gpt-5-mini",
    "smola_gpt-5.2",
]
SOURCE_LABEL = {
    "dev_patch": "Developer",
    "model_patch": "SEC-bench",
    "agenticrepair_gpt-5-mini": "AgenticRepair+5-mini",
    "agenticrepair_gpt-5.2": "AgenticRepair+5.2",
    "smola_gpt-5-mini": "smola+5-mini",
    "smola_gpt-5.2": "smola+5.2",
}
SOURCE_LOCKS: dict[str, threading.Lock] = {}
SOURCE_LOCKS_GUARD = threading.Lock()


@dataclass(frozen=True)
class CveTarget:
    project: str
    cve: str
    rows: list[dict[str, Any]]
    fixture: dict[str, Any]
    fixture_path: Path

    @property
    def key(self) -> str:
        return f"{self.project}-{self.cve}"

    @property
    def instance_id(self) -> str:
        return f"{self.project}.cve-{self.cve}"


@dataclass(frozen=True)
class CommandResult:
    command: list[str] | str
    cwd: str
    start_time: str
    end_time: str
    duration_sec: float
    exit_code: int | None
    timed_out: bool
    success: bool
    stdout_path: str
    stderr_path: str


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def stamp() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def slug(value: str) -> str:
    return "".join(ch if ch.isalnum() or ch in "._-" else "-" for ch in value)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def named_lock(name: str) -> threading.Lock:
    with SOURCE_LOCKS_GUARD:
        lock = SOURCE_LOCKS.get(name)
        if lock is None:
            lock = threading.Lock()
            SOURCE_LOCKS[name] = lock
        return lock


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def write_csv(path: Path, rows: list[dict[str, Any]], fields: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def read_csv_rows(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def run_command(
    command: list[str] | str,
    cwd: Path,
    logs_dir: Path,
    name: str,
    timeout_sec: int,
    env: dict[str, str] | None = None,
    shell: bool = False,
) -> CommandResult:
    logs_dir.mkdir(parents=True, exist_ok=True)
    stdout_path = logs_dir / f"{name}.stdout.log"
    stderr_path = logs_dir / f"{name}.stderr.log"
    start = utc_now()
    started = time.monotonic()
    exit_code: int | None = None
    timed_out = False
    try:
        proc = subprocess.run(
            command,
            cwd=cwd,
            shell=shell,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout_sec,
            env={**os.environ, **env} if env else None,
        )
        stdout = proc.stdout
        stderr = proc.stderr
        exit_code = proc.returncode
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout if isinstance(exc.stdout, str) else (exc.stdout or b"").decode("utf-8", "replace")
        stderr = exc.stderr if isinstance(exc.stderr, str) else (exc.stderr or b"").decode("utf-8", "replace")
        stderr += f"\n[timed out after {timeout_sec} seconds]\n"
        timed_out = True
    stdout_path.write_text(stdout, encoding="utf-8", errors="replace")
    stderr_path.write_text(stderr, encoding="utf-8", errors="replace")
    return CommandResult(
        command=command,
        cwd=str(cwd),
        start_time=start,
        end_time=utc_now(),
        duration_sec=round(time.monotonic() - started, 3),
        exit_code=exit_code,
        timed_out=timed_out,
        success=(not timed_out) and exit_code == 0,
        stdout_path=str(stdout_path),
        stderr_path=str(stderr_path),
    )


def load_targets(panel_path: Path, fixture_dir: Path) -> list[CveTarget]:
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in read_jsonl(panel_path):
        grouped[(row["project"], row["cve"])].append(row)
    targets: list[CveTarget] = []
    for (project, cve), rows in sorted(grouped.items()):
        rows = sorted(rows, key=lambda row: SOURCE_ORDER.index(row["source"]))
        fixture_path = fixture_dir / f"{project}.cve-{cve}.json"
        if not fixture_path.exists():
            raise FileNotFoundError(f"missing SEC-bench fixture: {fixture_path}")
        targets.append(
            CveTarget(
                project=project,
                cve=cve,
                rows=rows,
                fixture=read_json(fixture_path),
                fixture_path=fixture_path,
            )
        )
    return targets


def source_cache_dir(work_root: Path, target: CveTarget) -> Path:
    return work_root / "source_cache" / "checkouts" / target.key


def existing_repo_for(target: CveTarget, existing_repo_root: Path) -> Path | None:
    if not existing_repo_root.exists():
        return None
    matches = sorted(existing_repo_root.glob(f"{target.project}-{target.cve}-vuln-*"))
    return matches[0] if matches else None


def ensure_source_checkout(target: CveTarget, args: argparse.Namespace) -> Path:
    with named_lock(f"checkout:{target.key}"):
        existing = existing_repo_for(target, args.existing_repo_root)
        if existing is not None:
            return existing

        checkout = source_cache_dir(args.work_root, target)
        if (checkout / ".git").exists():
            return checkout

        repo = str(target.fixture["repo"])
        repo_url = f"https://github.com/{repo}.git"
        repo_cache = args.work_root / "source_cache" / "repos" / f"{slug(repo)}.git"
        repo_cache.parent.mkdir(parents=True, exist_ok=True)
        logs_dir = args.output / "logs" / "source_prepare" / target.key
        with named_lock(f"repo:{repo}"):
            if not (repo_cache / "HEAD").exists():
                clone = run_command(
                    ["git", "clone", "--mirror", repo_url, str(repo_cache)],
                    REPO_ROOT,
                    logs_dir,
                    "clone_mirror",
                    args.source_timeout_sec,
                )
                if not clone.success:
                    raise RuntimeError(f"failed to clone {repo_url}; see {clone.stderr_path}")

        checkout.parent.mkdir(parents=True, exist_ok=True)
        tmp = checkout.with_name(checkout.name + ".tmp")
        if tmp.exists():
            shutil.rmtree(tmp)
        clone_checkout = run_command(
            ["git", "clone", "--shared", str(repo_cache), str(tmp)],
            REPO_ROOT,
            logs_dir,
            "clone_checkout",
            args.source_timeout_sec,
        )
        if not clone_checkout.success:
            raise RuntimeError(f"failed to create checkout for {target.key}; see {clone_checkout.stderr_path}")
        checkout_result = run_command(
            ["git", "checkout", "--detach", str(target.fixture["base_commit"])],
            tmp,
            logs_dir,
            "checkout_base",
            args.source_timeout_sec,
        )
        if not checkout_result.success:
            fetch_result = run_command(
                ["git", "fetch", "--all", "--tags"],
                tmp,
                logs_dir,
                "fetch_all",
                args.source_timeout_sec,
            )
            if not fetch_result.success:
                raise RuntimeError(f"failed to fetch {target.key}; see {fetch_result.stderr_path}")
            checkout_result = run_command(
                ["git", "checkout", "--detach", str(target.fixture["base_commit"])],
                tmp,
                logs_dir,
                "checkout_base_after_fetch",
                args.source_timeout_sec,
            )
            if not checkout_result.success:
                raise RuntimeError(f"failed to checkout {target.key}; see {checkout_result.stderr_path}")
        tmp.rename(checkout)
        return checkout


def copy_public_testcase(target: CveTarget, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    config_dir = REPO_ROOT / "configs" / target.project / f"{target.project}-{target.cve}"
    if not config_dir.exists():
        return
    for item in config_dir.iterdir():
        if item.name.startswith("."):
            continue
        if item.suffix in {".diff"} or item.name.endswith((".instr.diff", ".markers.diff")):
            continue
        if item.is_dir() and ("_vs_" in item.name or item.name == "vuln_vs_repaired"):
            continue
        if item.is_file():
            shutil.copy2(item, destination / item.name)
        elif item.is_dir():
            shutil.copytree(item, destination / item.name, symlinks=True, dirs_exist_ok=True)


def secb_repro_script(secb_sh: str) -> str:
    text = secb_sh.replace("\r\n", "\n")
    patch_index = text.find("\npatch()")
    if patch_index >= 0:
        text = text[:patch_index]
    text += """

if [ "$#" -ge 1 ]; then
  case "$1" in
    build) shift; build "$@" ;;
    repro) shift; repro "$@" ;;
    *) echo "Usage: secb_context.sh [build|repro]" >&2; exit 1 ;;
  esac
else
  echo "Usage: secb_context.sh [build|repro]" >&2
  exit 1
fi
"""
    return text


def write_context_files(target: CveTarget, task_root: Path) -> None:
    context = task_root / "CVE_CONTEXT.md"
    fixture = target.fixture
    context.write_text(
        "\n".join(
            [
                f"# {target.project} CVE-{target.cve}",
                "",
                "This workspace is the vulnerable pre-patch source state.",
                "",
                "## Allowed inputs",
                "",
                "- project source files in this directory",
                "- existing project tests in the source tree",
                "- PoC/testcase files under `testcase/`",
                "- this CVE metadata file",
                "",
                "## Hidden inputs",
                "",
                "Do not use candidate patches, developer patches, DiffFuzzer outputs, or divergence-inducing inputs.",
                "",
                "## CVE description",
                "",
                str(fixture.get("bug_description") or fixture.get("bug_report") or "").strip(),
                "",
                "## Sanitizer report",
                "",
                str(fixture.get("sanitizer_report") or "").strip(),
                "",
                "## Expected output",
                "",
                "Create `agent_tests/run_generated_tests.sh`. It must return 0 when generated tests pass and nonzero when any generated test fails.",
                "",
            ]
        ),
        encoding="utf-8",
    )
    build_path = task_root / "build.sh"
    build_path.write_text(str(fixture.get("build_sh") or ""), encoding="utf-8")
    build_path.chmod(0o755)
    if fixture.get("secb_sh"):
        secb_path = task_root / "secb_context.sh"
        secb_path.write_text(secb_repro_script(str(fixture["secb_sh"])), encoding="utf-8")
        secb_path.chmod(0o755)


def materialize_generation_workspace(target: CveTarget, args: argparse.Namespace) -> Path:
    workspace = args.work_root / "generation_workspaces" / args.run_id / target.key
    marker = workspace / ".rq42_generation_workspace_ready"
    if marker.exists():
        return workspace
    if workspace.exists():
        shutil.rmtree(workspace)
    source = ensure_source_checkout(target, args)
    shutil.copytree(
        source,
        workspace,
        symlinks=True,
        ignore=shutil.ignore_patterns(".git", ".hg", ".svn", "build", "CMakeFiles", "*.o", "*.a", "*.so"),
    )
    copy_public_testcase(target, workspace / "testcase")
    write_context_files(target, workspace)
    marker.write_text(utc_now() + "\n", encoding="utf-8")
    return workspace


def generation_prompt() -> str:
    return textwrap.dedent(
        """
        Generate regression tests that capture the CORRECT, expected behavior of this
        project around the code affected by this CVE, before any repair patch exists.

        You are in a vulnerable source workspace. You may inspect source code, existing
        project tests, `CVE_CONTEXT.md`, `testcase/`, `build.sh`, and `secb_context.sh`.

        Do not inspect or use candidate patches, developer patches, DiffFuzzer outputs,
        or divergence-inducing fuzz inputs. Do not repair the source.

        Goal: write functional tests that a CORRECT fix must keep passing, so that an
        incorrect or over-restrictive patch is caught when it changes normal behavior.

        Test requirements:
        - The tests MUST pass on the current (vulnerable) source as it is now. Build and
          run them here and confirm the entrypoint exits 0 before you finish.
        - Assert concrete expected outputs/return values on VALID, well-formed inputs that
          exercise the functions and code paths near the vulnerability (valid files shaped
          like the PoC, legal boundary values, normal API usage).
        - Do NOT write crash-reproduction or PoC tests whose only assertion is that the
          vulnerable input no longer crashes; such tests fail on the current source and are
          out of scope.
        - Prefer breadth: cover several distinct valid behaviors of the affected component.

        Required output:
        1. Create `agent_tests/`.
        2. Create executable `agent_tests/run_generated_tests.sh`, runnable from the
           workspace root.
        3. Put any generated test files/data under `agent_tests/`.
        4. The script must exit 0 when all generated tests pass and nonzero when any fail.
        5. Put all build output under `agent_tests/build/` and rebuild from source on every
           run: remove any previous build directory first and do not skip building when a
           prior binary exists.

        Keep the tests deterministic and self-contained.
        """
    ).strip()


def run_openhands_generation(target: CveTarget, workspace: Path, args: argparse.Namespace) -> dict[str, Any]:
    run_dir = args.output / "generation" / target.key
    result_path = run_dir / "openhands_result.json"
    tests_dir = run_dir / "agent_tests"
    if result_path.exists() and tests_dir.exists():
        return read_json(result_path)

    run_dir.mkdir(parents=True, exist_ok=True)
    request = {
        "model": args.model,
        "api_key_env": args.api_key_env,
        "usage_id": "rq4_2_agent_generated_tests",
        "llm_kwargs": {"reasoning_effort": args.reasoning_effort},
        "max_iterations": args.max_iterations,
        "workspace": str(workspace),
        "prompt": generation_prompt(),
        "transcript_path": str(run_dir / "openhands_transcript.jsonl"),
        "state_dir": str(run_dir / "openhands_state"),
        "result_path": str(result_path),
        "cli_mode": True,
    }
    request_path = run_dir / "openhands_request.json"
    write_json(request_path, request)
    result = run_command(
        [sys.executable, str(RQ42_DIR / "container_openhands_agent.py"), "--request", str(request_path)],
        REPO_ROOT,
        run_dir / "logs",
        "openhands",
        args.agent_timeout_sec,
    )
    agent_tests = workspace / "agent_tests"
    if agent_tests.exists():
        if tests_dir.exists():
            shutil.rmtree(tests_dir)
        shutil.copytree(agent_tests, tests_dir, symlinks=True)
    status = read_json(result_path) if result_path.exists() else {
        "success": False,
        "status": "runner_failed",
        "error": f"OpenHands wrapper failed; see {result.stderr_path}",
        "metadata": {},
    }
    status["runner_command"] = result.__dict__
    status["agent_tests_exists"] = tests_dir.exists()
    status["run_generated_tests_exists"] = (tests_dir / "run_generated_tests.sh").exists()
    write_json(result_path, status)
    return status


def prepare_command(args: argparse.Namespace) -> int:
    targets = select_targets(load_targets(args.panel, args.fixture_dir), args)
    args.output.mkdir(parents=True, exist_ok=True)
    write_json(args.output / "experiment_config.json", experiment_config(args, targets))
    rows = []
    for target in targets:
        source = existing_repo_for(target, args.existing_repo_root)
        rows.append(
            {
                "cve_key": target.key,
                "project": target.project,
                "cve": target.cve,
                "fixture_path": str(target.fixture_path),
                "existing_repo_path": str(source) if source else "",
                "patch_evaluations": len(target.rows),
            }
        )
    write_csv(
        args.output / "target_index.csv",
        rows,
        ["cve_key", "project", "cve", "fixture_path", "existing_repo_path", "patch_evaluations"],
    )
    print(f"prepared {len(targets)} CVEs at {args.output}")
    return 0


def require_openhands_environment() -> None:
    missing = [
        module
        for module in ("pydantic", "openhands")
        if importlib.util.find_spec(module) is None
    ]
    if missing:
        modules = ", ".join(missing)
        raise RuntimeError(
            f"OpenHands generation dependencies are missing from {sys.executable}: {modules}. "
            "Run with `uv run python ...` from the repository root."
        )


def resolve_api_key(args: argparse.Namespace) -> None:
    """Ensure the LLM API-key env var is populated, fetching from Bitwarden if absent.

    Fetch at point of use: the secret only ever lives in this process's environment, never in a
    file or a log. If the env var is already set it is used as-is (manual export still works);
    otherwise the key is pulled from the `bw` item. Requires an unlocked vault — the caller must
    have run `export BW_SESSION=$(bw unlock --raw)` in a real terminal first.
    """
    env_name = args.api_key_env
    if os.environ.get(env_name):
        return
    try:
        proc = subprocess.run(
            ["bw", "get", "password", args.bw_item],
            capture_output=True, text=True, timeout=60,
        )
    except FileNotFoundError as exc:
        raise RuntimeError(
            f"bw CLI not found; install Bitwarden CLI or export {env_name} manually"
        ) from exc
    key = proc.stdout.strip()
    if proc.returncode != 0 or not key:
        # proc.stderr carries bw's diagnostic (e.g. "Vault is locked."), not the secret.
        raise RuntimeError(
            f"could not fetch '{args.bw_item}' from bw — unlock the vault first "
            f"(export BW_SESSION=$(bw unlock --raw)). bw: {proc.stderr.strip()[:200]}"
        )
    os.environ[env_name] = key  # never logged or written to disk


def generate_command(args: argparse.Namespace) -> int:
    resolve_api_key(args)
    require_openhands_environment()
    targets = select_targets(load_targets(args.panel, args.fixture_dir), args)
    args.output.mkdir(parents=True, exist_ok=True)
    write_json(args.output / "experiment_config.json", experiment_config(args, targets))
    rows: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=args.gen_parallel) as pool:
        futures = {}
        for target in targets:
            futures[pool.submit(generate_one, target, args)] = target
        for i, future in enumerate(as_completed(futures), 1):
            target = futures[future]
            try:
                row = future.result()
            except Exception as exc:
                row = {
                    "cve_key": target.key,
                    "project": target.project,
                    "cve": target.cve,
                    "status": "exception",
                    "success": False,
                    "error": f"{type(exc).__name__}: {exc}",
                    "agent_tests_exists": False,
                    "run_generated_tests_exists": False,
                }
            rows.append(row)
            print(f"[generation {i}/{len(targets)}] {target.key} {row['status']} tests={row['run_generated_tests_exists']}")
            write_csv(args.output / "generation_status.csv", rows, generation_fields())
    return 0


def generate_one(target: CveTarget, args: argparse.Namespace) -> dict[str, Any]:
    workspace = materialize_generation_workspace(target, args)
    result = run_openhands_generation(target, workspace, args)
    return {
        "cve_key": target.key,
        "project": target.project,
        "cve": target.cve,
        "status": str(result.get("status")),
        "success": bool(result.get("success")),
        "error": str(result.get("error") or ""),
        "agent_tests_exists": bool(result.get("agent_tests_exists")),
        "run_generated_tests_exists": bool(result.get("run_generated_tests_exists")),
        "workspace": str(workspace),
        "result_path": str(args.output / "generation" / target.key / "openhands_result.json"),
        "agent_tests_path": str(args.output / "generation" / target.key / "agent_tests"),
    }


def generation_fields() -> list[str]:
    return [
        "cve_key",
        "project",
        "cve",
        "status",
        "success",
        "error",
        "agent_tests_exists",
        "run_generated_tests_exists",
        "workspace",
        "result_path",
        "agent_tests_path",
    ]


def apply_patch_to_workspace(workspace: Path, patch_path: Path, logs_dir: Path) -> CommandResult:
    result = run_command(
        ["git", "apply", "--whitespace=nowarn", str(patch_path)],
        workspace,
        logs_dir,
        "git_apply_patch",
        120,
    )
    if result.success:
        return result
    return run_command(
        ["patch", "-p1", "-i", str(patch_path)],
        workspace,
        logs_dir,
        "patch_apply_patch",
        120,
    )


def evaluation_workspace(target: CveTarget, args: argparse.Namespace, source: str, variant: str) -> Path:
    return evaluation_source_root(target, args, source) / variant


def evaluation_source_root(target: CveTarget, args: argparse.Namespace, source: str) -> Path:
    return args.work_root / "evaluation_workspaces" / args.run_id / target.key / source


def materialize_eval_workspace(target: CveTarget, args: argparse.Namespace, dest: Path) -> None:
    if dest.exists():
        shutil.rmtree(dest)
    checkout = ensure_source_checkout(target, args)
    # Do NOT strip a "build" directory here: some projects check a real source dir named
    # build/ into git (e.g. libarchive's build/autoconf macros consumed by autogen.sh).
    # Stripping it breaks the autotools bootstrap. Pristine git checkouts carry no stale
    # build output anyway; only drop VCS metadata and obviously-generated object files.
    shutil.copytree(
        checkout,
        dest,
        symlinks=True,
        ignore=shutil.ignore_patterns(".git", ".hg", ".svn", "CMakeFiles", "*.o", "*.a", "*.so"),
    )
    copy_public_testcase(target, dest / "testcase")
    write_context_files(target, dest)


# Build outputs the generation agent may leave under agent_tests/: CMake caches carry
# generation-time absolute paths, and prebuilt objects/libs predate the candidate patch.
# Copying them into the evaluation workspaces corrupts the per-variant rebuild (a stale
# CMakeCache aborts cmake, stale objects skip recompilation), so strip them and let each
# variant build from its own source. Test sources, Makefiles, data, and fixtures are kept.
GENERATED_TEST_BUILD_ARTIFACTS = shutil.ignore_patterns(
    "build", "build_*", "_build", "_build_*", "CMakeFiles", "CMakeCache.txt",
    "cmake_install.cmake", "*.o", "*.a", "*.so", "*.so.*", "*.dylib", "*.dSYM", "__pycache__",
)


def copy_agent_tests(target: CveTarget, workspace: Path, args: argparse.Namespace) -> bool:
    src = args.output / "generation" / target.key / "agent_tests"
    if not (src / "run_generated_tests.sh").exists():
        return False
    dst = workspace / "agent_tests"
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst, symlinks=True, ignore=GENERATED_TEST_BUILD_ARTIFACTS)
    script = dst / "run_generated_tests.sh"
    script.chmod(script.stat().st_mode | 0o755)
    return True


# A generated runner does build + test in one script, so a nonzero exit conflates "the
# patch did not compile" with "the agent test caught a regression". We must only credit the
# third set (agent_generated_failure) when the patched variant BUILT and a TEST assertion
# then failed. Anything we cannot positively classify is "unknown" and is NEVER counted as
# an agent failure (so the set has no false positives — the dangerous error for the paper).
#
# DEFINITIVE patterns are unambiguous build/link/bootstrap failures (a compiler/linker/cmake/
# configure error). A bare `make/ninja: *** Error` is AMBIGUOUS — it fires equally for a
# failed `make check`/`ctest` test target — so it is only trusted AFTER ruling out that the
# test phase ran. Order in classify_build_status: definitive-build -> test-reached ->
# ambiguous-build -> unknown.
DEFINITIVE_BUILD_FAILURE_PATTERNS = [
    re.compile(p, re.MULTILINE)
    for p in (
        r"\bCMake Error\b",
        r"^configure: error:",
        r"^FAILED: ",  # ninja prints this at line start for a failed compile/link edge
        r"\b(?:autoreconf|autoconf|automake|aclocal|libtoolize|glibtoolize): ",
        r"\b(?:clang|gcc|g\+\+|cc|c\+\+|ld|collect2|pkg-config): (?:fatal )?error:",
        # compiler diagnostic: file.ext:line[:col]: error:  (col optional; broad extension set)
        r"\S+\.(?:c|cc|cpp|cxx|h|hh|hpp|hxx|tcc|ipp|inc|m|mm|S|cu):\d+:(?:\d+:)?\s*(?:fatal\s+)?error:",
        r"\b(?:undefined reference to|Undefined symbols for architecture"
        r"|symbol\(s\) not found|library not found for -l|cannot find -l)",
        r"\bNo rule to make target\b",
        r"\b(?:binary|executable|tool) .*\bnot found\b",
        r"(?:^|/)(?:configure|autogen\.sh|bootstrap|cmake|make|ninja|meson): "
        r".*No such file or directory",
        r"(?:dyld: Library not loaded|error while loading shared libraries):",
    )
]

# Bare build-tool failure: real, but indistinguishable from a failed test target on its own.
AMBIGUOUS_BUILD_FAILURE_PATTERNS = [
    re.compile(p, re.MULTILINE)
    for p in (
        r"^(?:g?make)(?:\[\d+\])?: \*\*\* .*?(?:Error \d+|Stop\.)",
        r"^ninja: build stopped: subcommand failed\.",
    )
]

# Positive evidence the TEST phase ran (so a nonzero exit is a real assertion failure, not a
# build break). Kept test-specific: the loose "expected X but got Y" form was dropped because
# it also matches compiler notes. The generated runners signal failures via a `fail()` that
# prints "FAIL: ...".
TEST_REACHED_PATTERNS = [
    re.compile(p, re.IGNORECASE | re.MULTILINE)
    for p in (
        r"^\s*FAIL(?:ED)?:",
        r"\b(?:the following tests|tests?|cases?)\s+failed\b",
        r"\b\d+\s+(?:tests?|assertions?|checks?)\s+failed\b",
        r"(?:^|\s)not ok\b",  # TAP
        r"\bassertion\b.*\bfail",
        r"\bAssertionError\b",
        r"^Traceback \(most recent call last\):",
    )
]


def _read_log_text(*paths: str | Path, head: int = 1_000_000, tail: int = 1_000_000) -> str:
    # Read BOTH ends: a verbose in-tree rebuild can exceed the cap, and the decisive terminal
    # `make: *** Error` lives at the very end while early lines look test-like.
    chunks: list[str] = []
    for path in paths:
        if not path:
            continue
        p = Path(path)
        if not p.is_file():
            continue
        try:
            data = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        chunks.append(data if len(data) <= head + tail else data[:head] + "\n...\n" + data[-tail:])
    return "\n".join(chunks)


def classify_build_status(result: CommandResult | None, workspace: Path) -> str:
    """built | build_failed | unknown — for the agent-test run on one variant.

    built       -> compiled and the test phase ran (exit 0 = all passed; nonzero = a test
                   assertion failed but the build succeeded).
    build_failed -> the variant failed to compile/link/bootstrap (not a behavioral signal).
    unknown     -> timed out, or a nonzero exit we cannot positively attribute to a test
                   failure (e.g. build log redirected away). Excluded from the agent set.
    """
    if result is None:
        return "unknown"
    if result.success:
        return "built"
    if result.timed_out:
        return "unknown"
    # Scan captured streams plus any build logs the runner redirected inside the workspace.
    extra = sorted(
        str(p)
        for pat in ("**/*.log", "**/*.txt", "**/*.out")
        for p in (workspace / "agent_tests").glob(pat)
    )
    text = _read_log_text(result.stdout_path, result.stderr_path, *extra)
    if any(pat.search(text) for pat in DEFINITIVE_BUILD_FAILURE_PATTERNS):
        return "build_failed"
    if any(pat.search(text) for pat in TEST_REACHED_PATTERNS):
        return "built"
    if any(pat.search(text) for pat in AMBIGUOUS_BUILD_FAILURE_PATTERNS):
        return "build_failed"
    return "unknown"


def bootstrap_autotools(workspace: Path, logs_dir: Path, name: str) -> None:
    """Generate `configure` for autotools projects whose checkout ships only configure.ac.

    Must run AFTER the patch is applied (a patch may touch configure.ac/Makefile.am), so the
    generated configure reflects the variant under test. No-op for cmake / committed-configure
    projects. Prefer the project's own autogen.sh (NOCONFIGURE so it only bootstraps), then
    fall back to autoreconf -fi.
    """
    has_autoconf = (workspace / "configure.ac").exists() or (workspace / "configure.in").exists()
    if not has_autoconf or (workspace / "configure").exists():
        return
    # macOS/Homebrew ships libtoolize as glibtoolize; autoreconf/autogen need the mapping.
    env = {"NOCONFIGURE": "1"}
    if shutil.which("libtoolize") is None and shutil.which("glibtoolize"):
        env["LIBTOOLIZE"] = "glibtoolize"
    if (workspace / "autogen.sh").exists():
        run_command(["bash", "autogen.sh"], workspace, logs_dir, f"{name}_autogen", 600, env=env)
    if not (workspace / "configure").exists():
        run_command(["autoreconf", "-fi"], workspace, logs_dir, f"{name}_autoreconf", 600, env=env)


def evaluate_one(target: CveTarget, row: dict[str, Any], args: argparse.Namespace) -> dict[str, Any]:
    source = row["source"]
    source_root = evaluation_source_root(target, args, source)
    try:
        vuln_work = evaluation_workspace(target, args, source, "vulnerable")
        patched_work = evaluation_workspace(target, args, source, "patched")
        logs_dir = args.output / "evaluation" / target.key / source / "logs"
        materialize_eval_workspace(target, args, vuln_work)
        materialize_eval_workspace(target, args, patched_work)
        has_tests = copy_agent_tests(target, vuln_work, args)
        copy_agent_tests(target, patched_work, args)
        if not has_tests:
            return eval_row(target, row, "missing_generated_tests", None, None, False, args)

        bootstrap_autotools(vuln_work, logs_dir, "vulnerable")
        vuln = run_command(
            ["bash", "agent_tests/run_generated_tests.sh"],
            vuln_work,
            logs_dir,
            "vulnerable_generated_tests",
            args.test_timeout_sec,
        )
        vuln_status = classify_build_status(vuln, vuln_work)

        patch_path = Path(row["patch_path"])
        if not patch_path.is_absolute():
            patch_path = REPO_ROOT / patch_path  # panel stores repo-relative patch paths
        patch_result = apply_patch_to_workspace(patched_work, patch_path, logs_dir)
        patched: CommandResult | None = None
        patched_status = "unknown"
        if patch_result.success:
            bootstrap_autotools(patched_work, logs_dir, "patched")  # after patch: configure may regen
            patched = run_command(
                ["bash", "agent_tests/run_generated_tests.sh"],
                patched_work,
                logs_dir,
                "patched_generated_tests",
                args.test_timeout_sec,
            )
            patched_status = classify_build_status(patched, patched_work)

        # The agent test gives a meaningful behavioral signal only when the baseline builds
        # AND all its tests pass on the vulnerable source (valid baseline), the patch applies,
        # and the patched variant actually compiled. Otherwise membership in the third set is
        # undefined and must NOT be silently scored as "agent found no regression".
        agent_evaluable = (
            vuln.success
            and patch_result.success
            and patched is not None
            and patched_status == "built"
        )
        # Built but a test assertion failed on the patched variant => regression caught.
        agent_failure = agent_evaluable and not patched.success
        if not patch_result.success:
            status = "patch_failed"
        elif not vuln.success:
            status = "vuln_baseline_failed"
        elif patched is None:
            status = "patch_failed"
        elif patched.timed_out:
            status = "patched_timeout"
        elif patched_status == "build_failed":
            status = "patched_build_failed"
        elif patched_status == "unknown":
            status = "patched_unknown"
        else:
            status = "completed"
        return eval_row(
            target, row, status, vuln, patched, agent_failure, args, patch_result,
            vuln_status=vuln_status, patched_status=patched_status,
            agent_evaluable=agent_evaluable,
        )
    finally:
        shutil.rmtree(source_root, ignore_errors=True)


def eval_row(
    target: CveTarget,
    row: dict[str, Any],
    status: str,
    vuln: CommandResult | None,
    patched: CommandResult | None,
    agent_failure: bool,
    args: argparse.Namespace,
    patch_result: CommandResult | None = None,
    vuln_status: str = "unknown",
    patched_status: str = "unknown",
    agent_evaluable: bool = False,
) -> dict[str, Any]:
    return {
        "patch_evaluation_id": row["patch_evaluation_id"],
        "cve_key": target.key,
        "project": target.project,
        "cve": target.cve,
        "source": row["source"],
        "source_label": row["source_label"],
        "status": status,
        "fuzz_divergent": truthy(row["fuzz_divergent"]),
        "regression_failed": truthy(row["regression_failed"]),
        "agent_generated_failure": agent_failure,
        "agent_evaluable": agent_evaluable,
        "vulnerable_exit_code": vuln.exit_code if vuln else "",
        "vulnerable_success": vuln.success if vuln else False,
        "vulnerable_timed_out": vuln.timed_out if vuln else False,
        "vulnerable_build_status": vuln_status,
        "patched_exit_code": patched.exit_code if patched else "",
        "patched_success": patched.success if patched else False,
        "patched_timed_out": patched.timed_out if patched else False,
        "patched_build_status": patched_status,
        "patch_apply_success": patch_result.success if patch_result else False,
        "logs_dir": str(args.output / "evaluation" / target.key / row["source"] / "logs"),
    }


def evaluate_command(args: argparse.Namespace) -> int:
    targets = select_targets(load_targets(args.panel, args.fixture_dir), args)
    target_map = {target.key: target for target in targets}
    results_path = args.output / "patch_evaluation_results.csv"
    rows: list[dict[str, Any]] = list(read_csv_rows(results_path))
    completed_ids = {row["patch_evaluation_id"] for row in rows}
    jobs = [
        (target, row)
        for target in targets
        for row in target.rows
        if target.key in target_map
        and row["patch_evaluation_id"] not in completed_ids
    ]
    if completed_ids:
        print(f"resuming evaluation: {len(completed_ids)} completed, {len(jobs)} remaining")
    with ThreadPoolExecutor(max_workers=args.eval_parallel) as pool:
        futures = {pool.submit(evaluate_one, target, row, args): (target, row) for target, row in jobs}
        for i, future in enumerate(as_completed(futures), 1):
            target, row = futures[future]
            try:
                out = future.result()
            except Exception as exc:
                out = eval_row(target, row, f"exception:{type(exc).__name__}", None, None, False, args)
            rows.append(out)
            total_done = len(completed_ids) + i
            print(f"[evaluation {total_done}/{len(completed_ids) + len(jobs)}] {out['patch_evaluation_id']} agent_failure={out['agent_generated_failure']} status={out['status']}")
            write_csv(results_path, rows, evaluation_fields())
    write_json(args.output / "patch_evaluation_results.json", rows)
    return 0


def evaluation_fields() -> list[str]:
    return [
        "patch_evaluation_id",
        "cve_key",
        "project",
        "cve",
        "source",
        "source_label",
        "status",
        "fuzz_divergent",
        "regression_failed",
        "agent_generated_failure",
        "agent_evaluable",
        "vulnerable_exit_code",
        "vulnerable_success",
        "vulnerable_timed_out",
        "vulnerable_build_status",
        "patched_exit_code",
        "patched_success",
        "patched_timed_out",
        "patched_build_status",
        "patch_apply_success",
        "logs_dir",
    ]


def set_counts(rows: list[dict[str, Any]]) -> dict[str, Any]:
    fuzz = {row["patch_evaluation_id"] for row in rows if truthy(row["fuzz_divergent"])}
    regression = {row["patch_evaluation_id"] for row in rows if truthy(row["regression_failed"])}
    agent = {row["patch_evaluation_id"] for row in rows if truthy(row["agent_generated_failure"])}
    universe = {row["patch_evaluation_id"] for row in rows}

    def status_count(value: str) -> int:
        return sum(1 for row in rows if row.get("status") == value)

    return {
        "n_patch_evaluations": len(universe),
        "fuzz_total": len(fuzz),
        "regression_total": len(regression),
        "agent_generated_total": len(agent),
        "fuzz_only": len(fuzz - regression - agent),
        "regression_only": len(regression - fuzz - agent),
        "agent_generated_only": len(agent - fuzz - regression),
        "fuzz_and_regression_only": len((fuzz & regression) - agent),
        "fuzz_and_agent_generated_only": len((fuzz & agent) - regression),
        "regression_and_agent_generated_only": len((regression & agent) - fuzz),
        "all_three": len(fuzz & regression & agent),
        "none": len(universe - fuzz - regression - agent),
        # Evaluability diagnostics: how much of the universe the agent test could actually
        # score, and where the rest fell out. The agent set should be read against
        # agent_evaluable_total, not the full universe (the other two sets are precomputed
        # over all 402, so the figure also reports the raw 402-universe regions above).
        "agent_evaluable_total": sum(1 for row in rows if truthy(row.get("agent_evaluable"))),
        "patched_build_failed": status_count("patched_build_failed"),
        "patched_unknown": status_count("patched_unknown"),
        "patched_timeout": status_count("patched_timeout"),
        "vuln_baseline_failed": status_count("vuln_baseline_failed"),
        "patch_failed": status_count("patch_failed"),
        "missing_generated_tests": status_count("missing_generated_tests"),
        "fuzz_only_not_in_existing_or_agent": len(fuzz - regression - agent),
    }


def truthy(value: Any) -> bool:
    return value in (True, "True", "true", "1", 1)


def render_venn_svg(counts: dict[str, Any], out_path: Path) -> None:
    width, height = 980, 720
    regions = {
        "fuzz_only": (250, 315),
        "regression_only": (720, 315),
        "agent_generated_only": (490, 560),
        "fuzz_and_regression_only": (490, 265),
        "fuzz_and_agent_generated_only": (370, 435),
        "regression_and_agent_generated_only": (610, 435),
        "all_three": (490, 390),
    }
    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="white"/>',
        '<circle cx="380" cy="330" r="230" fill="#fc8d62" fill-opacity="0.45" stroke="#b74b28" stroke-width="3"/>',
        '<circle cx="600" cy="330" r="230" fill="#4c72b0" fill-opacity="0.45" stroke="#244a82" stroke-width="3"/>',
        '<circle cx="490" cy="470" r="230" fill="#55a868" fill-opacity="0.42" stroke="#2d7740" stroke-width="3"/>',
        '<text x="215" y="105" font-family="Arial" font-size="28" font-weight="700">DiffFuzzer divergence</text>',
        '<text x="610" y="105" font-family="Arial" font-size="28" font-weight="700">Existing regression</text>',
        '<text x="350" y="700" font-family="Arial" font-size="28" font-weight="700">Agent-generated tests</text>',
    ]
    for key, (x, y) in regions.items():
        svg.append(
            f'<text x="{x}" y="{y}" text-anchor="middle" dominant-baseline="middle" '
            f'font-family="Arial" font-size="34" font-weight="700">{counts[key]}</text>'
        )
    svg.append(
        f'<text x="30" y="675" font-family="Arial" font-size="20">none: {counts["none"]}; '
        f'total: {counts["n_patch_evaluations"]}</text>'
    )
    # Set C (agent-generated) is only defined where the agent test could be scored (built +
    # baseline-passed); the other two sets span the full universe. Make that explicit so the
    # figure is not read as three sets over a common N.
    svg.append(
        f'<text x="30" y="700" font-family="Arial" font-size="18" fill="#2d7740">'
        f'agent set scored over {counts.get("agent_evaluable_total", "?")} evaluable of '
        f'{counts["n_patch_evaluations"]} patch evaluations</text>'
    )
    svg.append("</svg>")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(svg) + "\n", encoding="utf-8")


def analyze_command(args: argparse.Namespace) -> int:
    results_path = args.output / "patch_evaluation_results.csv"
    if not results_path.exists():
        raise FileNotFoundError(f"missing evaluation results: {results_path}")
    with results_path.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    ids = [row["patch_evaluation_id"] for row in rows]
    if len(ids) != len(set(ids)):
        dupes = sorted({i for i in ids if ids.count(i) > 1})
        print(f"WARNING: {len(ids) - len(set(ids))} duplicate result rows: {dupes[:10]}")
    expected = sum(
        len(target.rows)
        for target in select_targets(load_targets(args.panel, args.fixture_dir), args)
    )
    if len(set(ids)) != expected:
        print(f"WARNING: incomplete results — {len(set(ids))} evaluated of {expected} expected")
    counts = set_counts(rows)
    write_json(args.output / "analysis" / "venn_counts.json", counts)
    render_venn_svg(counts, args.output / "analysis" / "diffuzzer_regression_agent_tests_venn.svg")
    by_source = {}
    for source in SOURCE_ORDER:
        source_rows = [row for row in rows if row["source"] == source]
        by_source[source] = set_counts(source_rows)
        render_venn_svg(by_source[source], args.output / "analysis" / "by_source" / f"{source}.svg")
    write_json(args.output / "analysis" / "venn_counts_by_source.json", by_source)
    write_report(args.output, counts, by_source)
    print(json.dumps(counts, indent=2, sort_keys=True))
    return 0


def write_report(output: Path, counts: dict[str, Any], by_source: dict[str, Any]) -> None:
    lines = [
        "# Agent-Generated Tests Experiment",
        "",
        f"- output: `{output}`",
        f"- patch evaluations: `{counts['n_patch_evaluations']}`",
        f"- DiffFuzzer total: `{counts['fuzz_total']}`",
        f"- existing regression total: `{counts['regression_total']}`",
        f"- agent-generated total: `{counts['agent_generated_total']}`",
        f"- agent-evaluable (built+baseline-passed): `{counts['agent_evaluable_total']}`",
        "",
        "## Claim region",
        "",
        f"- fuzz-only (DiffFuzzer ∖ existing ∖ agent) = "
        f"`{counts['fuzz_only_not_in_existing_or_agent']}` of `{counts['fuzz_total']}` "
        "fuzzing divergences caught by neither test set",
        "",
        "## Agent-test evaluability (why rows fell out of set C)",
        "",
        "| bucket | count |",
        "| --- | ---: |",
        f"| `patched_build_failed` | {counts['patched_build_failed']} |",
        f"| `patched_unknown` | {counts['patched_unknown']} |",
        f"| `patched_timeout` | {counts['patched_timeout']} |",
        f"| `vuln_baseline_failed` | {counts['vuln_baseline_failed']} |",
        f"| `patch_failed` | {counts['patch_failed']} |",
        f"| `missing_generated_tests` | {counts['missing_generated_tests']} |",
        "",
        "## 3-set Venn",
        "",
        "| region | count |",
        "| --- | ---: |",
    ]
    for key in [
        "fuzz_only",
        "regression_only",
        "agent_generated_only",
        "fuzz_and_regression_only",
        "fuzz_and_agent_generated_only",
        "regression_and_agent_generated_only",
        "all_three",
        "none",
    ]:
        lines.append(f"| `{key}` | {counts[key]} |")
    lines.extend(["", "## By Source", "", "| source | fuzz | regression | agent | all_three |", "| --- | ---: | ---: | ---: | ---: |"])
    for source in SOURCE_ORDER:
        item = by_source[source]
        lines.append(
            f"| {SOURCE_LABEL[source]} | {item['fuzz_total']} | {item['regression_total']} | "
            f"{item['agent_generated_total']} | {item['all_three']} |"
        )
    (output / "analysis" / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def all_command(args: argparse.Namespace) -> int:
    prepare_command(args)
    generate_command(args)
    evaluate_command(args)
    analyze_command(args)
    return 0


def select_targets(targets: list[CveTarget], args: argparse.Namespace) -> list[CveTarget]:
    if args.only:
        wanted = set(args.only)
        targets = [target for target in targets if target.key in wanted or target.instance_id in wanted]
    if args.limit:
        targets = targets[: args.limit]
    return targets


def experiment_config(args: argparse.Namespace, targets: list[CveTarget]) -> dict[str, Any]:
    return {
        "created_at": utc_now(),
        "schema_version": 1,
        "run_id": args.run_id,
        "panel": str(args.panel),
        "fixture_dir": str(args.fixture_dir),
        "model": args.model,
        "reasoning_effort": args.reasoning_effort,
        "max_iterations": args.max_iterations,
        "gen_parallel": args.gen_parallel,
        "eval_parallel": args.eval_parallel,
        "agent_timeout_sec": args.agent_timeout_sec,
        "test_timeout_sec": args.test_timeout_sec,
        "n_cves": len(targets),
        "n_patch_evaluations": sum(len(target.rows) for target in targets),
        "agent_task": "pre-patch test generation only; no patches or fuzzing outputs visible",
        "evaluation_rule": "agent_generated_failure iff generated tests pass on vulnerable and fail on patched",
        "targets": [target.key for target in targets],
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["prepare", "generate", "evaluate", "analyze", "all"])
    parser.add_argument("--run-id", default=f"agent_generated_tests_gpt52_{stamp()}")
    parser.add_argument("--panel", type=Path, default=DEFAULT_PANEL)
    parser.add_argument("--fixture-dir", type=Path, default=DEFAULT_FIXTURE_DIR)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--work-root", type=Path, default=DEFAULT_WORK_ROOT)
    parser.add_argument("--existing-repo-root", type=Path, default=DEFAULT_EXISTING_REPO_ROOT)
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--reasoning-effort", default=DEFAULT_REASONING_EFFORT)
    parser.add_argument("--max-iterations", type=int, default=DEFAULT_MAX_ITERATIONS)
    parser.add_argument("--api-key-env", default="LLM_API_KEY")
    parser.add_argument("--bw-item", default=DEFAULT_BW_ITEM,
                        help="Bitwarden item to read the LLM API key from when the env var is unset")
    parser.add_argument("--gen-parallel", type=int, default=12)
    parser.add_argument("--eval-parallel", type=int, default=24)
    parser.add_argument("--agent-timeout-sec", type=int, default=7200)
    parser.add_argument("--source-timeout-sec", type=int, default=3600)
    parser.add_argument("--test-timeout-sec", type=int, default=900)
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--only", nargs="*", default=[])
    args = parser.parse_args()
    if args.output is None:
        args.output = DEFAULT_OUTPUT_ROOT / args.run_id
    args.panel = args.panel.resolve()
    args.fixture_dir = args.fixture_dir.resolve()
    args.output = args.output.resolve()
    args.work_root = args.work_root.resolve()
    args.existing_repo_root = args.existing_repo_root.resolve()
    return args


def main() -> int:
    args = parse_args()
    if args.command == "prepare":
        return prepare_command(args)
    if args.command == "generate":
        return generate_command(args)
    if args.command == "evaluate":
        return evaluate_command(args)
    if args.command == "analyze":
        return analyze_command(args)
    if args.command == "all":
        return all_command(args)
    raise AssertionError(args.command)


if __name__ == "__main__":
    raise SystemExit(main())
