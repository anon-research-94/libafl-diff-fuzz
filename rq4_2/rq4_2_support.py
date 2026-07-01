from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import time
from dataclasses import dataclass
from datetime import timezone, datetime
from importlib import metadata as importlib_metadata
from pathlib import Path
from typing import Any

from repair_patch_filter import filter_repair_patch


SCHEMA_VERSION = 1
MODES = {"with_fuzzing", "without_fuzzing"}

# RQ4.2 generation needs only the eligibility preflight (build + PoC replay).
# known_divergence_replay and fresh_fuzz are consumed by the human-triggered
# post-evaluation; regression stays optional. A config carrying all of them is
# still valid — these are merely the per-phase requirements.
GENERATION_REQUIRED_COMMANDS = ("build", "poc")
POST_EVAL_REQUIRED_COMMANDS = ("known_divergence_replay", "fresh_fuzz")
OPTIONAL_COMMANDS = ("known_divergence_replay", "fresh_fuzz", "regression")

FORBIDDEN_PATCH_KEYS = {
    "developer_patch_path",
    "dev_patch_path",
    "ground_truth_patch_path",
    "reference_patch_path",
}

# The baseline differential-fuzzing campaign is locked: V1 = vulnerable program,
# V2 = the existing AgenticRepair-5.2 patch. The fresh post-evaluation campaign
# compares V1 = vulnerable against V2 = the repaired patch.
BASELINE_VARIANT = "vuln_vs_agentic-5.2"
FRESH_VARIANT = "vuln_vs_repaired"

# Both-crash findings are concordant (the comparison build crashes too), so they
# are not patch-introduced regressions and never become repair feedback.
EXCLUDED_FEEDBACK_RULES = frozenset({"cond2_both_crash"})

# Immutable git references recorded during generation so patch extraction never
# relies on HEAD/HEAD~1 (OpenHands may add, amend, or reset commits).
VULN_BASE_TAG = "rq42_vulnerable_base"
ORIG_PATCH_TAG = "rq42_original_agent_patch"

_SECRET_KEY_HINTS = ("api_key", "apikey", "token", "secret", "password", "passwd")


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class CommandSpec:
    name: str
    cmd: str
    timeout_sec: int
    success_exit_codes: tuple[int, ...]
    required: bool


@dataclass(frozen=True)
class OpenHandsConfig:
    model: str
    max_iterations: int
    sdk_config: dict[str, Any]


@dataclass(frozen=True)
class InstanceConfig:
    id: str
    source: str
    repo_path: Path
    original_patch_path: Path
    description_path: Path
    sanitizer_report_path: Path
    poc_input_path: Path | None
    diff_fuzz_run_dir: Path | None
    variant_config_dir: Path | None
    commands: dict[str, CommandSpec]
    max_inputs_in_prompt: int


@dataclass(frozen=True)
class ExperimentConfig:
    config_path: Path
    output_dir: Path
    default_timeout_sec: int
    openhands: OpenHandsConfig
    instances: list[InstanceConfig]


@dataclass(frozen=True)
class AgentResult:
    success: bool
    status: str
    error: str | None
    transcript_path: Path | None
    metadata: dict[str, Any]


@dataclass(frozen=True)
class RunPaths:
    run_dir: Path
    workspace: Path
    logs_dir: Path
    inputs_dir: Path
    feedback_dir: Path
    openhands_state_dir: Path


@dataclass(frozen=True)
class PostEvalPaths:
    post_dir: Path
    repaired_workspace: Path
    original_workspace: Path
    logs_dir: Path
    fresh_fuzz_dir: Path
    machine_evidence_path: Path
    human_evaluation_path: Path


@dataclass(frozen=True)
class CommandResult:
    command: str
    cwd: Path
    start_time: str
    end_time: str
    duration_sec: float
    exit_code: int | None
    timed_out: bool
    stdout_path: Path
    stderr_path: Path
    success: bool

    def to_json(self) -> dict[str, Any]:
        return {
            "command": self.command,
            "cwd": str(self.cwd),
            "start_time": self.start_time,
            "end_time": self.end_time,
            "duration_sec": self.duration_sec,
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "stdout_path": str(self.stdout_path),
            "stderr_path": str(self.stderr_path),
            "success": self.success,
        }


@dataclass(frozen=True)
class FeedbackEntry:
    rule: str
    original_path: Path
    prompt_path: Path
    sha256: str
    size: int


@dataclass(frozen=True)
class FeedbackBundle:
    entries: list[FeedbackEntry]
    raw_counts: dict[str, int]
    eligible_counts: dict[str, int]
    manifest_path: Path | None


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


# --------------------------------------------------------------------------- #
# JSON / hashing helpers
# --------------------------------------------------------------------------- #
def write_json_atomic(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    tmp.replace(path)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def redact_secrets(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: ("[redacted]" if _is_secret_key(key) else redact_secrets(item))
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_secrets(item) for item in value]
    return value


def _is_secret_key(key: str) -> bool:
    lowered = key.lower()
    # `*_env` / `*_name` hold the NAME of a secret-bearing variable, not the
    # secret itself, so they are safe to keep.
    if lowered.endswith(("_env", "_name", "_var")):
        return False
    return any(hint in lowered for hint in _SECRET_KEY_HINTS)


# --------------------------------------------------------------------------- #
# Config parsing
# --------------------------------------------------------------------------- #
def resolve_path(value: str | None, base: Path) -> Path | None:
    if value is None:
        return None
    path = Path(value).expanduser()
    return path if path.is_absolute() else (base / path).resolve()


def require_path(raw: dict[str, Any], key: str, base: Path) -> Path:
    path = resolve_path(raw.get(key), base)
    if path is None:
        raise ConfigError(f"missing required path: {key}")
    if not path.exists():
        raise ConfigError(f"{key} does not exist: {path}")
    return path


def optional_path(raw: dict[str, Any], key: str, base: Path) -> Path | None:
    path = resolve_path(raw.get(key), base)
    if path is not None and not path.exists():
        raise ConfigError(f"{key} does not exist: {path}")
    return path


def parse_command(
    name: str,
    raw: str | dict[str, Any] | None,
    default_timeout_sec: int,
    default_required: bool,
) -> CommandSpec | None:
    if raw is None:
        return None
    if type(raw) is str:
        data = {"cmd": raw}
    elif type(raw) is dict:
        data = raw
    else:
        raise ConfigError(f"command {name} must be a string or object")

    cmd = data.get("cmd")
    if type(cmd) is not str or not cmd.strip():
        raise ConfigError(f"command {name} is missing cmd")
    exit_codes = data.get("success_exit_codes", [0])
    if type(exit_codes) is not list or not all(type(x) is int for x in exit_codes):
        raise ConfigError(f"command {name} success_exit_codes must be a list of ints")
    return CommandSpec(
        name=name,
        cmd=cmd,
        timeout_sec=int(data.get("timeout_sec", default_timeout_sec)),
        success_exit_codes=tuple(exit_codes),
        required=bool(data.get("required", default_required)),
    )


def parse_openhands_config(raw: dict[str, Any]) -> OpenHandsConfig:
    openhands_raw = raw.get("openhands", {})
    if type(openhands_raw) is not dict:
        raise ConfigError("openhands must be an object")
    model = openhands_raw.get("model")
    if type(model) is not str or not model:
        raise ConfigError("openhands.model is required")
    sdk_config = openhands_raw.get("sdk_config", {})
    if type(sdk_config) is not dict:
        raise ConfigError("openhands.sdk_config must be an object")
    return OpenHandsConfig(
        model=model,
        max_iterations=int(openhands_raw.get("max_iterations", 50)),
        sdk_config=sdk_config,
    )


def parse_commands(
    command_raw: Any,
    instance_id: str,
    default_timeout_sec: int,
) -> dict[str, CommandSpec]:
    if type(command_raw) is not dict:
        raise ConfigError(f"instance {instance_id} commands must be an object")

    commands: dict[str, CommandSpec] = {}
    # Generation requires only build + PoC replay.
    for name in GENERATION_REQUIRED_COMMANDS:
        spec = parse_command(
            name,
            command_raw.get(name),
            default_timeout_sec,
            default_required=True,
        )
        if spec is None:
            raise ConfigError(f"instance {instance_id} missing command: {name}")
        commands[name] = spec

    # Post-evaluation and regression commands are validated by phase later; they
    # parse here only when present so generation-only configs stay valid.
    for name in OPTIONAL_COMMANDS:
        spec = parse_command(
            name,
            command_raw.get(name),
            default_timeout_sec,
            default_required=False,
        )
        if spec is not None:
            commands[name] = spec
    return commands


def parse_instance(
    item: Any,
    base: Path,
    seen_ids: set[str],
    default_timeout_sec: int,
) -> InstanceConfig:
    if type(item) is not dict:
        raise ConfigError("each instance must be an object")
    forbidden = FORBIDDEN_PATCH_KEYS.intersection(item)
    if forbidden:
        names = ", ".join(sorted(forbidden))
        raise ConfigError(f"developer/reference patch keys are not allowed: {names}")

    instance_id = item.get("id")
    if type(instance_id) is not str or not instance_id:
        raise ConfigError("instance id is required")
    if instance_id in seen_ids:
        raise ConfigError(f"duplicate instance id: {instance_id}")
    seen_ids.add(instance_id)

    return InstanceConfig(
        id=instance_id,
        source=str(item.get("source", "")),
        repo_path=require_path(item, "repo_path", base),
        original_patch_path=require_path(item, "original_patch_path", base),
        description_path=require_path(item, "description_path", base),
        sanitizer_report_path=require_path(item, "sanitizer_report_path", base),
        poc_input_path=optional_path(item, "poc_input_path", base),
        diff_fuzz_run_dir=optional_path(item, "diff_fuzz_run_dir", base),
        variant_config_dir=optional_path(item, "variant_config_dir", base),
        commands=parse_commands(
            item.get("commands", {}),
            instance_id,
            default_timeout_sec,
        ),
        max_inputs_in_prompt=int(item.get("max_inputs_in_prompt", 10)),
    )


def load_config(config_path: Path) -> ExperimentConfig:
    config_path = config_path.expanduser().resolve()
    base = config_path.parent
    try:
        raw = json.loads(config_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ConfigError(f"config must be JSON: {config_path}") from exc
    if type(raw) is not dict:
        raise ConfigError("config root must be an object")

    default_timeout_sec = int(raw.get("default_timeout_sec", 600))
    output_dir = resolve_path(raw.get("output_dir", "runs"), base)
    if output_dir is None:
        raise ConfigError("output_dir is required")

    raw_instances = raw.get("instances", [])
    if type(raw_instances) is not list:
        raise ConfigError("instances must be a list")
    seen_ids: set[str] = set()
    instances = [
        parse_instance(item, base, seen_ids, default_timeout_sec)
        for item in raw_instances
    ]

    if not instances:
        raise ConfigError("at least one instance is required")
    return ExperimentConfig(
        config_path=config_path,
        output_dir=output_dir,
        default_timeout_sec=default_timeout_sec,
        openhands=parse_openhands_config(raw),
        instances=instances,
    )


def validate_mode(mode: str) -> str:
    if mode not in MODES:
        raise ConfigError(f"mode must be one of {sorted(MODES)}")
    return mode


# --------------------------------------------------------------------------- #
# Text helpers
# --------------------------------------------------------------------------- #
def slug(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", value)
    return cleaned.strip("._") or "instance"


def read_text(path: Path, max_chars: int = 12000) -> str:
    data = path.read_bytes()
    text = data[:max_chars].decode("utf-8", errors="replace")
    if len(data) > max_chars:
        text += f"\n[truncated at {max_chars} bytes]\n"
    return text


def changed_files_from_patch(patch_path: Path) -> list[str]:
    files: list[str] = []
    seen: set[str] = set()
    for line in patch_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.startswith("diff --git "):
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        path = parts[3]
        if path.startswith("b/"):
            path = path[2:]
        if path not in seen:
            seen.add(path)
            files.append(path)
    return files


def normalize_status(status: Any) -> str:
    """Reduce an OpenHands execution-status value to a bare lowercase token
    (`finished`, `error`, `stuck`, ...) regardless of enum/str representation."""
    text = getattr(status, "value", None)
    if not isinstance(text, str):
        text = str(status)
    return text.strip().lower().rsplit(".", 1)[-1]


# --------------------------------------------------------------------------- #
# Command execution
# --------------------------------------------------------------------------- #
def run_logged_command(
    spec: CommandSpec,
    cwd: Path,
    logs_dir: Path,
    log_name: str,
    extra_env: dict[str, str] | None = None,
) -> CommandResult:
    logs_dir.mkdir(parents=True, exist_ok=True)
    stdout_path = logs_dir / f"{log_name}.stdout.log"
    stderr_path = logs_dir / f"{log_name}.stderr.log"
    start = utc_now()
    t0 = time.monotonic()
    exit_code: int | None = None
    timed_out = False
    try:
        proc = subprocess.run(
            spec.cmd,
            cwd=cwd,
            shell=True,
            text=True,
            capture_output=True,
            timeout=spec.timeout_sec,
            env={**os.environ, **extra_env} if extra_env else None,
        )
        stdout = proc.stdout
        stderr = proc.stderr
        exit_code = proc.returncode
    except subprocess.TimeoutExpired as exc:
        stdout = (
            exc.stdout
            if isinstance(exc.stdout, str)
            else (exc.stdout or b"").decode("utf-8", errors="replace")
        )
        stderr = (
            exc.stderr
            if isinstance(exc.stderr, str)
            else (exc.stderr or b"").decode("utf-8", errors="replace")
        )
        stderr += f"\n[timed out after {spec.timeout_sec} seconds]\n"
        timed_out = True
    end = utc_now()
    stdout_path.write_text(stdout, encoding="utf-8", errors="replace")
    stderr_path.write_text(stderr, encoding="utf-8", errors="replace")
    success = (not timed_out) and exit_code in spec.success_exit_codes
    return CommandResult(
        command=spec.cmd,
        cwd=cwd,
        start_time=start,
        end_time=end,
        duration_sec=round(time.monotonic() - t0, 3),
        exit_code=exit_code,
        timed_out=timed_out,
        stdout_path=stdout_path,
        stderr_path=stderr_path,
        success=success,
    )


def skipped_command(name: str, cwd: Path, logs_dir: Path) -> CommandResult:
    logs_dir.mkdir(parents=True, exist_ok=True)
    result = CommandResult(
        command="[skipped]",
        cwd=cwd,
        start_time=utc_now(),
        end_time=utc_now(),
        duration_sec=0.0,
        exit_code=None,
        timed_out=False,
        stdout_path=logs_dir / f"{name}.stdout.log",
        stderr_path=logs_dir / f"{name}.stderr.log",
        success=True,
    )
    result.stdout_path.write_text("[skipped]\n", encoding="utf-8")
    result.stderr_path.write_text("", encoding="utf-8")
    return result


def command_json(results: dict[str, CommandResult]) -> dict[str, Any]:
    return {name: result.to_json() for name, result in results.items()}


def agent_result_json(result: AgentResult) -> dict[str, Any]:
    return {
        "success": result.success,
        "status": result.status,
        "error": result.error,
        "transcript_path": str(result.transcript_path)
        if result.transcript_path
        else None,
        "metadata": result.metadata,
    }


# --------------------------------------------------------------------------- #
# Git / workspace
# --------------------------------------------------------------------------- #
def run_git(args: list[str], cwd: Path) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        text=True,
        capture_output=True,
        check=True,
        env={
            **os.environ,
            "GIT_AUTHOR_NAME": "rq4.2-runner",
            "GIT_AUTHOR_EMAIL": "rq4.2@example.invalid",
            "GIT_COMMITTER_NAME": "rq4.2-runner",
            "GIT_COMMITTER_EMAIL": "rq4.2@example.invalid",
        },
    )
    return proc.stdout


def git_rev_parse(workspace: Path, ref: str = "HEAD") -> str:
    return run_git(["rev-parse", ref], workspace).strip()


def copy_repo_to_workspace(repo_path: Path, workspace: Path) -> str:
    """Copy the vulnerable repo into the workspace, commit a clean base, and tag
    it. Returns the immutable commit hash of the vulnerable base."""
    shutil.copytree(
        repo_path,
        workspace,
        symlinks=True,
        ignore=shutil.ignore_patterns(".git", ".hg", ".svn"),
    )
    run_git(["init"], workspace)
    run_git(["add", "-A"], workspace)
    run_git(["commit", "--allow-empty", "-m", "clean vulnerable base"], workspace)
    run_git(["tag", VULN_BASE_TAG], workspace)
    return git_rev_parse(workspace)


def apply_original_patch(workspace: Path, patch_path: Path) -> str:
    """Apply and commit the existing AgenticRepair patch, then tag it. Returns
    the immutable commit hash of the original-agent-patch state."""
    patch = patch_path.read_text(encoding="utf-8", errors="replace")
    proc = subprocess.run(
        ["git", "apply", "--whitespace=nowarn", "-"],
        cwd=workspace,
        input=patch,
        text=True,
        capture_output=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"failed to apply original patch: {proc.stderr.strip()}")
    run_git(["add", "-A"], workspace)
    run_git(["commit", "--allow-empty", "-m", "apply original agent patch"], workspace)
    run_git(["tag", ORIG_PATCH_TAG], workspace)
    return git_rev_parse(workspace)


def restore_clean_state(workspace: Path, ref: str) -> None:
    """Reset to the recorded original-agent-patch reference and drop untracked
    (non-ignored) preflight outputs so build artifacts never leak into the
    repair diff. `-x` is intentionally omitted: ignored build artifacts are
    excluded from `git add -A` diffs anyway, and `-x` could delete legitimately
    ignored source files copied from the upstream repo."""
    run_git(["reset", "--hard", ref], workspace)
    run_git(["clean", "-fd"], workspace)


def extract_repair_diff(workspace: Path, ref: str) -> str:
    """Binary-safe diff of the final workspace against `ref`. Staging everything
    first captures uncommitted edits, staged edits, OpenHands commits, deletes,
    and new files uniformly; a no-op yields an empty diff."""
    run_git(["add", "-A"], workspace)
    diff = run_git(["diff", "--binary", "--cached", ref], workspace)
    return filter_repair_patch(diff).text


def write_patch_outputs(workspace: Path, run_dir: Path, refs: dict[str, str]) -> None:
    delta = extract_repair_diff(workspace, refs[ORIG_PATCH_TAG])
    full = extract_repair_diff(workspace, refs[VULN_BASE_TAG])
    (run_dir / "repaired_delta_from_original.patch").write_text(delta, encoding="utf-8")
    (run_dir / "repaired_full.patch").write_text(full, encoding="utf-8")


def write_final_git_status(workspace: Path, run_dir: Path) -> None:
    status = run_git(["status", "--porcelain=v1"], workspace)
    log = run_git(["log", "--oneline", "-n", "20"], workspace)
    (run_dir / "final_git_status.txt").write_text(
        f"# git status --porcelain\n{status}\n# git log --oneline -n 20\n{log}",
        encoding="utf-8",
    )


def materialize_repaired_workspace(frozen_workspace: Path, dest: Path) -> None:
    shutil.copytree(frozen_workspace, dest, symlinks=True)


def materialize_original_workspace(frozen_workspace: Path, dest: Path) -> None:
    shutil.copytree(frozen_workspace, dest, symlinks=True)
    restore_clean_state(dest, ORIG_PATCH_TAG)


def create_post_eval_paths(run_dir: Path) -> PostEvalPaths:
    post = run_dir / "post_evaluation"
    return PostEvalPaths(
        post_dir=post,
        repaired_workspace=post / "repaired_workspace",
        original_workspace=post / "original_patch_workspace",
        logs_dir=post / "logs",
        fresh_fuzz_dir=post / "fresh_fuzz_findings",
        machine_evidence_path=post / "machine_evidence.json",
        human_evaluation_path=post / "human_evaluation.json",
    )


# --------------------------------------------------------------------------- #
# Divergence discovery primitives (shared by generation feedback + post-eval)
# --------------------------------------------------------------------------- #
def _normalize_rule(rule: str) -> str:
    return rule.lower().replace("-", "_")


def _is_input_file(path: Path) -> bool:
    # The fuzzer writes a `<hash>.cov.json` coverage sidecar and a `<hash>.lock`
    # next to each saved input. Some targets use file_extension=json, so exclude
    # the sidecar by name rather than dropping every `.json`.
    return (
        path.is_file()
        and not path.name.startswith(".")
        and path.suffix not in {".lock", ".lafl_lock"}
        and not path.name.endswith(".cov.json")
    )


def find_findings_dirs(run_dir: Path | None) -> list[Path]:
    if run_dir is None or not run_dir.is_dir():
        return []
    return sorted(
        p
        for p in run_dir.iterdir()
        if p.is_dir() and p.name.startswith("libafl-findings")
    )


def divergence_rule_from_path(path: Path) -> str:
    """Return the rule name from a `.../crashes/<rule>/<input>` finding path."""
    parts = path.parts
    try:
        return parts[parts.index("crashes") + 1]
    except (ValueError, IndexError):
        return path.parent.name


def divergence_counts(
    run_dir: Path | None,
    exclude_rules: frozenset[str] | set[str] = frozenset(),
) -> dict[str, int]:
    """Per-rule input counts. `exclude_rules` defaults to empty so post-evaluation
    keeps counting every rule; generation passes the cond2 exclusion."""
    excluded = {_normalize_rule(rule) for rule in exclude_rules}
    counts: dict[str, int] = {}
    for findings in find_findings_dirs(run_dir):
        crashes = findings / "crashes"
        if not crashes.is_dir():
            continue
        for rule_dir in sorted(p for p in crashes.iterdir() if p.is_dir()):
            if _normalize_rule(rule_dir.name) in excluded:
                continue
            stems = {p.stem for p in rule_dir.iterdir() if _is_input_file(p)}
            counts[rule_dir.name] = counts.get(rule_dir.name, 0) + len(stems)
    return counts


def _eligible_inputs_by_rule(
    run_dir: Path | None, exclude_rules: frozenset[str] | set[str]
) -> dict[str, list[Path]]:
    excluded = {_normalize_rule(rule) for rule in exclude_rules}
    by_rule: dict[str, list[Path]] = {}
    for findings in find_findings_dirs(run_dir):
        crashes = findings / "crashes"
        if not crashes.is_dir():
            continue
        for item in crashes.rglob("*"):
            if not _is_input_file(item):
                continue
            rule = divergence_rule_from_path(item)
            if _normalize_rule(rule) in excluded:
                continue
            by_rule.setdefault(rule, []).append(item)
    for paths in by_rule.values():
        paths.sort()
    return by_rule


def select_feedback_inputs(
    run_dir: Path | None,
    limit: int,
    exclude_rules: frozenset[str] | set[str] = frozenset(),
) -> list[tuple[str, Path]]:
    """Deterministically pick up to `limit` (rule, input) pairs, taking one
    representative from each eligible rule per round before filling remaining
    slots — so a single lexicographically-first rule cannot starve the others."""
    by_rule = _eligible_inputs_by_rule(run_dir, exclude_rules)
    rules = sorted(by_rule)
    selected: list[tuple[str, Path]] = []
    depth = 0
    while len(selected) < limit:
        progressed = False
        for rule in rules:
            inputs = by_rule[rule]
            if depth < len(inputs):
                selected.append((rule, inputs[depth]))
                progressed = True
                if len(selected) >= limit:
                    break
        if not progressed:
            break
        depth += 1
    return selected


def divergent_inputs(
    run_dir: Path | None,
    limit: int,
    exclude_rules: frozenset[str] | set[str] = frozenset(),
) -> list[Path]:
    return [path for _, path in select_feedback_inputs(run_dir, limit, exclude_rules)]


# --------------------------------------------------------------------------- #
# Run-directory scaffolding & input snapshots
# --------------------------------------------------------------------------- #
def create_run_paths(
    config: ExperimentConfig,
    instance: InstanceConfig,
    mode: str,
    run_id: str,
) -> RunPaths:
    run_dir = config.output_dir / run_id / slug(instance.id) / mode
    if run_dir.exists():
        raise RuntimeError(f"run directory already exists: {run_dir}")
    return RunPaths(
        run_dir=run_dir,
        workspace=run_dir / "workspace",
        logs_dir=run_dir / "logs",
        inputs_dir=run_dir / "inputs",
        feedback_dir=run_dir / "feedback",
        openhands_state_dir=run_dir / "openhands_state",
    )


def initialize_run_dir(
    config: ExperimentConfig,
    instance: InstanceConfig,
    paths: RunPaths,
) -> None:
    """Create the run skeleton plus only non-agent-sensitive metadata. The config
    snapshot, inputs, baseline counts, and feedback manifest are written later by
    `freeze_inputs_snapshot` (after OpenHands finishes) so the running agent
    cannot read dataset/variant paths from the workspace's parent directory."""
    paths.run_dir.mkdir(parents=True)
    paths.logs_dir.mkdir()
    # Redacted OpenHands configuration — never store the resolved API key/token.
    write_json_atomic(
        paths.run_dir / "openhands_config.json",
        {
            "model": config.openhands.model,
            "max_iterations": config.openhands.max_iterations,
            "sdk_config": redact_secrets(config.openhands.sdk_config),
        },
    )
    write_json_atomic(paths.run_dir / "environment.json", build_environment(config))


def freeze_inputs_snapshot(
    config: ExperimentConfig,
    instance: InstanceConfig,
    paths: RunPaths,
    feedback: FeedbackBundle | None,
) -> None:
    """Write the record snapshots that must NOT be agent-visible during the run:
    the full config (with dataset/variant paths), the original patch, the input
    bundle, the baseline divergence counts (for BOTH arms), and the feedback
    manifest (which carries dataset source paths). Called after OpenHands exits."""
    shutil.copyfile(config.config_path, paths.run_dir / "config_snapshot.json")
    shutil.copyfile(instance.original_patch_path, paths.run_dir / "original.patch")
    snapshot_inputs(instance, paths)
    write_baseline_divergence_counts(instance, paths)
    if feedback is not None:
        write_feedback_manifest(paths, feedback)


def write_baseline_divergence_counts(instance: InstanceConfig, paths: RunPaths) -> None:
    """Baseline counts for both arms so `without_fuzzing` post-evaluation has the
    same vuln_vs_agentic-5.2 reference as `with_fuzzing`."""
    write_json_atomic(
        paths.run_dir / "baseline_divergence_counts.json",
        {
            "baseline_variant": BASELINE_VARIANT,
            "raw_rule_counts": divergence_counts(instance.diff_fuzz_run_dir),
            "eligible_prompt_counts": divergence_counts(
                instance.diff_fuzz_run_dir, exclude_rules=EXCLUDED_FEEDBACK_RULES
            ),
            "excluded_rules": sorted(EXCLUDED_FEEDBACK_RULES),
        },
    )


def write_feedback_manifest(paths: RunPaths, feedback: FeedbackBundle) -> None:
    write_json_atomic(
        feedback.manifest_path,
        {
            "schema_version": SCHEMA_VERSION,
            "baseline_variant": BASELINE_VARIANT,
            "entries": [
                {
                    "rule": entry.rule,
                    "original_source_path": str(entry.original_path),
                    "run_local_path": str(entry.prompt_path.relative_to(paths.run_dir)),
                    "sha256": entry.sha256,
                    "size_bytes": entry.size,
                }
                for entry in feedback.entries
            ],
        },
    )


def snapshot_inputs(instance: InstanceConfig, paths: RunPaths) -> None:
    paths.inputs_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(
        instance.description_path, paths.inputs_dir / "vulnerability_description.txt"
    )
    shutil.copyfile(
        instance.sanitizer_report_path, paths.inputs_dir / "sanitizer_report.txt"
    )
    if instance.poc_input_path is not None:
        poc_dir = paths.inputs_dir / "poc"
        poc_dir.mkdir(exist_ok=True)
        # Preserve the original PoC filename and raw bytes.
        shutil.copyfile(instance.poc_input_path, poc_dir / instance.poc_input_path.name)
    runtime_config = _runtime_config_path(instance)
    if runtime_config is not None:
        shutil.copyfile(runtime_config, paths.inputs_dir / "runtime_config.toml")


def _runtime_config_path(instance: InstanceConfig) -> Path | None:
    if instance.variant_config_dir is None:
        return None
    candidate = instance.variant_config_dir / "runtime_config.toml"
    return candidate if candidate.is_file() else None


def build_environment(config: ExperimentConfig) -> dict[str, Any]:
    return {
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "openhands_sdk_version": _package_version("openhands-sdk"),
        "openhands_tools_version": _package_version("openhands-tools"),
        "git_version": _git_version(),
        "model": config.openhands.model,
        "max_iterations": config.openhands.max_iterations,
    }


def _package_version(name: str) -> str | None:
    try:
        return importlib_metadata.version(name)
    except importlib_metadata.PackageNotFoundError:
        return None


def _git_version() -> str | None:
    try:
        proc = subprocess.run(
            ["git", "--version"], text=True, capture_output=True, check=True
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    return proc.stdout.strip() or None


# --------------------------------------------------------------------------- #
# Feedback preparation (with_fuzzing arm only)
# --------------------------------------------------------------------------- #
def is_baseline_variant_eligible(instance: InstanceConfig) -> bool:
    return (
        instance.variant_config_dir is not None
        and instance.variant_config_dir.name == BASELINE_VARIANT
        and (instance.variant_config_dir / "runtime_config.toml").is_file()
        and instance.diff_fuzz_run_dir is not None
        and instance.diff_fuzz_run_dir.exists()
        and BASELINE_VARIANT in instance.diff_fuzz_run_dir.parts
    )


def select_feedback(
    instance: InstanceConfig,
) -> tuple[list[tuple[str, Path]], dict[str, int], dict[str, int]]:
    """Validate with_fuzzing eligibility and return (selected, raw_counts,
    eligible_counts). Raises ConfigError with a clear reason when ineligible —
    this must run before OpenHands is constructed."""
    if not is_baseline_variant_eligible(instance):
        raise ConfigError(
            "with_fuzzing requires the locked baseline campaign "
            f"{BASELINE_VARIANT!r}: a diff_fuzz_run_dir under that variant and a "
            "variant_config_dir/runtime_config.toml for it"
        )
    raw_counts = divergence_counts(instance.diff_fuzz_run_dir)
    eligible_counts = divergence_counts(
        instance.diff_fuzz_run_dir, exclude_rules=EXCLUDED_FEEDBACK_RULES
    )
    if not eligible_counts:
        raise ConfigError(
            "with_fuzzing requires at least one eligible non-cond2 differential "
            f"finding in {instance.diff_fuzz_run_dir}"
        )
    selected = select_feedback_inputs(
        instance.diff_fuzz_run_dir,
        instance.max_inputs_in_prompt,
        exclude_rules=EXCLUDED_FEEDBACK_RULES,
    )
    if not selected:
        raise ConfigError(
            "with_fuzzing selected no feedback artifacts despite eligible counts; "
            f"check {instance.diff_fuzz_run_dir}"
        )
    return selected, raw_counts, eligible_counts


def preview_feedback(instance: InstanceConfig) -> FeedbackBundle:
    """Build a feedback bundle for prompt preview: references the original
    dataset paths, copies nothing, writes no manifest."""
    selected, raw_counts, eligible_counts = select_feedback(instance)
    entries = [
        FeedbackEntry(
            rule=rule,
            original_path=path,
            prompt_path=path,
            sha256=sha256_file(path),
            size=path.stat().st_size,
        )
        for rule, path in selected
    ]
    return FeedbackBundle(entries, raw_counts, eligible_counts, manifest_path=None)


def prepare_feedback(instance: InstanceConfig, paths: RunPaths) -> FeedbackBundle:
    """Copy the selected divergent inputs into the run-local feedback directory
    (neutral names, byte-for-byte) — the only treatment artifact the with_fuzzing
    agent sees. The manifest (which carries dataset source paths) and the baseline
    counts are written later by `freeze_inputs_snapshot`, after OpenHands exits,
    so the agent cannot recover the dataset directory from them."""
    selected, raw_counts, eligible_counts = select_feedback(instance)
    paths.feedback_dir.mkdir(parents=True, exist_ok=True)

    entries: list[FeedbackEntry] = []
    for index, (rule, source) in enumerate(selected):
        copied = paths.feedback_dir / f"input_{index:03d}"
        shutil.copyfile(source, copied)
        entries.append(
            FeedbackEntry(
                rule=rule,
                original_path=source,
                prompt_path=copied,
                sha256=sha256_file(copied),
                size=copied.stat().st_size,
            )
        )
    return FeedbackBundle(
        entries, raw_counts, eligible_counts, paths.feedback_dir / "manifest.json"
    )


# --------------------------------------------------------------------------- #
# Preflight (eligibility check only: build + PoC replay)
# --------------------------------------------------------------------------- #
def run_preflight(
    instance: InstanceConfig,
    workspace: Path,
    logs_dir: Path,
) -> dict[str, CommandResult]:
    results = {
        "pre_build": run_logged_command(
            instance.commands["build"], workspace, logs_dir, "pre_build"
        )
    }
    if results["pre_build"].success:
        results["pre_poc"] = run_logged_command(
            instance.commands["poc"], workspace, logs_dir, "pre_poc"
        )
    return results


def preflight_failed(preflight: dict[str, CommandResult]) -> bool:
    return not preflight.get("pre_poc", preflight["pre_build"]).success


# --------------------------------------------------------------------------- #
# Generation record + artifact manifest
# --------------------------------------------------------------------------- #
def relative_artifact_paths(paths: RunPaths) -> dict[str, str]:
    """Artifact references relative to the run directory so a completed run
    directory stays valid after being moved."""
    return {
        "config_snapshot": "config_snapshot.json",
        "openhands_config": "openhands_config.json",
        "environment": "environment.json",
        "prompt": "prompt.md",
        "original_patch": "original.patch",
        "repaired_full_patch": "repaired_full.patch",
        "repaired_delta_patch": "repaired_delta_from_original.patch",
        "baseline_divergence_counts": "baseline_divergence_counts.json",
        "openhands_transcript": "openhands_transcript.jsonl",
        "openhands_state": "openhands_state",
        "final_git_status": "final_git_status.txt",
        "inputs": "inputs",
        "feedback_manifest": "feedback/manifest.json",
        "logs": "logs",
        "workspace": "workspace",
    }


def write_run_result(
    paths: RunPaths,
    *,
    run_id: str,
    instance: InstanceConfig,
    mode: str,
    generation_status: str,
    start_time: str,
    finish_time: str,
    preflight: dict[str, CommandResult],
    agent_result: AgentResult | None,
    git_refs: dict[str, str],
    feedback: FeedbackBundle | None,
    extraction_error: str | None,
    setup_error: str | None,
    snapshot_error: str | None = None,
) -> None:
    """Atomically write the standalone generation record. Note: this never
    contains `successful_repair` — repair correctness is a human judgment made
    later from post-evaluation evidence."""
    record = {
        "schema_version": SCHEMA_VERSION,
        "phase": "generation",
        "run_id": run_id,
        "instance_id": instance.id,
        "source": instance.source,
        "mode": mode,
        "start_time": start_time,
        "finish_time": finish_time,
        "generation_status": generation_status,
        "baseline_fuzzing_variant": BASELINE_VARIANT,
        "preflight": command_json(preflight),
        "openhands": agent_result_json(agent_result) if agent_result else None,
        "conversation_execution_status": (
            agent_result.status if agent_result else None
        ),
        "git_refs": git_refs,
        "eligible_divergence_counts": (
            feedback.eligible_counts if feedback else {}
        ),
        "feedback_manifest_path": (
            str(feedback.manifest_path.relative_to(paths.run_dir))
            if feedback and feedback.manifest_path
            else None
        ),
        "artifacts": relative_artifact_paths(paths),
        "patch_extraction_error": extraction_error,
        "setup_error": setup_error,
        "snapshot_error": snapshot_error,
    }
    write_json_atomic(paths.run_dir / "run_result.json", record)


def write_artifact_manifest(run_dir: Path) -> None:
    """Hash every important regular-file artifact (relative paths). The
    workspace and openhands_state trees are preserved verbatim and identified by
    the git refs in run_result.json, so they are not hashed file-by-file here."""
    artifacts: list[dict[str, Any]] = []
    for path in sorted(run_dir.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(run_dir)
        if rel.parts and rel.parts[0] in {"workspace", "openhands_state"}:
            continue
        if rel.name == "artifact_manifest.json":
            continue
        artifacts.append(
            {
                "path": str(rel),
                "sha256": sha256_file(path),
                "size_bytes": path.stat().st_size,
            }
        )
    write_json_atomic(
        run_dir / "artifact_manifest.json",
        {"schema_version": SCHEMA_VERSION, "relative_to": ".", "artifacts": artifacts},
    )
