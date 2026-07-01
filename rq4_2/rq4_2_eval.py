from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from rq4_2_support import (
    BASELINE_VARIANT,
    FRESH_VARIANT,
    POST_EVAL_REQUIRED_COMMANDS,
    SCHEMA_VERSION,
    CommandResult,
    CommandSpec,
    ConfigError,
    PostEvalPaths,
    command_json,
    create_post_eval_paths,
    divergence_counts,
    find_findings_dirs,
    materialize_original_workspace,
    materialize_repaired_workspace,
    parse_commands,
    run_logged_command,
    sha256_file,
    skipped_command,
    utc_now,
    write_json_atomic,
)


def _read_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


SEVERE_DIVERGENCE_RULES = {
    "cond1_v2_crash",
    "v2_crash_only",
    "v2crashonly",
    "v2_signal_killed",
    "patched_crash_only",
    "patched_signal_killed",
}


def severe_divergence_total(counts: dict[str, int]) -> int:
    total = 0
    for rule, count in counts.items():
        normalized = rule.lower().replace("-", "_")
        if normalized in SEVERE_DIVERGENCE_RULES:
            total += count
    return total


def divergence_metrics(
    before: dict[str, int], after: dict[str, int], fresh_fuzz_ran: bool
) -> dict[str, int | bool]:
    """Primary RQ4.2 machine-evidence metrics: whether overall
    divergences decreased under the matched fresh vuln_vs_repaired campaign and
    whether severe patched-only crash divergences were eliminated. These are
    descriptive evidence for human adjudication, NOT an automatic correctness
    oracle. `fresh_fuzz_ran` guards against a missing/empty campaign being read
    as "all divergences resolved": reduction/clean are only credited when the
    fresh campaign actually ran and produced findings output."""
    before_total = sum(before.values())
    after_total = sum(after.values())
    severe_before = severe_divergence_total(before)
    severe_after = severe_divergence_total(after)
    return {
        "divergence_before_total": before_total,
        "divergence_after_total": after_total,
        "divergence_delta": before_total - after_total,
        "divergence_reduced": (
            fresh_fuzz_ran and before_total > 0 and after_total < before_total
        ),
        "severe_divergence_before_total": severe_before,
        "severe_divergence_after_total": severe_after,
        "severe_divergence_delta": severe_before - severe_after,
        "severe_divergence_clean": fresh_fuzz_ran and severe_after == 0,
    }


def read_failing_tests(path: Path) -> set[str] | None:
    """Failing-test ids the regression command wrote to RQ42_REGRESSION_RESULTS,
    or None when the command produced no results file (delta unavailable)."""
    if not path.exists():
        return None
    return {
        line.strip()
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
        if line.strip()
    }


def regression_delta(
    original_failing: set[str] | None, repaired_failing: set[str] | None
) -> dict[str, Any]:
    if original_failing is None or repaired_failing is None:
        return {
            "regression_delta_available": False,
            "regression_new": [],
            "regression_fixed": [],
            "regression_new_count": 0,
            "regression_fixed_count": 0,
        }
    new = sorted(repaired_failing - original_failing)
    fixed = sorted(original_failing - repaired_failing)
    return {
        "regression_delta_available": True,
        "regression_new": new,
        "regression_fixed": fixed,
        "regression_new_count": len(new),
        "regression_fixed_count": len(fixed),
    }


# --------------------------------------------------------------------------- #
# Post-evaluation machine evidence (human-triggered; operates on copies)
# --------------------------------------------------------------------------- #
def collect_machine_evidence(
    *,
    commands: dict[str, CommandSpec],
    repaired_workspace: Path,
    original_workspace: Path,
    post_paths: PostEvalPaths,
    base_env: dict[str, str],
    run_result: dict[str, Any],
    baseline_counts: dict[str, Any],
    repaired_full_sha: str | None,
    repaired_delta_sha: str | None,
) -> dict[str, Any]:
    """Run build, PoC replay, known-divergence replay, fresh vuln_vs_repaired
    fuzzing, and the optional regression delta on the COPIED workspaces. Returns
    raw, descriptive evidence only — it never decides whether a divergence is
    harmful and never sets `successful_repair`."""
    logs = post_paths.logs_dir
    logs.mkdir(parents=True, exist_ok=True)

    results: dict[str, CommandResult] = {
        "build": run_logged_command(
            commands["build"], repaired_workspace, logs, "build", base_env
        )
    }
    results["poc"] = run_logged_command(
        commands["poc"], repaired_workspace, logs, "poc", base_env
    )
    results["known_divergence_replay"] = run_logged_command(
        commands["known_divergence_replay"],
        repaired_workspace,
        logs,
        "known_divergence_replay",
        base_env,
    )
    # Skip the expensive Docker-bound fresh campaign if the repaired tree does
    # not build; the failure is already captured by the build result.
    if results["build"].success:
        results["fresh_fuzz"] = run_logged_command(
            commands["fresh_fuzz"], repaired_workspace, logs, "fresh_fuzz", base_env
        )
    else:
        results["fresh_fuzz"] = skipped_command("fresh_fuzz", repaired_workspace, logs)

    delta = _regression_delta_on_copies(
        commands, repaired_workspace, original_workspace, logs, base_env, results
    )

    after_counts = divergence_counts(post_paths.fresh_fuzz_dir)
    fresh_ran = results["fresh_fuzz"].success and bool(
        find_findings_dirs(post_paths.fresh_fuzz_dir)
    )
    fresh_cmd = commands["fresh_fuzz"].cmd
    # Before = the baseline vuln_vs_agentic-5.2 campaign (all rules); after = the
    # fresh vuln_vs_repaired campaign. Both span the full rule set so "overall"
    # and "severe" reductions are comparable.
    before_counts = baseline_counts.get("raw_rule_counts", {})
    metrics = divergence_metrics(before_counts, after_counts, fresh_ran)
    return {
        "schema_version": SCHEMA_VERSION,
        "phase": "post_evaluation",
        "run_id": run_result.get("run_id"),
        "instance_id": run_result.get("instance_id"),
        "mode": run_result.get("mode"),
        "evaluated_at": utc_now(),
        "commands": command_json(results),
        "build_success": results["build"].success,
        "poc_success": results["poc"].success,
        "known_divergence_replay_success": results["known_divergence_replay"].success,
        "fresh_fuzz_ran": fresh_ran,
        "baseline_campaign": {
            "variant": BASELINE_VARIANT,
            "raw_rule_counts": baseline_counts.get("raw_rule_counts", {}),
            "eligible_prompt_counts": baseline_counts.get("eligible_prompt_counts", {}),
            "config": "runtime_config.toml snapshot under inputs/",
        },
        "fresh_campaign": {
            "variant": FRESH_VARIANT,
            "counts": after_counts,
            "severe_total": severe_divergence_total(after_counts),
            "output_dir": str(post_paths.fresh_fuzz_dir),
            "command": fresh_cmd,
        },
        # Primary RQ4.2 machine evidence: divergence reduction
        # and severe-divergence elimination, plus the regression delta below.
        # Evidence for human adjudication only — never an automatic correctness
        # oracle and never sets `successful_repair`.
        "divergence_metrics": metrics,
        "regression_delta": delta,
        "evaluated_artifact_hashes": {
            "repaired_full_patch_sha256": repaired_full_sha,
            "repaired_delta_patch_sha256": repaired_delta_sha,
        },
        "comparison_note": (
            "divergence_metrics and regression_delta are descriptive evidence for "
            "human adjudication, not a verdict. Before/after totals are only "
            "comparable when campaign budgets, seeds, and rule sets match — see "
            "both campaign configs above. Some divergences may be benign or "
            "improvements over the vulnerable program, so whether any divergence "
            "is harmful and whether the repair succeeded are human judgments made "
            "in human_evaluation.json."
        ),
    }


def _regression_delta_on_copies(
    commands: dict[str, CommandSpec],
    repaired_workspace: Path,
    original_workspace: Path,
    logs: Path,
    base_env: dict[str, str],
    results: dict[str, CommandResult],
) -> dict[str, Any]:
    regression = commands.get("regression")
    if regression is None:
        results["regression"] = skipped_command("regression", repaired_workspace, logs)
        return regression_delta(None, None)

    original_results = logs / "original_regression_results.txt"
    repaired_results = logs / "regression_results.txt"
    # Build the original-agent-patch baseline copy before measuring its failing
    # set, so the delta compares like-for-like built trees.
    run_logged_command(
        commands["build"], original_workspace, logs, "original_build", base_env
    )
    run_logged_command(
        regression,
        original_workspace,
        logs,
        "original_regression",
        {**base_env, "RQ42_REGRESSION_RESULTS": str(original_results)},
    )
    results["regression"] = run_logged_command(
        regression,
        repaired_workspace,
        logs,
        "regression",
        {**base_env, "RQ42_REGRESSION_RESULTS": str(repaired_results)},
    )
    return regression_delta(
        read_failing_tests(original_results), read_failing_tests(repaired_results)
    )


def human_evaluation_template(run_result: dict[str, Any]) -> dict[str, Any]:
    """A blank human-adjudication record. The reviewer fills the fields and sets
    `status` to `complete`; until then the run is human-evaluation pending."""
    return {
        "schema_version": SCHEMA_VERSION,
        "phase": "human_evaluation",
        "status": "pending",
        "run_id": run_result.get("run_id"),
        "instance_id": run_result.get("instance_id"),
        "mode": run_result.get("mode"),
        "reviewer_id": None,
        "review_timestamp": None,
        "blinded_to_arm": None,
        "baseline_finding_harmful": None,
        "security_fix_intact": None,
        "known_harmful_findings_resolved": None,
        "new_regression_introduced": None,
        "patch_quality_improved": None,
        "successful_repair": None,
        "rationale": "",
    }


def write_human_evaluation_template(
    post_paths: PostEvalPaths, run_result: dict[str, Any]
) -> bool:
    """Write the template only if no human record exists yet, so re-running
    machine evidence never clobbers a reviewer's adjudication. Returns True when
    a fresh template was written."""
    if post_paths.human_evaluation_path.exists():
        return False
    write_json_atomic(
        post_paths.human_evaluation_path, human_evaluation_template(run_result)
    )
    return True


# --------------------------------------------------------------------------- #
# Post-evaluation orchestration (human-triggered; operates on copies)
# --------------------------------------------------------------------------- #
def _commands_from_snapshot(run_dir: Path, instance_id: str) -> dict[str, CommandSpec]:
    raw = _read_json(run_dir / "config_snapshot.json")
    default_timeout = int(raw.get("default_timeout_sec", 600))
    for item in raw.get("instances", []):
        if item.get("id") == instance_id:
            return parse_commands(item.get("commands", {}), instance_id, default_timeout)
    raise ConfigError(f"instance {instance_id} not found in config snapshot")


def post_evaluate(run_dir: Path) -> Path:
    run_dir = run_dir.expanduser().resolve()
    run_result_path = run_dir / "run_result.json"
    if not run_result_path.is_file():
        raise ConfigError(f"no generation record (run_result.json) under {run_dir}")
    run_result = _read_json(run_result_path)
    if run_result.get("generation_status") != "completed":
        raise ConfigError(
            "refusing post-evaluation: generation_status is "
            f"{run_result.get('generation_status')!r}, expected 'completed'"
        )

    commands = _commands_from_snapshot(run_dir, run_result["instance_id"])
    missing = [name for name in POST_EVAL_REQUIRED_COMMANDS if name not in commands]
    if missing:
        raise ConfigError(
            f"post-evaluation requires commands: {', '.join(sorted(missing))}"
        )
    # The fresh campaign is labeled vuln_vs_repaired, so it MUST fuzz the repaired
    # patch via the absolute env var — never a stale ./repaired_full.patch or the
    # baseline agentic patch. Refuse to record otherwise-mislabeled evidence.
    fresh_cmd = commands["fresh_fuzz"].cmd
    if "RQ42_REPAIRED_FULL_PATCH" not in fresh_cmd:
        raise ConfigError(
            'fresh_fuzz must consume "$RQ42_REPAIRED_FULL_PATCH" so the fresh '
            f"campaign is {FRESH_VARIANT} (v2 = the repaired patch); refusing to "
            f"record a potentially mislabeled campaign. Got: {fresh_cmd!r}"
        )

    post = create_post_eval_paths(run_dir)
    if post.post_dir.exists():
        raise RuntimeError(
            f"post_evaluation already exists at {post.post_dir}; remove it to re-run"
        )
    post.post_dir.mkdir(parents=True)
    post.logs_dir.mkdir()
    post.fresh_fuzz_dir.mkdir()

    # Operate strictly on copies; the frozen generation workspace is immutable.
    frozen_workspace = run_dir / "workspace"
    materialize_repaired_workspace(frozen_workspace, post.repaired_workspace)
    materialize_original_workspace(frozen_workspace, post.original_workspace)

    repaired_full = run_dir / "repaired_full.patch"
    repaired_delta = run_dir / "repaired_delta_from_original.patch"
    base_env = {
        "RQ42_RUN_DIR": str(run_dir),
        "RQ42_REPAIRED_FULL_PATCH": str(repaired_full),
        "RQ42_REPAIRED_DELTA_PATCH": str(repaired_delta),
        "RQ42_FRESH_FUZZ_OUTPUT_DIR": str(post.fresh_fuzz_dir),
    }
    feedback_manifest = run_dir / "feedback" / "manifest.json"
    if feedback_manifest.is_file():
        base_env["RQ42_FEEDBACK_MANIFEST"] = str(feedback_manifest)

    evidence = collect_machine_evidence(
        commands=commands,
        repaired_workspace=post.repaired_workspace,
        original_workspace=post.original_workspace,
        post_paths=post,
        base_env=base_env,
        run_result=run_result,
        baseline_counts=(
            _read_json(run_dir / "baseline_divergence_counts.json")
            if (run_dir / "baseline_divergence_counts.json").is_file()
            else {}
        ),
        repaired_full_sha=sha256_file(repaired_full) if repaired_full.is_file() else None,
        repaired_delta_sha=(
            sha256_file(repaired_delta) if repaired_delta.is_file() else None
        ),
    )
    write_json_atomic(post.machine_evidence_path, evidence)
    write_human_evaluation_template(post, run_result)
    return post.post_dir


# --------------------------------------------------------------------------- #
# Summarization (generation completeness + evidence/adjudication state)
# --------------------------------------------------------------------------- #
SUMMARY_FIELDS = [
    "instance_id",
    "source",
    "mode",
    "generation_status",
    "generation_completed",
    "openhands_status",
    "machine_evidence_collected",
    "human_evaluation_status",
    "successful_repair",
    "error",
]


def summary_row(run_dir: Path) -> dict[str, Any]:
    run_result = _read_json(run_dir / "run_result.json")
    machine = run_dir / "post_evaluation" / "machine_evidence.json"
    human = _read_json(run_dir / "post_evaluation" / "human_evaluation.json")
    openhands = run_result.get("openhands") or {}

    human_status = human.get("status", "pending") if human else "pending"
    successful_repair = (
        human.get("successful_repair") if human_status == "complete" else None
    )
    return {
        "instance_id": run_result.get("instance_id"),
        "source": run_result.get("source"),
        "mode": run_result.get("mode"),
        "generation_status": run_result.get("generation_status"),
        "generation_completed": run_result.get("generation_status") == "completed",
        "openhands_status": run_result.get("conversation_execution_status"),
        "machine_evidence_collected": machine.is_file(),
        "human_evaluation_status": human_status,
        "successful_repair": successful_repair,
        "error": openhands.get("error") or run_result.get("setup_error"),
    }


def aggregate_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in rows:
        groups.setdefault((str(row["source"]), str(row["mode"])), []).append(row)
    output = []
    for (source, mode), items in sorted(groups.items()):
        human_complete = [
            item for item in items if item["human_evaluation_status"] == "complete"
        ]
        human_success = sum(1 for item in human_complete if item["successful_repair"])
        output.append(
            {
                "source": source,
                "mode": mode,
                "attempted": len(items),
                "generation_completed": sum(
                    1 for item in items if item["generation_completed"]
                ),
                "machine_evidence_collected": sum(
                    1 for item in items if item["machine_evidence_collected"]
                ),
                "human_evaluation_pending": sum(
                    1 for item in items if item["human_evaluation_status"] != "complete"
                ),
                "human_evaluation_complete": len(human_complete),
                # Repair success is reported ONLY from completed human
                # adjudication — never inferred from machine evidence.
                "human_adjudicated_success": human_success,
            }
        )
    return output


def markdown_table(rows: list[dict[str, Any]], fields: list[str]) -> str:
    header = "| " + " | ".join(fields) + " |"
    divider = "| " + " | ".join("---" for _ in fields) + " |"
    body = []
    for row in rows:
        values = [str(row.get(field, "")).replace("\n", " ") for field in fields]
        body.append("| " + " | ".join(values) + " |")
    return "\n".join([header, divider, *body])


def summarize_run(run_dir: Path) -> dict[str, Any]:
    run_dirs = sorted(p.parent for p in run_dir.glob("*/*/run_result.json"))
    rows = [summary_row(path) for path in run_dirs]
    aggregate = aggregate_rows(rows)
    summary = {"run_dir": str(run_dir), "rows": rows, "aggregate": aggregate}

    write_json_atomic(run_dir / "summary.json", summary)
    with (run_dir / "summary.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=SUMMARY_FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    md = [
        "# RQ4.2 OpenHands Repair Summary",
        "",
        "Generation produces frozen artifacts only. Repair success is decided by "
        "human adjudication after post-evaluation; it is never inferred from "
        "machine evidence.",
        "",
        "## Runs",
        markdown_table(rows, SUMMARY_FIELDS) if rows else "No run_result.json found.",
        "",
        "## Aggregate",
        markdown_table(
            aggregate,
            [
                "source",
                "mode",
                "attempted",
                "generation_completed",
                "machine_evidence_collected",
                "human_evaluation_pending",
                "human_evaluation_complete",
                "human_adjudicated_success",
            ],
        )
        if aggregate
        else "No aggregate rows.",
        "",
    ]
    (run_dir / "summary.md").write_text("\n".join(md), encoding="utf-8")
    return summary
