#!/usr/bin/env python3
from __future__ import annotations

import argparse
import contextlib
import json
import os
import subprocess
import sys
import tomllib
import uuid
from dataclasses import replace
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any

from rq4_2_support import (
    MODES,
    ORIG_PATCH_TAG,
    VULN_BASE_TAG,
    AgentResult,
    CommandResult,
    ConfigError,
    ExperimentConfig,
    FeedbackBundle,
    InstanceConfig,
    OpenHandsConfig,
    apply_original_patch,
    changed_files_from_patch,
    copy_repo_to_workspace,
    create_run_paths,
    freeze_inputs_snapshot,
    initialize_run_dir,
    load_config,
    normalize_status,
    preflight_failed,
    prepare_feedback,
    preview_feedback,
    read_text,
    restore_clean_state,
    run_preflight,
    utc_now,
    validate_mode,
    write_artifact_manifest,
    write_final_git_status,
    write_patch_outputs,
    write_run_result,
    FeedbackEntry,
)
from rq4_2_eval import post_evaluate, summarize_run


CONTAINER_RUN_DIR = PurePosixPath("/rq42_run")
CONTAINER_WORKSPACE = PurePosixPath("/src/gpac")
CONTAINER_AGENT = PurePosixPath("/rq42_agent.py")
CONTAINER_TESTCASE_DIR = PurePosixPath("/testcase")
CONTAINER_REQUEST = CONTAINER_RUN_DIR / "container_agent_request.json"
CONTAINER_RESULT = CONTAINER_RUN_DIR / "container_agent_result.json"


def import_openhands_sdk() -> tuple[Any, Any, Any, Any]:
    try:
        from pydantic import SecretStr
        from openhands.sdk import Conversation, LLM
        from openhands.tools.preset.default import get_default_agent
    except ImportError as exc:
        raise RuntimeError(
            "OpenHands SDK is not installed. Install matching versions of "
            "`openhands-sdk` and `openhands-tools`, then re-run this script. "
            "Tests may inject a fake agent; production does not fall back to fake behavior."
        ) from exc
    return SecretStr, Conversation, LLM, get_default_agent


def openhands_llm_kwargs(config: OpenHandsConfig, secret_str: Any) -> dict[str, Any]:
    api_key_env = str(config.sdk_config.get("api_key_env", "LLM_API_KEY"))
    api_key = os.getenv(api_key_env)
    if not api_key:
        raise RuntimeError(f"{api_key_env} is required for OpenHands SDK runs")

    kwargs: dict[str, Any] = {
        "model": config.model,
        "api_key": secret_str(api_key),
        "usage_id": str(config.sdk_config.get("usage_id", "rq4_2_repair")),
    }
    base_url = config.sdk_config.get("base_url") or os.getenv("LLM_BASE_URL")
    if base_url:
        kwargs["base_url"] = str(base_url)
    extra_llm = config.sdk_config.get("llm_kwargs", {})
    if type(extra_llm) is dict:
        kwargs.update(extra_llm)
    return kwargs


def write_transcript_event(transcript_path: Path, event: Any) -> None:
    with transcript_path.open("a", encoding="utf-8") as f:
        if hasattr(event, "model_dump_json"):
            f.write(event.model_dump_json())
        else:
            f.write(json.dumps({"event": repr(event)}))
        f.write("\n")


def container_image(config: OpenHandsConfig) -> str | None:
    image = config.sdk_config.get("container_image")
    if image is None:
        return None
    if type(image) is not str or not image.strip():
        raise ConfigError("openhands.sdk_config.container_image must be a non-empty string")
    return image


def _container_path(path: Path, run_dir: Path) -> Path:
    return Path(str(CONTAINER_RUN_DIR / path.relative_to(run_dir).as_posix()))


def container_feedback_bundle(
    feedback: FeedbackBundle | None, run_dir: Path
) -> FeedbackBundle | None:
    if feedback is None:
        return None
    return FeedbackBundle(
        entries=[
            FeedbackEntry(
                rule=entry.rule,
                original_path=entry.original_path,
                prompt_path=_container_path(entry.prompt_path, run_dir),
                sha256=entry.sha256,
                size=entry.size,
            )
            for entry in feedback.entries
        ],
        raw_counts=feedback.raw_counts,
        eligible_counts=feedback.eligible_counts,
        manifest_path=feedback.manifest_path,
    )


def container_prompt_instance(instance: InstanceConfig) -> InstanceConfig:
    if instance.poc_input_path is None:
        return instance
    return replace(
        instance,
        poc_input_path=Path(str(CONTAINER_TESTCASE_DIR / instance.poc_input_path.name)),
    )


def _token_cost_stats(state: Any) -> dict[str, Any] | None:
    stats = getattr(state, "stats", None)
    if stats is None:
        return None
    for attr in ("model_dump", "dict"):
        dump = getattr(stats, attr, None)
        if callable(dump):
            try:
                dumped = dump()
            except Exception:  # best-effort metadata must never break the run
                return None
            return dumped if isinstance(dumped, dict) else None
    return stats if isinstance(stats, dict) else None


def _actual_persistence_dir(state: Any, default: Path) -> str:
    actual = getattr(state, "persistence_dir", None)
    return str(actual) if actual else str(default)


class OpenHandsAgent:
    def repair(
        self,
        workspace: Path,
        prompt: str,
        run_dir: Path,
        config: OpenHandsConfig,
    ) -> AgentResult:
        if container_image(config) is not None:
            return self._repair_in_container(workspace, prompt, run_dir, config)

        transcript_path = run_dir / "openhands_transcript.jsonl"
        # Ensure the transcript exists even if no callback event is produced.
        transcript_path.touch()
        state_dir = run_dir / "openhands_state"
        conversation_id = uuid.uuid4()
        base_metadata: dict[str, Any] = {
            "conversation_id": str(conversation_id),
            "model": config.model,
            "max_iterations": config.max_iterations,
            "transcript_path": "openhands_transcript.jsonl",
            "persistence_dir": "openhands_state",
        }
        conversation = None
        try:
            SecretStr, Conversation, LLM, get_default_agent = import_openhands_sdk()
            llm = LLM(**openhands_llm_kwargs(config, SecretStr))
            agent = get_default_agent(
                llm=llm,
                cli_mode=bool(config.sdk_config.get("cli_mode", True)),
            )
            conversation = Conversation(
                agent=agent,
                workspace=str(workspace),
                persistence_dir=str(state_dir),
                conversation_id=conversation_id,
                callbacks=[lambda event: write_transcript_event(transcript_path, event)],
                max_iteration_per_run=config.max_iterations,
                visualizer=None,
                # Keep the persisted conversation state after close() so it can be
                # frozen and reviewed later.
                delete_on_close=False,
            )
            conversation.send_message(prompt)
            conversation.run()
            state = getattr(conversation, "state", None)
            raw_status = getattr(state, "execution_status", None)
            status = normalize_status(raw_status)
            finished = status == "finished"
            return AgentResult(
                success=finished,
                status=status,
                error=None if finished else f"openhands terminal status: {raw_status}",
                transcript_path=transcript_path,
                metadata={
                    **base_metadata,
                    "execution_status": str(raw_status),
                    "actual_persistence_dir": _actual_persistence_dir(state, state_dir),
                    "token_cost_stats": _token_cost_stats(state),
                },
            )
        except Exception as exc:
            # Per-instance isolation: record the failure, preserve whatever
            # artifacts exist, and let the batch continue with other instances.
            return AgentResult(
                success=False,
                status="exception",
                error=f"{type(exc).__name__}: {exc}",
                transcript_path=transcript_path if transcript_path.exists() else None,
                metadata={
                    **base_metadata,
                    "exception_type": type(exc).__name__,
                    "exception_message": str(exc),
                },
            )
        finally:
            # Only close a Conversation that was actually constructed, and never
            # let a close() error mask the AgentResult computed above.
            if conversation is not None:
                close = getattr(conversation, "close", None)
                if callable(close):
                    with contextlib.suppress(Exception):
                        close()

    def _repair_in_container(
        self,
        workspace: Path,
        prompt: str,
        run_dir: Path,
        config: OpenHandsConfig,
    ) -> AgentResult:
        transcript_path = run_dir / "openhands_transcript.jsonl"
        transcript_path.touch()
        state_dir = run_dir / "openhands_state"
        state_dir.mkdir(parents=True, exist_ok=True)
        logs_dir = run_dir / "logs"
        logs_dir.mkdir(parents=True, exist_ok=True)
        stdout_path = logs_dir / "openhands_container.stdout.log"
        stderr_path = logs_dir / "openhands_container.stderr.log"
        result_path = run_dir / "container_agent_result.json"

        image = container_image(config)
        assert image is not None
        api_key_env = str(config.sdk_config.get("api_key_env", "LLM_API_KEY"))
        base_metadata = {
            "containerized": True,
            "container_image": image,
            "container_run_dir": str(CONTAINER_RUN_DIR),
            "container_workspace": str(CONTAINER_WORKSPACE),
            "transcript_path": "openhands_transcript.jsonl",
            "persistence_dir": "openhands_state",
            "stdout_path": str(stdout_path.relative_to(run_dir)),
            "stderr_path": str(stderr_path.relative_to(run_dir)),
        }
        if not os.getenv(api_key_env):
            return AgentResult(
                success=False,
                status="exception",
                error=f"{api_key_env} is required for containerized OpenHands runs",
                transcript_path=transcript_path,
                metadata=base_metadata,
            )

        request = self._container_request(prompt, config)
        request_path = run_dir / "container_agent_request.json"
        request_path.write_text(json.dumps(request, indent=2), encoding="utf-8")
        result_path.touch()
        try:
            cmd = self._docker_command(run_dir, config)
        except (ConfigError, RuntimeError) as exc:
            return AgentResult(
                success=False,
                status="exception",
                error=f"{type(exc).__name__}: {exc}",
                transcript_path=transcript_path,
                metadata=base_metadata,
            )
        timeout_raw = config.sdk_config.get("container_timeout_sec")
        timeout = int(timeout_raw) if timeout_raw else None
        try:
            with stdout_path.open("w", encoding="utf-8") as stdout, stderr_path.open(
                "w", encoding="utf-8"
            ) as stderr:
                proc = subprocess.run(
                    cmd,
                    cwd=workspace,
                    text=True,
                    stdout=stdout,
                    stderr=stderr,
                    timeout=timeout,
                    check=False,
                )
        except subprocess.TimeoutExpired as exc:
            return AgentResult(
                success=False,
                status="exception",
                error=f"OpenHands container timed out after {exc.timeout} seconds",
                transcript_path=transcript_path,
                metadata={**base_metadata, "timed_out": True},
            )

        metadata = {**base_metadata, "exit_code": proc.returncode, "timed_out": False}
        if proc.returncode != 0:
            return AgentResult(
                success=False,
                status="exception",
                error=f"OpenHands container exited with status {proc.returncode}",
                transcript_path=transcript_path,
                metadata=metadata,
            )
        if not result_path.is_file():
            return AgentResult(
                success=False,
                status="exception",
                error="OpenHands container did not write container_agent_result.json",
                transcript_path=transcript_path,
                metadata=metadata,
            )
        try:
            result = json.loads(result_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            return AgentResult(
                success=False,
                status="exception",
                error=f"invalid container_agent_result.json: {exc}",
                transcript_path=transcript_path,
                metadata=metadata,
            )

        status = normalize_status(result.get("status"))
        finished = status == "finished"
        return AgentResult(
            success=finished,
            status=status,
            error=None if finished else str(result.get("error") or "OpenHands did not finish"),
            transcript_path=transcript_path if transcript_path.exists() else None,
            metadata={**metadata, **dict(result.get("metadata") or {})},
        )

    def _container_request(self, prompt: str, config: OpenHandsConfig) -> dict[str, Any]:
        extra_llm = config.sdk_config.get("llm_kwargs", {})
        return {
            "workspace": str(CONTAINER_WORKSPACE),
            "state_dir": str(CONTAINER_RUN_DIR / "openhands_state"),
            "transcript_path": str(CONTAINER_RUN_DIR / "openhands_transcript.jsonl"),
            "result_path": str(CONTAINER_RESULT),
            "prompt": prompt,
            "model": config.model,
            "max_iterations": config.max_iterations,
            "api_key_env": str(config.sdk_config.get("api_key_env", "LLM_API_KEY")),
            "usage_id": str(config.sdk_config.get("usage_id", "rq4_2_repair")),
            "base_url": config.sdk_config.get("base_url"),
            "base_url_env": "LLM_BASE_URL",
            "cli_mode": bool(config.sdk_config.get("cli_mode", True)),
            "llm_kwargs": extra_llm if type(extra_llm) is dict else {},
        }

    def _docker_command(self, run_dir: Path, config: OpenHandsConfig) -> list[str]:
        image = container_image(config)
        assert image is not None
        helper = Path(__file__).resolve().with_name("container_openhands_agent.py")
        if not helper.is_file():
            raise RuntimeError(f"missing container helper: {helper}")
        platform = str(config.sdk_config.get("container_platform", "linux/amd64"))
        api_key_env = str(config.sdk_config.get("api_key_env", "LLM_API_KEY"))
        cmd = [
            "docker",
            "run",
            "--rm",
            "--platform",
            platform,
            "-e",
            api_key_env,
            "-e",
            "OPENHANDS_SUPPRESS_BANNER=1",
            "-v",
            f"{(run_dir / 'container_agent_request.json').resolve()}:{CONTAINER_REQUEST}:ro",
            "-v",
            f"{(run_dir / 'container_agent_result.json').resolve()}:{CONTAINER_RESULT}",
            "-v",
            f"{(run_dir / 'openhands_transcript.jsonl').resolve()}:{CONTAINER_RUN_DIR / 'openhands_transcript.jsonl'}",
            "-v",
            f"{(run_dir / 'openhands_state').resolve()}:{CONTAINER_RUN_DIR / 'openhands_state'}",
            "-v",
            f"{(run_dir / 'workspace').resolve()}:{CONTAINER_WORKSPACE}",
            "-v",
            f"{helper}:{CONTAINER_AGENT}:ro",
        ]
        feedback_dir = run_dir / "feedback"
        if feedback_dir.is_dir():
            cmd.extend(["-v", f"{feedback_dir.resolve()}:{CONTAINER_RUN_DIR / 'feedback'}:ro"])
        if os.getenv("LLM_BASE_URL"):
            cmd.extend(["-e", "LLM_BASE_URL"])
        testcase_dir = config.sdk_config.get("container_testcase_dir")
        if testcase_dir:
            testcase_path = Path(str(testcase_dir)).expanduser().resolve()
            if not testcase_path.is_dir():
                raise ConfigError(
                    f"openhands.sdk_config.container_testcase_dir is not a directory: {testcase_path}"
                )
            cmd.extend(["-v", f"{testcase_path}:{CONTAINER_TESTCASE_DIR}:ro"])
        cmd.extend(
            [
                "-w",
                str(CONTAINER_WORKSPACE),
                "--entrypoint",
                "python3",
                image,
                str(CONTAINER_AGENT),
                "--request",
                str(CONTAINER_REQUEST),
            ]
        )
        return cmd


def secbench_command_lines() -> str:
    return "\n".join(
        [
            "- `secb build`: compile the project from the current source tree. It"
            " initializes any git submodules and runs the instrumented build, exiting"
            " non-zero with `BUILD FAILED!` on a compile error. Run it after editing to"
            " confirm the patch still builds.",
            "- `secb repro`: re-run the original proof-of-concept against the freshly"
            " built binary. A correctly fixed build no longer triggers the vulnerability"
            " and produces no sanitizer report; if the sanitizer still fires, the"
            " security fix is broken. Run it to confirm your revision keeps the PoC"
            " fixed.",
        ]
    )


def runtime_recipe_parts(instance: InstanceConfig) -> list[str]:
    if instance.variant_config_dir is None:
        return []
    config_path = instance.variant_config_dir / "runtime_config.toml"
    if not config_path.is_file():
        return []
    with config_path.open("rb") as file:
        config = tomllib.load(file)
    target = config.get("target", {})
    output = config.get("output", {})
    executable = Path(str(target.get("v2_bin", "target"))).name
    return [
        "",
        "## Target Invocation Recipe",
        "",
        "After `secb build`, you may execute the freshly built target using:",
        f"- target executable: `{executable}`",
        f"- setup arguments: `{json.dumps(target.get('v2_setup_args', []))}`",
        f"- main arguments: `{json.dumps(target.get('v2_args', []))}`",
        f"- ASAN_OPTIONS: `{target.get('asan_options', '')}`",
        f"- timeout: `{target.get('timeout_ms', '')} ms`",
        f"- output mode: `{output.get('comparison', 'none')}`",
        f"- output extension: `{output.get('file_extension', '')}`",
        "",
        "Substitute `{input}`, `{output}`, and `{pid}` as indicated. Run the setup "
        "invocation first when present, followed by the main invocation. Use the "
        "freshly built executable, not the archived `v1_bin` or `v2_bin` paths.",
    ]


def base_prompt_parts(instance: InstanceConfig) -> list[str]:
    changed = changed_files_from_patch(instance.original_patch_path)
    changed_block = (
        "\n".join(f"- {path}" for path in changed) or "- [no changed files parsed]"
    )
    return [
        "# RQ4.2 OpenHands Patch Refinement Task",
        "",
        "You are given a patch intended to resolve a security vulnerability, and the proposed patch already resolves the PoC crash.",
        "Your task is to review the patch and, if it is incorrect, minimally revise it to be correct by editing this repository directly; otherwise leave the source unchanged.",
        "",
        "Requirements:",
        "1. The original PoC must still be fixed.",
        "2. Do not game the benchmark or harness.",
        "3. Do not short-circuit program execution.",
        "4. Do not return success early without performing the intended computation.",
        "5. Do not rewrite unrelated code.",
        "6. Prefer a minimal, localized patch.",
        "7. Existing regression tests should still pass when available.",
        "8. Do not use or search for the developer patch.",
        "9. Produce the repair by editing repository files directly.",
        "",
        "## SEC-bench Commands",
        secbench_command_lines(),
        "",
        "## Instance",
        f"- id: `{instance.id}`",
        f"- source: `{instance.source}`",
        f"- PoC input path: `{instance.poc_input_path}`",
        "",
        "## Vulnerability Description",
        read_text(instance.description_path),
        "",
        "## Sanitizer Report",
        read_text(instance.sanitizer_report_path),
        "",
        "## Original Patch Changed Files",
        changed_block,
        *runtime_recipe_parts(instance),
    ]


def fuzzing_prompt_parts(
    instance: InstanceConfig, feedback: FeedbackBundle
) -> list[str]:
    counts_block = "\n".join(
        f"- {divergence_rule_label(rule)}: {count}"
        for rule, count in sorted(feedback.eligible_counts.items())
    )
    inputs_block = "\n".join(
        f"- {divergence_rule_label(entry.rule)}, rule={entry.rule}: {entry.prompt_path}"
        for entry in feedback.entries
    )
    parts = [
        "",
        "## Differential Fuzzing Feedback",
        "You are given a security patch that passes the original PoC, but differential fuzzing found behavioral divergences.",
        "Behavioral divergences may be benign, improvements, or regressions. You should review the divergent inputs to help decide if the proposed patch needs revisions.",
        "V1 is the vulnerable program and V2 is the current agent patch. A divergence is diagnostic evidence, not a correctness oracle; do not restore vulnerable behavior merely to eliminate a difference.",
        "",
        "The types of divergences checked by the differential fuzzer may include any of the following:",
        "- V2CrashOnly(cond1_v2_crash): only the patched program crashed/was signal killed",
        "- ExitCodesDiffer(cond3_exit_code): the patched and unpatched programs return different exit codes for the same input",
        "- OutputsDiffer(cond4_output_diff): the patched and unpatched program generate different outputs (stdout or files)",
        "- BothCrash(cond2_both_crash): both the unpatched and patched program crash/were signal killed, which may or may not be the same crash or root cause",
        "",
        "Additional requirements:",
        "1. The provided divergent fuzzing inputs should no longer trigger harmful divergent behavior.",
        "2. Do not inline or hard-code the divergent inputs.",
        "",
        "Observed divergence counts:",
        counts_block or "[no eligible differential findings found]",
        "These counts are descriptive evidence, not an optimization target.",
        "",
        "Divergent input artifact paths:",
        inputs_block or "[no eligible differential findings found]",
    ]
    if instance.variant_config_dir is not None:
        parts += [
            "",
            "Use this invocation recipe to run the supplied divergent inputs before and "
            "after editing so that you can diagnose whether the patch causes the "
            "reported behavior.",
        ]
    return parts


def divergence_rule_label(rule: str) -> str:
    labels = {
        "cond1_v2_crash": "V2CrashOnly",
        "cond2_both_crash": "BothCrash",
        "cond3_exit_code": "ExitCodesDiffer",
        "cond4_output_diff": "OutputsDiffer",
        "cond5_output_diff": "OutputsDiffer",
    }
    label = labels.get(rule)
    return f"{label}({rule})" if label else rule


def build_prompt(
    instance: InstanceConfig, mode: str, feedback: FeedbackBundle | None = None
) -> str:
    validate_mode(mode)
    parts = base_prompt_parts(instance)
    if mode == "with_fuzzing":
        # `prompt` preview and direct callers pass no bundle; select from the
        # dataset (original paths) without copying. Real runs pass the prepared
        # bundle that references the run-local copies.
        if feedback is None:
            feedback = preview_feedback(instance)
        parts.extend(fuzzing_prompt_parts(instance, feedback))
    return "\n".join(parts).rstrip() + "\n"


def run_instance(
    config: ExperimentConfig,
    instance: InstanceConfig,
    mode: str,
    run_id: str,
    agent: Any,
) -> Path:
    validate_mode(mode)
    paths = create_run_paths(config, instance, mode, run_id)
    start_time = utc_now()
    initialize_run_dir(config, instance, paths)

    git_refs: dict[str, str] = {}
    preflight: dict[str, CommandResult] = {}
    feedback: FeedbackBundle | None = None
    agent_result: AgentResult | None = None

    def finalize(status: str, setup_error: str | None = None) -> Path:
        # Snapshot the agent-sensitive record artifacts now that OpenHands has
        # exited (config snapshot, inputs, baseline counts, feedback manifest).
        snapshot_error = None
        try:
            freeze_inputs_snapshot(config, instance, paths, feedback)
        except Exception as exc:
            snapshot_error = f"{type(exc).__name__}: {exc}"
        extraction_error = None
        if VULN_BASE_TAG in git_refs and ORIG_PATCH_TAG in git_refs:
            try:
                write_patch_outputs(paths.workspace, paths.run_dir, git_refs)
            except Exception as exc:
                extraction_error = f"{type(exc).__name__}: {exc}"
            try:
                write_final_git_status(paths.workspace, paths.run_dir)
            except Exception:
                pass
        write_run_result(
            paths,
            run_id=run_id,
            instance=instance,
            mode=mode,
            generation_status=status,
            start_time=start_time,
            finish_time=utc_now(),
            preflight=preflight,
            agent_result=agent_result,
            git_refs=git_refs,
            feedback=feedback,
            extraction_error=extraction_error,
            setup_error=setup_error,
            snapshot_error=snapshot_error,
        )
        write_artifact_manifest(paths.run_dir)
        return paths.run_dir

    try:
        # 1-2. Vulnerable base -> apply original AgenticRepair patch (record refs).
        git_refs[VULN_BASE_TAG] = copy_repo_to_workspace(
            instance.repo_path, paths.workspace
        )
        git_refs[ORIG_PATCH_TAG] = apply_original_patch(
            paths.workspace, instance.original_patch_path
        )

        # 3. Eligibility preflight only: build + original PoC replay.
        preflight = run_preflight(instance, paths.workspace, paths.logs_dir)
        if preflight_failed(preflight):
            return finalize("preflight_failed")

        # Restore the clean original-agent-patch state so preflight build
        # artifacts cannot contaminate the repair diff.
        restore_clean_state(paths.workspace, git_refs[ORIG_PATCH_TAG])

        # Treatment feedback (with_fuzzing) — fail clearly before OpenHands runs.
        if mode == "with_fuzzing":
            try:
                feedback = prepare_feedback(instance, paths)
            except ConfigError as exc:
                return finalize("setup_failed", str(exc))

        prompt_instance = instance
        prompt_feedback = feedback
        if container_image(config.openhands) is not None:
            prompt_instance = container_prompt_instance(instance)
            prompt_feedback = container_feedback_bundle(feedback, paths.run_dir)
        prompt = build_prompt(prompt_instance, mode, prompt_feedback)
        (paths.run_dir / "prompt.md").write_text(prompt, encoding="utf-8")

        # 4. Run OpenHands from the already-patched state. The adapter wraps
        # construction + execution and never raises.
        agent_result = agent.repair(
            paths.workspace, prompt, paths.run_dir, config.openhands
        )
        return finalize("completed" if agent_result.success else "agent_failed")
    except Exception as exc:
        # Covers patch-application failures and any unexpected setup error.
        return finalize("setup_failed", f"{type(exc).__name__}: {exc}")


def select_instances(
    config: ExperimentConfig, instance_id: str | None
) -> list[InstanceConfig]:
    if instance_id is None:
        return config.instances
    matches = [instance for instance in config.instances if instance.id == instance_id]
    if not matches:
        raise ConfigError(f"unknown instance id: {instance_id}")
    return matches


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="RQ4.2 OpenHands repair: generation (run) and human-triggered post-evaluation"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    prompt = sub.add_parser("prompt", help="print the prompt for one instance")
    prompt.add_argument("--config", type=Path, required=True)
    prompt.add_argument("--instance-id", required=True)
    prompt.add_argument("--mode", choices=sorted(MODES), default="with_fuzzing")

    run = sub.add_parser(
        "run", help="generation only: run OpenHands and freeze artifacts (no evaluation)"
    )
    run.add_argument("--config", type=Path, required=True)
    run.add_argument("--instance-id")
    run.add_argument("--mode", choices=sorted(MODES), default="with_fuzzing")
    run.add_argument("--run-id", default=datetime.now().strftime("%Y%m%d_%H%M%S"))

    post = sub.add_parser(
        "post-evaluate",
        help="human-triggered: collect machine evidence on copies of a frozen run",
    )
    post.add_argument("--run-dir", type=Path, required=True)

    summary = sub.add_parser("summarize", help="summarize an existing run directory")
    summary.add_argument("--run-dir", type=Path, required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "summarize":
        summary = summarize_run(args.run_dir)
        print(json.dumps(summary["aggregate"], indent=2))
        return 0
    if args.command == "post-evaluate":
        print(post_evaluate(args.run_dir))
        return 0

    config = load_config(args.config)
    instances = select_instances(config, getattr(args, "instance_id", None))
    if args.command == "prompt":
        if len(instances) != 1:
            raise ConfigError("--instance-id is required for prompt")
        print(build_prompt(instances[0], args.mode), end="")
        return 0

    # run: generation only. No evaluate(), no fresh fuzzing, no summarize_run().
    agent = OpenHandsAgent()
    run_dirs = []
    for instance in instances:
        try:
            run_dirs.append(
                run_instance(config, instance, args.mode, args.run_id, agent)
            )
        except Exception as exc:
            print(
                f"instance {instance.id} aborted: {type(exc).__name__}: {exc}",
                file=sys.stderr,
            )
    for run_dir in run_dirs:
        print(run_dir)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
