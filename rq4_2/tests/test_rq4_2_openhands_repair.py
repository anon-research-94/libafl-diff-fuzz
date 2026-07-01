import hashlib
import importlib
import importlib.util
import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

import pytest


# --------------------------------------------------------------------------- #
# Module loading & toy fixtures
# --------------------------------------------------------------------------- #
def load_runner():
    path = Path(__file__).resolve().parent.parent / "rq4_2_openhands_repair.py"
    sys.path.insert(0, str(path.parent))
    spec = importlib.util.spec_from_file_location("rq4_2_openhands_repair", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules["rq4_2_openhands_repair"] = module
    spec.loader.exec_module(module)
    return module


def support_module():
    load_runner()
    return importlib.import_module("rq4_2_support")


def eval_module():
    load_runner()
    return importlib.import_module("rq4_2_eval")


def filter_module():
    load_runner()
    return importlib.import_module("repair_patch_filter")


GIT_ENV = {
    **os.environ,
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.invalid",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.invalid",
}


def run(cmd, cwd):
    subprocess.run(cmd, cwd=cwd, check=True, text=True, capture_output=True, env=GIT_ENV)


def create_agent_patch(repo, patch_path):
    base = (
        "import sys\n\n"
        "def handle(value):\n"
        '    if value == "POC":\n'
        '        raise RuntimeError("crash")\n'
        '    return "safe"\n\n'
        'if __name__ == "__main__":\n'
        "    print(handle(sys.argv[1]))\n"
    )
    patched = (
        "import sys\n\n"
        "def handle(value):\n"
        '    if value == "POC":\n'
        '        return "fixed"\n'
        '    if value == "DIV":\n'
        '        return "divergent"\n'
        '    return "safe"\n\n'
        'if __name__ == "__main__":\n'
        "    print(handle(sys.argv[1]))\n"
    )

    repo.mkdir()
    (repo / "app.py").write_text(base)
    (repo / "notes.txt").write_text("keep me\n")
    run(["git", "init"], repo)
    run(["git", "add", "-A"], repo)
    run(["git", "commit", "-m", "base"], repo)
    (repo / "app.py").write_text(patched)
    patch_path.write_text(
        subprocess.run(
            ["git", "diff", "--binary", "HEAD"],
            cwd=repo,
            check=True,
            text=True,
            capture_output=True,
            env=GIT_ENV,
        ).stdout
    )
    run(["git", "reset", "--hard", "HEAD"], repo)


def write_variant_config(variant_dir, v2_bin="/work/v2/bin/tool", v2_args=None):
    variant_dir.mkdir(parents=True, exist_ok=True)
    (variant_dir / "build_config.toml").write_text(
        '[build_system]\ntype = "cmake"\nbinary = "build/bin/tool"\n'
    )
    target = [
        "[target]",
        f'v2_bin = "{v2_bin}"',
        'asan_options = "detect_leaks=0"',
        "timeout_ms = 10000",
        f"v2_args = {json.dumps(v2_args if v2_args is not None else ['{input}'])}",
    ]
    output = ['[output]', 'comparison = "none"', 'file_extension = "out"']
    (variant_dir / "runtime_config.toml").write_text(
        "\n".join(target) + "\n\n" + "\n".join(output) + "\n"
    )


def make_variant(tmp_path, name="vuln_vs_agentic-5.2"):
    variant = tmp_path / "configs" / "toy" / "toy-0000" / name
    write_variant_config(variant, v2_bin="/work/v2/bin/magick", v2_args=["{input}", "out.png"])
    return variant


def make_fuzz_run(tmp_path, rules, variant="vuln_vs_agentic-5.2"):
    run_dir = tmp_path / "fuzz-data" / "toy" / "toy-0000" / variant / "04_24_fuzz_3h"
    crashes = run_dir / "libafl-findings-vuln-agent" / "crashes"
    for rule, files in rules.items():
        rule_dir = crashes / rule
        rule_dir.mkdir(parents=True, exist_ok=True)
        for name, data in files:
            (rule_dir / name).write_bytes(data)
    return run_dir


def default_rules():
    return {
        "cond3_exit_code": [
            ("a.rla", b"DIV"),
            ("a.cov.json", b"{}"),
            ("a.lock", b""),
        ],
        "cond4_output_diff": [("b.rla", b"DIV2")],
        "cond2_both_crash": [("c.rla", b"BOTH")],
    }


def write_config(
    tmp_path,
    repo,
    patch_path,
    fuzz_run,
    *,
    variant_dir=None,
    known_cmd=None,
    fresh_cmd=None,
    regression_cmd=None,
):
    description = tmp_path / "description.txt"
    sanitizer = tmp_path / "sanitizer.txt"
    poc = tmp_path / "poc_input.bin"
    description.write_text("POC input crashes before the patch.")
    sanitizer.write_text("RuntimeError: crash")
    poc.write_bytes(b"POC\x00bytes")

    known = known_cmd or (
        'python -c "import app; raise SystemExit(0 if '
        "app.handle('DIV') == 'safe' else 1)\""
    )
    fresh = fresh_cmd or (
        'mkdir -p "$RQ42_FRESH_FUZZ_OUTPUT_DIR/libafl-findings/crashes/cond3_exit_code" && '
        'test -f "$RQ42_REPAIRED_FULL_PATCH" && '
        'printf DIV > "$RQ42_FRESH_FUZZ_OUTPUT_DIR/libafl-findings/crashes/cond3_exit_code/x.rla"'
    )
    regression = regression_cmd or (
        "python -c \"import os; open(os.environ['RQ42_REGRESSION_RESULTS'], 'w').write('')\""
    )
    config = {
        "output_dir": str(tmp_path / "runs"),
        "default_timeout_sec": 30,
        "openhands": {
            "model": "test/model",
            "max_iterations": 7,
            "sdk_config": {"api_key_env": "LLM_API_KEY", "cli_mode": True},
        },
        "instances": [
            {
                "id": "toy.cve-0000__AgenticRepair-5.2",
                "source": "AgenticRepair-5.2",
                "repo_path": str(repo),
                "original_patch_path": str(patch_path),
                "description_path": str(description),
                "sanitizer_report_path": str(sanitizer),
                "poc_input_path": str(poc),
                "diff_fuzz_run_dir": str(fuzz_run),
                "commands": {
                    "build": "python -m py_compile app.py",
                    "poc": "python app.py POC",
                    "known_divergence_replay": known,
                    "fresh_fuzz": fresh,
                    "regression": {"cmd": regression, "required": False},
                },
            }
        ],
    }
    if variant_dir is not None:
        config["instances"][0]["variant_config_dir"] = str(variant_dir)
    config_path = tmp_path / "rq4_2_config.json"
    config_path.write_text(json.dumps(config, indent=2))
    return config_path


def eligible_setup(tmp_path, *, rules=None, **config_kwargs):
    repo = tmp_path / "repo"
    patch_path = tmp_path / "original.patch"
    create_agent_patch(repo, patch_path)
    variant = make_variant(tmp_path)
    fuzz_run = make_fuzz_run(tmp_path, rules if rules is not None else default_rules())
    config_path = write_config(
        tmp_path, repo, patch_path, fuzz_run, variant_dir=variant, **config_kwargs
    )
    return repo, patch_path, fuzz_run, variant, config_path


def _git(workspace, *args):
    subprocess.run(
        ["git", *args], cwd=workspace, check=True, capture_output=True, text=True, env=GIT_ENV
    )


def _apply_behavior(behavior, workspace):
    app = workspace / "app.py"
    if behavior in ("repair", "uncommitted"):
        app.write_text(app.read_text().replace('return "divergent"', 'return "safe"'))
    elif behavior == "commit":
        app.write_text(app.read_text().replace('return "divergent"', 'return "safe"'))
        _git(workspace, "add", "-A")
        _git(workspace, "commit", "-m", "agent fix")
    elif behavior == "newfile":
        (workspace / "feature.py").write_text("# new feature\nVALUE = 1\n")
    elif behavior == "build_artifacts":
        app.write_text(app.read_text().replace('return "divergent"', 'return "safe"'))
        dep = workspace / "src" / "modules" / "validator" / "validator.dep"
        dep.parent.mkdir(parents=True)
        dep.write_text("validator.o: validator.c /src/gpac/config.h\n")
        pycache = workspace / "__pycache__"
        pycache.mkdir()
        (pycache / "app.cpython-312.pyc").write_bytes(b"cache")
    elif behavior == "delete":
        (workspace / "notes.txt").unlink()
    elif behavior == "noop":
        pass
    else:  # pragma: no cover - guards test typos
        raise AssertionError(f"unknown behavior {behavior}")


class FakeAgent:
    def __init__(self, module, *, behavior="repair", status="finished", success=True):
        self.module = module
        self.behavior = behavior
        self.status = status
        self.success = success
        self.calls = []

    def repair(self, workspace, prompt, run_dir, config):
        self.calls.append((workspace, prompt, run_dir, config))
        _apply_behavior(self.behavior, workspace)
        transcript = run_dir / "openhands_transcript.jsonl"
        transcript.write_text('{"fake": true}\n')
        return self.module.AgentResult(
            success=self.success,
            status=self.status,
            error=None if self.success else f"status {self.status}",
            transcript_path=transcript,
            metadata={"agent": "fake"},
        )


def generate(module, config, *, mode="with_fuzzing", run_id="gen", agent=None):
    agent = agent or FakeAgent(module)
    run_dir = module.run_instance(
        config=config,
        instance=config.instances[0],
        mode=mode,
        run_id=run_id,
        agent=agent,
    )
    return run_dir, agent


# --------------------------------------------------------------------------- #
# 1 & 2: run is generation-only — no evaluation, no summary
# --------------------------------------------------------------------------- #
def test_run_does_not_evaluate_or_summarize(tmp_path, monkeypatch):
    module = load_runner()
    sentinel = tmp_path / "sentinels"
    sentinel.mkdir()
    repo = tmp_path / "repo"
    patch_path = tmp_path / "original.patch"
    create_agent_patch(repo, patch_path)
    variant = make_variant(tmp_path)
    fuzz_run = make_fuzz_run(tmp_path, default_rules())
    # Post-evaluation commands touch sentinels; generation must never run them.
    config_path = write_config(
        tmp_path,
        repo,
        patch_path,
        fuzz_run,
        variant_dir=variant,
        known_cmd=f'touch "{sentinel}/known"',
        fresh_cmd=f'touch "{sentinel}/fresh"',
        regression_cmd=f'touch "{sentinel}/regression"',
    )
    config = module.load_config(config_path)

    # summarize_run must not be invoked by run.
    called = {"summarize": False}
    monkeypatch.setattr(module, "summarize_run", lambda *a, **k: called.__setitem__("summarize", True))
    # main() constructs OpenHandsAgent(); inject the fake agent.
    monkeypatch.setattr(module, "OpenHandsAgent", lambda: FakeAgent(module))

    module.main(
        [
            "run",
            "--config",
            str(config_path),
            "--instance-id",
            config.instances[0].id,
            "--mode",
            "with_fuzzing",
            "--run-id",
            "gen",
        ]
    )
    run_dir = next((config.output_dir / "gen").glob("*/with_fuzzing"))

    assert called["summarize"] is False
    assert not (sentinel / "known").exists()
    assert not (sentinel / "fresh").exists()
    assert not (sentinel / "regression").exists()
    assert not (run_dir / "evaluation.json").exists()
    assert not (run_dir / "post_evaluation").exists()
    assert not (run_dir / "fresh_fuzz_findings").exists()
    assert not (config.output_dir / "gen" / "summary.json").exists()
    assert not (config.output_dir / "gen" / "summary.csv").exists()
    assert not (config.output_dir / "gen" / "summary.md").exists()
    # A frozen generation record exists with no repair verdict.
    result = json.loads((run_dir / "run_result.json").read_text())
    assert result["generation_status"] == "completed"
    assert "successful_repair" not in result


# --------------------------------------------------------------------------- #
# 3: run_result.json written on every outcome
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "status,success,expected",
    [
        ("finished", True, "completed"),
        ("error", False, "agent_failed"),
        ("stuck", False, "agent_failed"),
        ("exception", False, "agent_failed"),
    ],
)
def test_run_result_written_for_agent_terminal_states(tmp_path, status, success, expected):
    module = load_runner()
    _, _, _, _, config_path = eligible_setup(tmp_path)
    config = module.load_config(config_path)
    agent = FakeAgent(module, status=status, success=success)
    run_dir, _ = generate(module, config, agent=agent, run_id=status)

    result = json.loads((run_dir / "run_result.json").read_text())
    assert result["generation_status"] == expected
    assert result["conversation_execution_status"] == status
    assert "successful_repair" not in result


def test_run_result_written_on_preflight_failure(tmp_path):
    module = load_runner()
    repo = tmp_path / "repo"
    patch_path = tmp_path / "original.patch"
    create_agent_patch(repo, patch_path)
    variant = make_variant(tmp_path)
    fuzz_run = make_fuzz_run(tmp_path, default_rules())
    # Build command fails -> preflight fails.
    config_path = write_config(tmp_path, repo, patch_path, fuzz_run, variant_dir=variant)
    config = json.loads(config_path.read_text())
    config["instances"][0]["commands"]["build"] = "exit 3"
    config_path.write_text(json.dumps(config))
    cfg = module.load_config(config_path)
    agent = FakeAgent(module)
    run_dir, agent = generate(module, cfg, agent=agent, run_id="pre")

    result = json.loads((run_dir / "run_result.json").read_text())
    assert result["generation_status"] == "preflight_failed"
    assert agent.calls == []  # OpenHands never invoked


def test_run_result_written_on_patch_failure(tmp_path):
    module = load_runner()
    repo = tmp_path / "repo"
    patch_path = tmp_path / "original.patch"
    create_agent_patch(repo, patch_path)
    # Corrupt the patch so `git apply` fails.
    patch_path.write_text("diff --git a/app.py b/app.py\n@@ bogus @@\n+nope\n")
    variant = make_variant(tmp_path)
    fuzz_run = make_fuzz_run(tmp_path, default_rules())
    config_path = write_config(tmp_path, repo, patch_path, fuzz_run, variant_dir=variant)
    config = module.load_config(config_path)
    agent = FakeAgent(module)
    run_dir, agent = generate(module, config, agent=agent, run_id="patchfail")

    result = json.loads((run_dir / "run_result.json").read_text())
    assert result["generation_status"] == "setup_failed"
    assert result["setup_error"]
    assert agent.calls == []


# --------------------------------------------------------------------------- #
# 4-7: OpenHands adapter (fake SDK / fake Conversation)
# --------------------------------------------------------------------------- #
def make_fake_sdk(status="finished", raise_at=None):
    captured = {}

    class FakeLLM:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

    def get_default_agent(llm, cli_mode):
        captured["cli_mode"] = cli_mode
        return object()

    class FakeConversation:
        def __init__(self, **kwargs):
            captured["kwargs"] = kwargs
            if raise_at == "construct":
                raise RuntimeError("construct boom")
            self.kwargs = kwargs
            self.persistence_dir = Path(kwargs["persistence_dir"])
            self.persistence_dir.mkdir(parents=True, exist_ok=True)
            (self.persistence_dir / "state.json").write_text("{}")
            self.state = None
            captured["conversation"] = self

        def send_message(self, prompt):
            captured["prompt"] = prompt

        def run(self):
            for callback in self.kwargs.get("callbacks", []):
                callback({"event": "step"})
            if raise_at == "run":
                raise RuntimeError("run boom")
            self.state = type("State", (), {"execution_status": status})()

        def close(self):
            captured["closed"] = True
            if self.kwargs.get("delete_on_close"):
                import shutil

                shutil.rmtree(self.persistence_dir, ignore_errors=True)

    def import_stub():
        return (str, FakeConversation, FakeLLM, get_default_agent)

    return import_stub, captured


def run_adapter(module, tmp_path, monkeypatch, status="finished", raise_at=None):
    monkeypatch.setenv("LLM_API_KEY", "secret-value")
    import_stub, captured = make_fake_sdk(status=status, raise_at=raise_at)
    monkeypatch.setattr(module, "import_openhands_sdk", import_stub)
    workspace = tmp_path / "workspace"
    workspace.mkdir(parents=True)
    run_dir = tmp_path / "run"
    run_dir.mkdir(parents=True)
    config = module.OpenHandsConfig(
        model="test/model", max_iterations=9, sdk_config={"api_key_env": "LLM_API_KEY"}
    )
    result = module.OpenHandsAgent().repair(workspace, "PROMPT", run_dir, config)
    return result, captured, run_dir


def test_adapter_only_finished_is_success(tmp_path, monkeypatch):
    module = load_runner()
    finished, _, _ = run_adapter(module, tmp_path / "a", monkeypatch, status="finished")
    assert finished.success is True
    assert finished.status == "finished"

    for bad in ("error", "stuck", "paused", "idle"):
        result, _, _ = run_adapter(module, tmp_path / bad, monkeypatch, status=bad)
        assert result.success is False
        assert result.status == bad


def test_adapter_normalizes_enum_like_status(tmp_path, monkeypatch):
    module = load_runner()
    result, _, _ = run_adapter(
        module, tmp_path / "enum", monkeypatch, status="AgentExecutionStatus.FINISHED"
    )
    assert result.success is True
    assert result.status == "finished"


def test_adapter_passes_uuid_object_and_delete_on_close(tmp_path, monkeypatch):
    module = load_runner()
    result, captured, _ = run_adapter(module, tmp_path / "u", monkeypatch)
    assert isinstance(captured["kwargs"]["conversation_id"], uuid.UUID)
    assert captured["kwargs"]["delete_on_close"] is False
    # The serialized metadata stringifies the UUID; no secret is recorded.
    assert result.metadata["conversation_id"] == str(captured["kwargs"]["conversation_id"])
    assert "secret-value" not in json.dumps(result.metadata)


def test_adapter_state_and_transcript_survive_close(tmp_path, monkeypatch):
    module = load_runner()
    result, captured, run_dir = run_adapter(module, tmp_path / "s", monkeypatch)
    assert captured["closed"] is True
    assert (run_dir / "openhands_state" / "state.json").exists()
    assert (run_dir / "openhands_transcript.jsonl").exists()
    assert result.success is True


def test_adapter_transcript_exists_with_no_events(tmp_path, monkeypatch):
    module = load_runner()
    monkeypatch.setenv("LLM_API_KEY", "x")
    import_stub, captured = make_fake_sdk()

    # A Conversation whose run emits no callback event.
    class Quiet:
        def __init__(self, **kwargs):
            self.kwargs = kwargs
            Path(kwargs["persistence_dir"]).mkdir(parents=True, exist_ok=True)
            self.state = None

        def send_message(self, prompt):
            pass

        def run(self):
            self.state = type("S", (), {"execution_status": "finished"})()

        def close(self):
            pass

    monkeypatch.setattr(
        module, "import_openhands_sdk", lambda: (str, Quiet, object, lambda llm, cli_mode: None)
    )
    run_dir = tmp_path / "q"
    run_dir.mkdir()
    workspace = tmp_path / "qw"
    workspace.mkdir()
    config = module.OpenHandsConfig("m", 3, {"api_key_env": "LLM_API_KEY"})
    module.OpenHandsAgent().repair(workspace, "P", run_dir, config)
    assert (run_dir / "openhands_transcript.jsonl").exists()


def test_adapter_exception_is_caught_and_recorded(tmp_path, monkeypatch):
    module = load_runner()
    result, captured, run_dir = run_adapter(
        module, tmp_path / "rx", monkeypatch, raise_at="run"
    )
    assert result.success is False
    assert result.status == "exception"
    assert "run boom" in result.error
    assert captured["closed"] is True  # constructed -> closed
    assert (run_dir / "openhands_transcript.jsonl").exists()


def test_adapter_construction_failure_does_not_close(tmp_path, monkeypatch):
    module = load_runner()
    result, captured, _ = run_adapter(
        module, tmp_path / "cx", monkeypatch, raise_at="construct"
    )
    assert result.success is False
    assert result.status == "exception"
    assert "construct boom" in result.error
    assert "closed" not in captured  # close() only when constructed


def test_adapter_close_error_does_not_mask_result(tmp_path, monkeypatch):
    module = load_runner()
    monkeypatch.setenv("LLM_API_KEY", "x")

    class FakeLLM:
        def __init__(self, **kwargs):
            pass

    class Boom:
        def __init__(self, **kwargs):
            Path(kwargs["persistence_dir"]).mkdir(parents=True, exist_ok=True)
            self.state = None

        def send_message(self, prompt):
            pass

        def run(self):
            self.state = type("S", (), {"execution_status": "finished"})()

        def close(self):
            raise RuntimeError("close boom")

    monkeypatch.setattr(
        module,
        "import_openhands_sdk",
        lambda: (str, Boom, FakeLLM, lambda llm, cli_mode: None),
    )
    run_dir = tmp_path / "r"
    run_dir.mkdir()
    workspace = tmp_path / "w"
    workspace.mkdir()
    config = module.OpenHandsConfig("m", 3, {"api_key_env": "LLM_API_KEY"})
    result = module.OpenHandsAgent().repair(workspace, "P", run_dir, config)
    # close() raised, but the already-computed finished result is not masked.
    assert result.success is True
    assert result.status == "finished"


def test_container_mode_prompt_uses_container_visible_paths(tmp_path):
    module = load_runner()
    _, _, fuzz_run, _, config_path = eligible_setup(tmp_path)
    config = module.load_config(config_path)
    container_openhands = module.OpenHandsConfig(
        model=config.openhands.model,
        max_iterations=config.openhands.max_iterations,
        sdk_config={
            **config.openhands.sdk_config,
            "container_image": "rq42/test:local",
            "container_testcase_dir": str(tmp_path),
        },
    )
    config = module.ExperimentConfig(
        config_path=config.config_path,
        output_dir=config.output_dir,
        default_timeout_sec=config.default_timeout_sec,
        openhands=container_openhands,
        instances=config.instances,
    )
    agent = FakeAgent(module)
    run_dir, agent = generate(module, config, mode="with_fuzzing", run_id="container_paths", agent=agent)
    prompt = agent.calls[0][1]

    assert "/rq42_run/feedback/input_000" in prompt
    assert "/testcase/poc_input.bin" in prompt
    assert str(fuzz_run) not in prompt
    assert (run_dir / "feedback" / "input_000").exists()


def test_container_docker_command_uses_minimal_mounts(tmp_path, monkeypatch):
    module = load_runner()
    monkeypatch.setenv("LLM_API_KEY", "secret-value")
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    testcase = tmp_path / "testcase"
    testcase.mkdir()
    config = module.OpenHandsConfig(
        model="test/model",
        max_iterations=3,
        sdk_config={
            "api_key_env": "LLM_API_KEY",
            "container_image": "rq42/test:local",
            "container_platform": "linux/amd64",
            "container_testcase_dir": str(testcase),
        },
    )

    cmd = module.OpenHandsAgent()._docker_command(run_dir, config)
    joined = "\n".join(cmd)

    assert f"{run_dir.resolve()}:/rq42_run" not in cmd
    assert (
        f"{(run_dir / 'container_agent_request.json').resolve()}:"
        "/rq42_run/container_agent_request.json:ro"
    ) in cmd
    assert (
        f"{(run_dir / 'container_agent_result.json').resolve()}:"
        "/rq42_run/container_agent_result.json"
    ) in cmd
    assert (
        f"{(run_dir / 'openhands_transcript.jsonl').resolve()}:"
        "/rq42_run/openhands_transcript.jsonl"
    ) in cmd
    assert f"{(run_dir / 'openhands_state').resolve()}:/rq42_run/openhands_state" in cmd
    assert f"{(run_dir / 'workspace').resolve()}:/src/gpac" in cmd
    assert f"{testcase.resolve()}:/testcase:ro" in cmd
    assert any(item.endswith("container_openhands_agent.py:/rq42_agent.py:ro") for item in cmd)
    assert "LLM_API_KEY=secret-value" not in joined
    assert "/Users/garfield/Downloads/fuzzing-data" not in joined
    assert "configs/" not in joined


# --------------------------------------------------------------------------- #
# 8, 9, 11, 13: prompt wording & arm parity
# --------------------------------------------------------------------------- #
TASK_SENTENCE = (
    "Your task is to review the patch and, if it is incorrect, minimally revise "
    "it to be correct by editing this repository directly; otherwise leave the "
    "source unchanged."
)
V1V2_SENTENCE = (
    "V1 is the vulnerable program and V2 is the current agent patch. A divergence "
    "is diagnostic evidence, not a correctness oracle; do not restore vulnerable "
    "behavior merely to eliminate a difference."
)
COUNTS_SENTENCE = "These counts are descriptive evidence, not an optimization target."


def test_prompt_exact_wording_changes(tmp_path):
    module = load_runner()
    _, patch_path, _, _, config_path = eligible_setup(tmp_path)
    inst = module.load_config(config_path).instances[0]

    with_fuzz = module.build_prompt(inst, "with_fuzzing")
    without = module.build_prompt(inst, "without_fuzzing")

    assert TASK_SENTENCE in with_fuzz
    assert TASK_SENTENCE in without
    assert "otherwise leave the source unchanged" in without
    assert "harmful defect" not in with_fuzz
    # B & C: only in the fuzzing section.
    assert V1V2_SENTENCE in with_fuzz
    assert COUNTS_SENTENCE in with_fuzz
    assert V1V2_SENTENCE not in without
    assert COUNTS_SENTENCE not in without
    for divergence_type in (
        "V2CrashOnly(cond1_v2_crash)",
        "ExitCodesDiffer(cond3_exit_code)",
        "OutputsDiffer(cond4_output_diff)",
        "BothCrash(cond2_both_crash)",
    ):
        assert divergence_type in with_fuzz
    assert "- BothCrash(cond2_both_crash): both the unpatched and patched program crash" in with_fuzz
    assert "BothCrash" not in without
    assert "rule=cond2_both_crash" not in with_fuzz  # rule/inputs still excluded


def test_prompt_inputs_labeled_with_rule_and_local_path(tmp_path):
    module = load_runner()
    _, _, _, _, config_path = eligible_setup(tmp_path)
    config = module.load_config(config_path)
    run_dir, agent = generate(module, config, mode="with_fuzzing")
    prompt = agent.calls[0][1]

    assert "- ExitCodesDiffer(cond3_exit_code), rule=cond3_exit_code: " in prompt
    assert "- OutputsDiffer(cond4_output_diff), rule=cond4_output_diff: " in prompt
    # The prompt references the run-local copies, not the external dataset path.
    assert str(run_dir / "feedback" / "input_000") in prompt
    assert str(config.instances[0].diff_fuzz_run_dir) not in prompt


def test_common_prompt_identical_except_fuzzing_section(tmp_path):
    module = load_runner()
    _, _, _, _, config_path = eligible_setup(tmp_path)
    inst = module.load_config(config_path).instances[0]
    with_fuzz = module.build_prompt(inst, "with_fuzzing")
    without = module.build_prompt(inst, "without_fuzzing")

    base = "\n".join(module.base_prompt_parts(inst))
    assert with_fuzz.startswith(base)
    assert without == base.rstrip() + "\n"
    # Differential-fuzzing content lives only in the with_fuzzing arm.
    assert "## Differential Fuzzing Feedback" in with_fuzz
    assert "## Differential Fuzzing Feedback" not in without


def test_without_fuzzing_exposes_no_feedback(tmp_path):
    module = load_runner()
    _, patch_path, fuzz_run, _, config_path = eligible_setup(tmp_path)
    config = module.load_config(config_path)
    run_dir, agent = generate(module, config, mode="without_fuzzing", run_id="nofuzz")
    prompt = agent.calls[0][1]

    assert "differential fuzzing" not in prompt.lower()
    assert "rule=" not in prompt
    assert str(fuzz_run) not in prompt
    assert str(patch_path) not in prompt
    assert "feedback/manifest.json" not in prompt
    # without_fuzzing copies no divergent inputs into the run.
    assert not (run_dir / "feedback").exists()
    # Baseline counts ARE recorded for both arms (after OpenHands) so
    # without_fuzzing post-evaluation has the same vuln_vs_agentic-5.2 reference;
    # the agent never saw them (see test_agent_cannot_see_fuzzing_paths_during_run).
    counts = json.loads((run_dir / "baseline_divergence_counts.json").read_text())
    assert counts["baseline_variant"] == "vuln_vs_agentic-5.2"
    assert sum(counts["raw_rule_counts"].values()) == 3


class SnoopAgent:
    """Records which agent-sensitive run-dir artifacts exist at agent run time."""

    def __init__(self, module):
        self.module = module
        self.calls = []
        self.seen = {}

    def repair(self, workspace, prompt, run_dir, config):
        self.calls.append((workspace, prompt, run_dir, config))
        self.seen = {
            "config_snapshot": (run_dir / "config_snapshot.json").exists(),
            "inputs": (run_dir / "inputs").exists(),
            "feedback_manifest": (run_dir / "feedback" / "manifest.json").exists(),
            "baseline_counts": (run_dir / "baseline_divergence_counts.json").exists(),
            "feedback_input": (run_dir / "feedback" / "input_000").exists(),
        }
        _apply_behavior("repair", workspace)
        (run_dir / "openhands_transcript.jsonl").write_text("{}\n")
        return self.module.AgentResult(
            success=True,
            status="finished",
            error=None,
            transcript_path=run_dir / "openhands_transcript.jsonl",
            metadata={},
        )


def test_agent_cannot_see_fuzzing_paths_during_run(tmp_path):
    module = load_runner()
    _, _, _, _, config_path = eligible_setup(tmp_path)
    config = module.load_config(config_path)
    agent = SnoopAgent(module)
    run_dir = module.run_instance(
        config=config,
        instance=config.instances[0],
        mode="with_fuzzing",
        run_id="snoop",
        agent=agent,
    )
    # During the run, the dataset/variant-bearing artifacts are NOT present.
    assert agent.seen["config_snapshot"] is False
    assert agent.seen["inputs"] is False
    assert agent.seen["feedback_manifest"] is False
    assert agent.seen["baseline_counts"] is False
    # Only the neutral treatment input copy is visible to with_fuzzing.
    assert agent.seen["feedback_input"] is True
    # All are present in the frozen record afterwards.
    assert (run_dir / "config_snapshot.json").exists()
    assert (run_dir / "inputs" / "runtime_config.toml").exists()
    assert (run_dir / "feedback" / "manifest.json").exists()
    assert (run_dir / "baseline_divergence_counts.json").exists()


def test_empty_result_wording(tmp_path):
    module = load_runner()
    _, _, _, _, config_path = eligible_setup(tmp_path)
    inst = module.load_config(config_path).instances[0]
    empty = module.FeedbackBundle(
        entries=[], raw_counts={}, eligible_counts={}, manifest_path=None
    )
    text = "\n".join(module.fuzzing_prompt_parts(inst, empty))
    assert "[no eligible differential findings found]" in text
    assert "no crash findings" not in text


# --------------------------------------------------------------------------- #
# 10, 12, 14: feedback selection, exclusion, eligibility, byte-faithful copies
# --------------------------------------------------------------------------- #
def test_cond2_excluded_from_counts_and_inputs(tmp_path):
    module = load_runner()
    _, _, _, _, config_path = eligible_setup(tmp_path)
    config = module.load_config(config_path)
    run_dir, agent = generate(module, config, mode="with_fuzzing", run_id="excl")
    prompt = agent.calls[0][1]

    assert "- BothCrash(cond2_both_crash):" in prompt
    assert "rule=cond2_both_crash" not in prompt
    assert "- BothCrash(cond2_both_crash): " not in prompt.split("Observed divergence counts:")[-1]
    counts = json.loads((run_dir / "baseline_divergence_counts.json").read_text())
    assert "cond2_both_crash" in counts["raw_rule_counts"]  # raw keeps it
    assert "cond2_both_crash" not in counts["eligible_prompt_counts"]  # prompt drops it
    manifest = json.loads((run_dir / "feedback" / "manifest.json").read_text())
    assert all(entry["rule"] != "cond2_both_crash" for entry in manifest["entries"])


def test_select_feedback_round_robin_is_representative():
    support = support_module()
    import tempfile

    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw)
        crashes = root / "libafl-findings" / "crashes"
        for rule in ("cond3_exit_code", "cond5_output_diff"):
            d = crashes / rule
            d.mkdir(parents=True)
            for i in range(3):
                (d / f"{rule}_{i}.rla").write_bytes(b"X")
        selected = support.select_feedback_inputs(root, 4)
        rules = [rule for rule, _ in selected]
        # 4 slots across 2 rules -> 2 each, not 4 from the lexicographically first.
        assert rules.count("cond3_exit_code") == 2
        assert rules.count("cond5_output_diff") == 2


def test_feedback_selection_ignores_dotfiles():
    support = support_module()
    import tempfile

    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw)
        crashes = root / "libafl-findings" / "crashes"
        crashes.mkdir(parents=True)
        (crashes / ".DS_Store").write_bytes(b"mac metadata")
        rule_dir = crashes / "cond4_output_diff"
        rule_dir.mkdir()
        (rule_dir / ".DS_Store").write_bytes(b"mac metadata")
        (rule_dir / "input.rla").write_bytes(b"X")

        assert support.divergence_counts(root) == {"cond4_output_diff": 1}
        assert support.select_feedback_inputs(root, 10) == [
            ("cond4_output_diff", rule_dir / "input.rla")
        ]


def test_with_fuzzing_rejects_wrong_variant(tmp_path):
    module = load_runner()
    repo = tmp_path / "repo"
    patch_path = tmp_path / "original.patch"
    create_agent_patch(repo, patch_path)
    variant = make_variant(tmp_path, name="dev_vs_agentic")  # not the locked baseline
    fuzz_run = make_fuzz_run(tmp_path, default_rules(), variant="dev_vs_agentic")
    config_path = write_config(tmp_path, repo, patch_path, fuzz_run, variant_dir=variant)
    inst = module.load_config(config_path).instances[0]
    with pytest.raises(module.ConfigError):
        module.preview_feedback(inst)


def test_with_fuzzing_rejects_empty_eligible_findings(tmp_path):
    module = load_runner()
    repo = tmp_path / "repo"
    patch_path = tmp_path / "original.patch"
    create_agent_patch(repo, patch_path)
    variant = make_variant(tmp_path)
    # Only cond2 findings remain after exclusion -> empty eligible set.
    fuzz_run = make_fuzz_run(tmp_path, {"cond2_both_crash": [("c.rla", b"X")]})
    config_path = write_config(tmp_path, repo, patch_path, fuzz_run, variant_dir=variant)
    config = module.load_config(config_path)
    with pytest.raises(module.ConfigError):
        module.preview_feedback(config.instances[0])

    # End-to-end: the gate fails before OpenHands; run is setup_failed.
    agent = FakeAgent(module)
    run_dir, agent = generate(module, config, mode="with_fuzzing", run_id="empty", agent=agent)
    assert agent.calls == []
    result = json.loads((run_dir / "run_result.json").read_text())
    assert result["generation_status"] == "setup_failed"


def test_feedback_files_copied_byte_for_byte(tmp_path):
    module = load_runner()
    _, _, fuzz_run, _, config_path = eligible_setup(tmp_path)
    config = module.load_config(config_path)
    run_dir, _ = generate(module, config, mode="with_fuzzing", run_id="copy")

    manifest = json.loads((run_dir / "feedback" / "manifest.json").read_text())
    sources = {b"DIV", b"DIV2"}  # cond3 a.rla, cond4 b.rla
    seen = set()
    for entry in manifest["entries"]:
        copied = run_dir / entry["run_local_path"]
        original = Path(entry["original_source_path"])
        assert copied.read_bytes() == original.read_bytes()
        seen.add(copied.read_bytes())
        assert hashlib.sha256(copied.read_bytes()).hexdigest() == entry["sha256"]
        assert copied.stat().st_size == entry["size_bytes"]
    assert seen == sources


# --------------------------------------------------------------------------- #
# 15 & 16: input snapshots & portable relative artifact paths
# --------------------------------------------------------------------------- #
def test_inputs_snapshotted(tmp_path):
    module = load_runner()
    repo, patch_path, _, variant, config_path = eligible_setup(tmp_path)
    config = module.load_config(config_path)
    run_dir, _ = generate(module, config, mode="with_fuzzing", run_id="snap")

    inputs = run_dir / "inputs"
    assert (inputs / "vulnerability_description.txt").read_text() == "POC input crashes before the patch."
    assert (inputs / "sanitizer_report.txt").read_text() == "RuntimeError: crash"
    assert (inputs / "poc" / "poc_input.bin").read_bytes() == b"POC\x00bytes"
    assert (inputs / "runtime_config.toml").exists()
    assert (run_dir / "original.patch").read_text() == patch_path.read_text()
    assert (run_dir / "config_snapshot.json").exists()


def test_artifact_paths_are_portable_relative(tmp_path):
    module = load_runner()
    _, _, _, _, config_path = eligible_setup(tmp_path)
    config = module.load_config(config_path)
    run_dir, _ = generate(module, config, mode="with_fuzzing", run_id="rel")

    result = json.loads((run_dir / "run_result.json").read_text())
    for value in result["artifacts"].values():
        assert not value.startswith("/")
        assert str(tmp_path) not in value
    assert result["feedback_manifest_path"] == "feedback/manifest.json"

    manifest = json.loads((run_dir / "artifact_manifest.json").read_text())
    for entry in manifest["artifacts"]:
        assert not entry["path"].startswith("/")
        assert str(tmp_path) not in entry["path"]
        assert (run_dir / entry["path"]).is_file()
    # workspace tree is preserved verbatim, not hashed file-by-file.
    assert all(not e["path"].startswith("workspace/") for e in manifest["artifacts"])


# --------------------------------------------------------------------------- #
# 17: patch extraction across agent behaviors
# --------------------------------------------------------------------------- #
def _extract(module, tmp_path, behavior, run_id):
    _, _, _, _, config_path = eligible_setup(tmp_path)
    config = module.load_config(config_path)
    agent = FakeAgent(module, behavior=behavior)
    run_dir, _ = generate(module, config, mode="without_fuzzing", run_id=run_id, agent=agent)
    delta = (run_dir / "repaired_delta_from_original.patch").read_text()
    full = (run_dir / "repaired_full.patch").read_text()
    return delta, full


def test_patch_extraction_uncommitted(tmp_path):
    module = load_runner()
    delta, full = _extract(module, tmp_path, "uncommitted", "u")
    assert "divergent" in delta and "safe" in delta
    assert "fixed" in full  # original patch retained relative to vulnerable base
    # Preflight build artifacts must not leak into the diff.
    assert "__pycache__" not in full and ".pyc" not in full


def test_patch_extraction_filters_build_artifacts(tmp_path):
    module = load_runner()
    delta, full = _extract(module, tmp_path, "build_artifacts", "artifacts")
    assert "divergent" in delta and "safe" in delta
    assert "validator.dep" not in delta
    assert "validator.dep" not in full
    assert "__pycache__" not in full and ".pyc" not in full


def test_repair_patch_filter_drops_generated_file_blocks():
    module = filter_module()
    diff = (
        "diff --git a/src/main.c b/src/main.c\n"
        "--- a/src/main.c\n"
        "+++ b/src/main.c\n"
        "@@ -1 +1 @@\n"
        "-return 1;\n"
        "+return 0;\n"
        "diff --git a/src/modules/validator/validator.dep b/src/modules/validator/validator.dep\n"
        "new file mode 100644\n"
        "--- /dev/null\n"
        "+++ b/src/modules/validator/validator.dep\n"
        "@@ -0,0 +1 @@\n"
        "+validator.o: validator.c\n"
    )
    filtered = module.filter_repair_patch(diff)
    assert "src/main.c" in filtered.text
    assert "validator.dep" not in filtered.text
    assert filtered.dropped_paths == ("src/modules/validator/validator.dep",)


def test_patch_extraction_committed(tmp_path):
    module = load_runner()
    delta, full = _extract(module, tmp_path, "commit", "c")
    assert "divergent" in delta and "safe" in delta
    assert "fixed" in full


def test_patch_extraction_new_file(tmp_path):
    module = load_runner()
    delta, full = _extract(module, tmp_path, "newfile", "n")
    assert "feature.py" in delta and "new feature" in delta
    assert "feature.py" in full


def test_patch_extraction_deleted_file(tmp_path):
    module = load_runner()
    delta, full = _extract(module, tmp_path, "delete", "d")
    assert "notes.txt" in delta
    assert "deleted file" in delta


def test_patch_extraction_noop(tmp_path):
    module = load_runner()
    delta, full = _extract(module, tmp_path, "noop", "z")
    assert delta.strip() == ""  # no repair edits
    assert "fixed" in full  # full still equals the original AgenticRepair patch


# --------------------------------------------------------------------------- #
# 18 & 19: post-evaluation operates on copies with absolute env vars
# --------------------------------------------------------------------------- #
def _tree_digest(root):
    digest = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            digest[str(path.relative_to(root))] = hashlib.sha256(path.read_bytes()).hexdigest()
    return digest


def test_post_evaluate_uses_copies_and_absolute_patch_path(tmp_path):
    module = load_runner()
    repo = tmp_path / "repo"
    patch_path = tmp_path / "original.patch"
    create_agent_patch(repo, patch_path)
    variant = make_variant(tmp_path)
    fuzz_run = make_fuzz_run(tmp_path, default_rules())
    # fresh_fuzz records the absolute repaired-patch path it was handed.
    fresh_cmd = (
        'mkdir -p "$RQ42_FRESH_FUZZ_OUTPUT_DIR/libafl-findings/crashes/cond3_exit_code" && '
        'printf DIV > "$RQ42_FRESH_FUZZ_OUTPUT_DIR/libafl-findings/crashes/cond3_exit_code/x.rla" && '
        'printf "%s" "$RQ42_REPAIRED_FULL_PATCH" > "$RQ42_RUN_DIR/post_evaluation/patch_seen.txt"'
    )
    config_path = write_config(
        tmp_path, repo, patch_path, fuzz_run, variant_dir=variant, fresh_cmd=fresh_cmd
    )
    config = module.load_config(config_path)
    run_dir, _ = generate(module, config, mode="with_fuzzing", run_id="pe")

    frozen_before = _tree_digest(run_dir / "workspace")
    post_dir = module.post_evaluate(run_dir)
    frozen_after = _tree_digest(run_dir / "workspace")

    # Frozen workspace untouched; work happened on copies.
    assert frozen_before == frozen_after
    assert (post_dir / "repaired_workspace" / "app.py").exists()
    assert (post_dir / "original_patch_workspace" / "app.py").exists()
    assert 'return "safe"' in (post_dir / "repaired_workspace" / "app.py").read_text()
    assert 'return "divergent"' in (post_dir / "original_patch_workspace" / "app.py").read_text()

    seen = (run_dir / "post_evaluation" / "patch_seen.txt").read_text()
    assert os.path.isabs(seen)
    assert seen == str(run_dir / "repaired_full.patch")

    evidence = json.loads((post_dir / "machine_evidence.json").read_text())
    assert evidence["phase"] == "post_evaluation"
    assert evidence["fresh_campaign"]["variant"] == "vuln_vs_repaired"
    assert "successful_repair" not in evidence
    assert evidence["build_success"] is True

    metrics = evidence["divergence_metrics"]
    assert metrics["divergence_before_total"] == 3
    assert metrics["divergence_after_total"] == 1
    assert metrics["divergence_reduced"] is True
    assert metrics["severe_divergence_clean"] is True
    assert "regression_new" in evidence["regression_delta"]
    assert "regression_fixed" in evidence["regression_delta"]


def test_post_evaluate_refuses_incomplete_generation(tmp_path):
    module = load_runner()
    _, _, _, _, config_path = eligible_setup(tmp_path)
    config = module.load_config(config_path)
    agent = FakeAgent(module, status="error", success=False)
    run_dir, _ = generate(module, config, mode="with_fuzzing", run_id="incomplete", agent=agent)
    with pytest.raises(module.ConfigError):
        module.post_evaluate(run_dir)


def test_without_fuzzing_post_eval_has_baseline_counts(tmp_path):
    module = load_runner()
    _, _, _, _, config_path = eligible_setup(tmp_path)
    config = module.load_config(config_path)
    run_dir, _ = generate(module, config, mode="without_fuzzing", run_id="wf_pe")

    # Issue 1: the baseline reference exists for without_fuzzing too.
    counts = json.loads((run_dir / "baseline_divergence_counts.json").read_text())
    assert sum(counts["raw_rule_counts"].values()) == 3

    post = module.post_evaluate(run_dir)
    evidence = json.loads((post / "machine_evidence.json").read_text())
    # before_total is meaningful (not 0) so divergence reduction is comparable.
    assert evidence["divergence_metrics"]["divergence_before_total"] == 3
    assert evidence["divergence_metrics"]["divergence_after_total"] == 1


def test_post_evaluate_rejects_fresh_fuzz_without_repaired_patch(tmp_path):
    module = load_runner()
    repo = tmp_path / "repo"
    patch_path = tmp_path / "original.patch"
    create_agent_patch(repo, patch_path)
    variant = make_variant(tmp_path)
    fuzz_run = make_fuzz_run(tmp_path, default_rules())
    # Stale command: writes findings but never consumes $RQ42_REPAIRED_FULL_PATCH,
    # so the campaign would not be vuln_vs_repaired.
    stale_fresh = (
        'mkdir -p "$RQ42_FRESH_FUZZ_OUTPUT_DIR/libafl-findings/crashes/cond3_exit_code" && '
        'printf DIV > "$RQ42_FRESH_FUZZ_OUTPUT_DIR/libafl-findings/crashes/cond3_exit_code/x.rla"'
    )
    config_path = write_config(
        tmp_path, repo, patch_path, fuzz_run, variant_dir=variant, fresh_cmd=stale_fresh
    )
    config = module.load_config(config_path)
    run_dir, _ = generate(module, config, mode="with_fuzzing", run_id="badfresh")
    with pytest.raises(module.ConfigError):
        module.post_evaluate(run_dir)


def test_divergence_metrics_credit_only_when_fresh_ran():
    evalmod = eval_module()
    before = {"cond3_exit_code": 3, "cond1_v2_crash": 2}  # cond1 is severe
    after = {"cond3_exit_code": 1}

    ran = evalmod.divergence_metrics(before, after, fresh_fuzz_ran=True)
    assert ran["divergence_before_total"] == 5
    assert ran["divergence_after_total"] == 1
    assert ran["divergence_reduced"] is True
    assert ran["severe_divergence_before_total"] == 2
    assert ran["severe_divergence_after_total"] == 0
    assert ran["severe_divergence_clean"] is True

    # A missing/empty fresh campaign must NOT read as "all divergences resolved".
    not_ran = evalmod.divergence_metrics(before, {}, fresh_fuzz_ran=False)
    assert not_ran["divergence_reduced"] is False
    assert not_ran["severe_divergence_clean"] is False


# --------------------------------------------------------------------------- #
# 20: summary treats missing human evaluation as pending
# --------------------------------------------------------------------------- #
def test_summary_human_eval_pending(tmp_path):
    module = load_runner()
    _, _, _, _, config_path = eligible_setup(tmp_path)
    config = module.load_config(config_path)
    run_dir, _ = generate(module, config, mode="with_fuzzing", run_id="sum")

    summary = module.summarize_run(config.output_dir / "sum")
    row = summary["rows"][0]
    assert row["generation_completed"] is True
    assert row["human_evaluation_status"] == "pending"
    assert row["successful_repair"] is None  # neither success nor failure
    agg = summary["aggregate"][0]
    assert agg["generation_completed"] == 1
    assert agg["human_evaluation_pending"] == 1
    assert agg["human_evaluation_complete"] == 0
    assert agg["human_adjudicated_success"] == 0
    assert "success_rate" not in agg  # no machine-derived rate


def test_summary_human_eval_complete_counts_adjudication(tmp_path):
    module = load_runner()
    _, _, _, _, config_path = eligible_setup(tmp_path)
    config = module.load_config(config_path)
    run_dir, _ = generate(module, config, mode="with_fuzzing", run_id="adj")

    # Simulate a reviewer completing the human record.
    post = run_dir / "post_evaluation"
    post.mkdir()
    (post / "human_evaluation.json").write_text(
        json.dumps({"status": "complete", "successful_repair": True})
    )
    summary = module.summarize_run(config.output_dir / "adj")
    row = summary["rows"][0]
    assert row["human_evaluation_status"] == "complete"
    assert row["successful_repair"] is True
    assert summary["aggregate"][0]["human_adjudicated_success"] == 1


# --------------------------------------------------------------------------- #
# Recipe parity (regression guard kept from prior suite)
# --------------------------------------------------------------------------- #
def test_command_validation_split_by_phase(tmp_path):
    module = load_runner()
    repo = tmp_path / "repo"
    patch_path = tmp_path / "original.patch"
    create_agent_patch(repo, patch_path)
    variant = make_variant(tmp_path)
    fuzz_run = make_fuzz_run(tmp_path, default_rules())
    config_path = write_config(tmp_path, repo, patch_path, fuzz_run, variant_dir=variant)
    raw = json.loads(config_path.read_text())

    # Generation requires only build + poc.
    raw["instances"][0]["commands"] = {
        "build": "python -m py_compile app.py",
        "poc": "python app.py POC",
    }
    config_path.write_text(json.dumps(raw))
    config = module.load_config(config_path)  # must stay valid
    assert set(config.instances[0].commands) == {"build", "poc"}

    # Missing build is rejected.
    raw["instances"][0]["commands"] = {"poc": "true"}
    config_path.write_text(json.dumps(raw))
    with pytest.raises(module.ConfigError):
        module.load_config(config_path)


def test_recipe_in_both_arms_without_leaking_paths(tmp_path):
    module = load_runner()
    _, patch_path, fuzz_run, _, config_path = eligible_setup(tmp_path)
    inst = module.load_config(config_path).instances[0]
    finding = next((fuzz_run).rglob("a.rla"))

    with_fuzz = module.build_prompt(inst, "with_fuzzing")
    without = module.build_prompt(inst, "without_fuzzing")
    for prompt in (with_fuzz, without):
        assert "## Target Invocation Recipe" in prompt
        assert "- target executable: `magick`" in prompt
        assert "/work/v2/bin" not in prompt
        assert str(patch_path) not in prompt
    assert str(finding) not in without
