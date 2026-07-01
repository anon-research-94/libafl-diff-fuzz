#!/usr/bin/env python3
from __future__ import annotations

import argparse
import contextlib
import json
import os
import uuid
from pathlib import Path
from typing import Any

from pydantic import SecretStr


def normalize_status(status: Any) -> str:
    text = str(status or "").lower()
    return text.rsplit(".", 1)[-1]


def write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def write_transcript_event(transcript_path: Path, event: Any) -> None:
    with transcript_path.open("a", encoding="utf-8") as f:
        if hasattr(event, "model_dump_json"):
            f.write(event.model_dump_json())
        else:
            f.write(json.dumps({"event": repr(event)}))
        f.write("\n")


def token_cost_stats(state: Any) -> dict[str, Any] | None:
    stats = getattr(state, "token_cost_stats", None)
    if stats is not None and hasattr(stats, "model_dump"):
        dumped = stats.model_dump()
        return dumped if isinstance(dumped, dict) else None
    return stats if isinstance(stats, dict) else None


def llm_kwargs(request: dict[str, Any]) -> dict[str, Any]:
    api_key_env = str(request.get("api_key_env", "LLM_API_KEY"))
    api_key = os.getenv(api_key_env)
    if not api_key:
        raise RuntimeError(f"{api_key_env} is required for OpenHands SDK runs")
    kwargs: dict[str, Any] = {
        "model": request["model"],
        "api_key": SecretStr(api_key),
        "usage_id": str(request.get("usage_id", "rq4_2_repair")),
    }
    base_url = request.get("base_url") or os.getenv(str(request.get("base_url_env", "")))
    if base_url:
        kwargs["base_url"] = str(base_url)
    extra = request.get("llm_kwargs", {})
    if isinstance(extra, dict):
        kwargs.update(extra)
    return kwargs


def run_repair(request: dict[str, Any]) -> dict[str, Any]:
    from openhands.sdk import Conversation, LLM
    from openhands.tools.preset.default import get_default_agent

    transcript_path = Path(request["transcript_path"])
    transcript_path.touch()
    state_dir = Path(request["state_dir"])
    conversation_id = uuid.uuid4()
    metadata: dict[str, Any] = {
        "conversation_id": str(conversation_id),
        "model": request["model"],
        "max_iterations": int(request["max_iterations"]),
        "transcript_path": "openhands_transcript.jsonl",
        "persistence_dir": "openhands_state",
        "container_workspace": request["workspace"],
    }
    conversation = None
    try:
        llm = LLM(**llm_kwargs(request))
        agent = get_default_agent(
            llm=llm,
            cli_mode=bool(request.get("cli_mode", True)),
        )
        conversation = Conversation(
            agent=agent,
            workspace=request["workspace"],
            persistence_dir=str(state_dir),
            conversation_id=conversation_id,
            callbacks=[lambda event: write_transcript_event(transcript_path, event)],
            max_iteration_per_run=int(request["max_iterations"]),
            visualizer=None,
            delete_on_close=False,
        )
        conversation.send_message(str(request["prompt"]))
        conversation.run()
        state = getattr(conversation, "state", None)
        raw_status = getattr(state, "execution_status", None)
        status = normalize_status(raw_status)
        finished = status == "finished"
        return {
            "success": finished,
            "status": status,
            "error": None if finished else f"openhands terminal status: {raw_status}",
            "metadata": {
                **metadata,
                "execution_status": str(raw_status),
                "token_cost_stats": token_cost_stats(state),
            },
        }
    except Exception as exc:
        return {
            "success": False,
            "status": "exception",
            "error": f"{type(exc).__name__}: {exc}",
            "metadata": {
                **metadata,
                "exception_type": type(exc).__name__,
                "exception_message": str(exc),
            },
        }
    finally:
        if conversation is not None:
            close = getattr(conversation, "close", None)
            if callable(close):
                with contextlib.suppress(Exception):
                    close()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--request", type=Path, required=True)
    args = parser.parse_args()
    request = json.loads(args.request.read_text(encoding="utf-8"))
    result = run_repair(request)
    write_json(Path(request["result_path"]), result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
