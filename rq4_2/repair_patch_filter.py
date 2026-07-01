from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import PurePosixPath


GENERATED_PATCH_SUFFIXES = frozenset({
    ".a",
    ".d",
    ".dep",
    ".dll",
    ".dylib",
    ".exe",
    ".gcda",
    ".gcno",
    ".la",
    ".lo",
    ".o",
    ".profdata",
    ".profraw",
    ".pyc",
    ".pyo",
    ".so",
})

GENERATED_PATCH_PATH_PARTS = frozenset({
    ".deps",
    ".libs",
    ".pytest_cache",
    "__pycache__",
    "CMakeFiles",
})

_DIFF_GIT_RE = re.compile(r"^diff --git a/(.+) b/(.+)$")


@dataclass(frozen=True)
class FilteredPatch:
    text: str
    dropped_paths: tuple[str, ...]


def is_generated_patch_path(path: str) -> bool:
    normalized = path.replace("\\", "/")
    parts = PurePosixPath(normalized).parts
    if any(part in GENERATED_PATCH_PATH_PARTS for part in parts):
        return True
    return PurePosixPath(normalized).suffix in GENERATED_PATCH_SUFFIXES


def filter_repair_patch(diff_text: str) -> FilteredPatch:
    blocks: list[list[str]] = []
    current: list[str] = []
    dropped: list[str] = []

    def flush() -> None:
        if not current:
            return
        first = current[0]
        match = _DIFF_GIT_RE.match(first)
        if match is None:
            blocks.append(current.copy())
            return
        old_path, new_path = match.groups()
        if is_generated_patch_path(old_path) or is_generated_patch_path(new_path):
            dropped.append(new_path)
            return
        blocks.append(current.copy())

    for line in diff_text.splitlines(keepends=True):
        if line.startswith("diff --git "):
            flush()
            current = [line]
        else:
            current.append(line)
    flush()

    return FilteredPatch(
        text="".join(line for block in blocks for line in block),
        dropped_paths=tuple(dropped),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Drop generated build artifacts from a repair patch.")
    parser.add_argument("input_patch")
    parser.add_argument("output_patch")
    parser.add_argument("--summary-json")
    args = parser.parse_args(argv)

    with open(args.input_patch, "r", encoding="latin-1") as src:
        filtered = filter_repair_patch(src.read())
    with open(args.output_patch, "w", encoding="latin-1") as dst:
        dst.write(filtered.text)

    summary = {
        "input_patch": args.input_patch,
        "output_patch": args.output_patch,
        "dropped_paths": list(filtered.dropped_paths),
    }
    if args.summary_json:
        with open(args.summary_json, "w", encoding="utf-8") as dst:
            json.dump(summary, dst, indent=2)
            dst.write("\n")
    elif filtered.dropped_paths:
        print(json.dumps(summary, indent=2), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
