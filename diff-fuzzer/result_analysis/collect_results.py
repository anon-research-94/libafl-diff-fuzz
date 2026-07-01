#!/usr/bin/env python3
"""
Summarize LibAFL differential-fuzzing results into a JSON report.

Walks <configs-root>/<project>/<project>-YYYY-NNNN/<variant>/<run>/...
and emits one record per (project, cve, variant, selected-run).
"""
from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import json
import re
import sys
import tomllib
from pathlib import Path

CVE_DIR_RE = re.compile(r"^(?P<proj>[A-Za-z0-9_-]+)-(?P<year>\d{4})-(?P<num>\d+)$")
DATE_PREFIX_RE = re.compile(r"^(?P<date>\d{2}_\d{2})(?:-\d{2})?")
RUN_TIME_RE = re.compile(r"run time:\s*(\d+)h-(\d+)m-(\d+)s")
CORPUS_RE = re.compile(r"corpus:\s*(\d+)")
COMPLETION_MARKER = "reached max_seconds deadline"

DEFAULT_EXCLUDE_PATHS = ("**/*outdated*/**",)
DEFAULT_RESULTS_ROOT = Path("../../fuzz-results")
DEFAULT_CONFIGS_ROOT = Path("../configs")
DEFAULT_OUTPUT_DIR = Path("../data")


# --------------------------------------------------------------------------- #
# CLI                                                                         #
# --------------------------------------------------------------------------- #

def parse_cli_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Summarize LibAFL differential-fuzzing results into JSON.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "CVE specs accept:\n"
            "  CVE-2018-20195   |   faad2-2018-20195   |   faad2.cve-2018-20195\n"
            "  @path/to/list.txt   (one entry per line, '#' comments OK)\n\n"
            "Note: date prefixes in run-dir names are MM_DD without a year, so\n"
            "cross-year sorting is not supported. All current data is 2026.\n"
        ),
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=DEFAULT_RESULTS_ROOT,
        help="Root containing fuzzing results (default: %(default)s)",
    )
    parser.add_argument(
        "--configs-root",
        type=Path,
        default=DEFAULT_CONFIGS_ROOT,
        help="Root containing per-project config dirs (default: %(default)s)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help=f"Output JSON path (default: {DEFAULT_OUTPUT_DIR}/summary_YYYY-MM-DD.json)",
    )
    parser.add_argument(
        "--include-cves",
        action="append",
        default=[],
        metavar="SPEC",
        help="CVE to include; repeatable; '@file.txt' reads a list",
    )
    parser.add_argument(
        "--exclude-cves",
        action="append",
        default=[],
        metavar="SPEC",
        help="CVE to exclude; repeatable; '@file.txt' reads a list",
    )
    parser.add_argument(
        "--exclude-path",
        action="append",
        default=[],
        metavar="GLOB",
        help="Glob (vs path relative to --input) to exclude; repeatable. "
        "'**/*outdated*/**' is always applied.",
    )
    parser.add_argument(
        "--run-selection",
        choices=("latest", "all", "first"),
        default="latest",
        help="Which run to keep per (project, cve, variant) (default: %(default)s)",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress stderr warnings (errors still appear in JSON)",
    )
    indent_grp = parser.add_mutually_exclusive_group()
    indent_grp.add_argument(
        "--pretty",
        dest="pretty",
        action="store_true",
        default=True,
        help="Pretty-print JSON with indent=4 (default)",
    )
    indent_grp.add_argument(
        "--no-pretty",
        dest="pretty",
        action="store_false",
        help="Emit compact JSON (no indentation)",
    )
    return parser.parse_args(argv)


# --------------------------------------------------------------------------- #
# Logging                                                                     #
# --------------------------------------------------------------------------- #

class Logger:
    def __init__(self, quiet: bool) -> None:
        self.quiet = quiet

    def warn(self, msg: str) -> None:
        if not self.quiet:
            print(f"[warn] {msg}", file=sys.stderr)

    def error(self, msg: str) -> None:
        print(f"[error] {msg}", file=sys.stderr)


# --------------------------------------------------------------------------- #
# CVE spec normalization                                                      #
# --------------------------------------------------------------------------- #

CVE_PATTERNS = (
    re.compile(r"^CVE-(?P<year>\d{4})-(?P<num>\d+)$", re.IGNORECASE),
    re.compile(r"^[A-Za-z0-9_-]+\.cve-(?P<year>\d{4})-(?P<num>\d+)$", re.IGNORECASE),
    re.compile(r"^[A-Za-z0-9_-]+-(?P<year>\d{4})-(?P<num>\d+)$"),
)


def canonicalize_cve_spec(spec: str) -> str | None:
    """Normalize a single spec string to canonical CVE-YYYY-NNNN, or None."""
    s = spec.strip()
    if not s:
        return None
    for pat in CVE_PATTERNS:
        m = pat.match(s)
        if m:
            return f"CVE-{m.group('year')}-{m.group('num')}"
    return None


def expand_cve_specs(specs: list[str], logger: Logger) -> set[str]:
    """Expand a list of specs (incl. @file.txt entries) to canonical CVE ids."""
    out: set[str] = set()
    for raw in specs:
        if raw.startswith("@"):
            path = Path(raw[1:]).expanduser()
            if not path.is_file():
                raise SystemExit(f"[error] include/exclude file not found: {path}")
            with path.open() as f:
                for lineno, line in enumerate(f, 1):
                    s = line.strip()
                    if not s or s.startswith("#"):
                        continue
                    canon = canonicalize_cve_spec(s)
                    if canon is None:
                        logger.warn(f"{path}:{lineno}: unrecognized CVE spec '{s}'")
                    else:
                        out.add(canon)
        else:
            canon = canonicalize_cve_spec(raw)
            if canon is None:
                logger.warn(f"unrecognized CVE spec '{raw}'")
            else:
                out.add(canon)
    return out


# --------------------------------------------------------------------------- #
# Discovery                                                                   #
# --------------------------------------------------------------------------- #

def is_run_dir(p: Path) -> bool:
    if not p.is_dir():
        return False
    if (p / "fuzz.log").is_file():
        return True
    for child in p.iterdir():
        if child.is_dir() and child.name.startswith("libafl-findings"):
            return True
    return False


def find_run_dirs_for_variant(variant_dir: Path) -> list[Path]:
    """Find run dirs at depth 1 OR 2 below the variant dir.

    Direct runs:   <variant>/<run>/...
    Nested runs:   <variant>/<container>/<run>/...   (e.g. *_outdated_*)
    """
    runs: list[Path] = []
    if not variant_dir.is_dir():
        return runs
    for child in variant_dir.iterdir():
        if not child.is_dir():
            continue
        if is_run_dir(child):
            runs.append(child)
            continue
        for grandchild in child.iterdir():
            if grandchild.is_dir() and is_run_dir(grandchild):
                runs.append(grandchild)
    return runs


def extract_date_prefix(name: str) -> str | None:
    m = DATE_PREFIX_RE.match(name)
    return m.group("date") if m else None


def path_matches_any(rel_path: str, globs: list[str]) -> bool:
    return any(fnmatch.fnmatchcase(rel_path, g) for g in globs)


# --------------------------------------------------------------------------- #
# Per-record extraction                                                       #
# --------------------------------------------------------------------------- #

def parse_runtime_config(variant_dir: Path) -> tuple[list[dict], dict, list[str]]:
    """Return (rules_enabled, output, errors).

    rules_enabled is a list of {id, condition}; output is the [output] section as
    {"comparison": str|None, "compare_stdout": bool}. comparison defaults to None
    (distinct from the real "none" value) and compare_stdout to False when absent.
    """
    empty_output = {"comparison": None, "compare_stdout": False}
    cfg_path = variant_dir / "runtime_config.toml"
    if not cfg_path.is_file():
        return [], empty_output, ["missing runtime_config.toml"]
    try:
        with cfg_path.open("rb") as f:
            data = tomllib.load(f)
    except (tomllib.TOMLDecodeError, OSError) as e:
        return [], empty_output, [f"runtime_config.toml parse error: {e}"]

    output_raw = data.get("output", {})
    output = {
        "comparison": output_raw.get("comparison"),
        "compare_stdout": bool(output_raw.get("compare_stdout", False)),
    }

    rules_raw = data.get("divergence", {}).get("rules", [])
    if not rules_raw:
        return [], output, ["no divergence rules in runtime_config.toml"]
    rules: list[dict] = []
    for r in rules_raw:
        rules.append(
            {
                "id": r.get("id", ""),
                "condition": r.get("condition", ""),
            }
        )
    return rules, output, []


def find_findings_dir(run_dir: Path) -> tuple[Path | None, list[str]]:
    candidates = sorted(
        [p for p in run_dir.iterdir() if p.is_dir() and p.name.startswith("libafl-findings")]
    )
    if not candidates:
        return None, ["no libafl-findings* directory"]
    errors: list[str] = []
    if len(candidates) > 1:
        errors.append(
            "multiple libafl-findings* directories: "
            + ", ".join(p.name for p in candidates)
            + f" (using {candidates[0].name})"
        )
    return candidates[0], errors


def count_divergences(
    findings_dir: Path,
    rule_ids: list[str],
) -> tuple[dict[str, int], dict[str, int], list[str]]:
    """Count unique stems in crashes/<rule_id>/ for each rule.

    Returns (divergences, unmapped, errors).
    """
    divergences: dict[str, int] = {rid: 0 for rid in rule_ids}
    unmapped: dict[str, int] = {}
    errors: list[str] = []

    crashes_root = findings_dir / "crashes"
    if not crashes_root.is_dir():
        return divergences, unmapped, errors

    existing_subdirs = {p.name: p for p in crashes_root.iterdir() if p.is_dir()}

    for rid in rule_ids:
        sub = existing_subdirs.get(rid)
        if sub is None:
            continue
        stems = {p.stem for p in sub.iterdir() if not p.name.startswith(".")}
        divergences[rid] = len(stems)

    for name, sub in existing_subdirs.items():
        if name in divergences:
            continue
        stems = {p.stem for p in sub.iterdir() if not p.name.startswith(".")}
        if stems:
            unmapped[name] = len(stems)
            errors.append(f"unmapped crashes subdir: {name} ({len(stems)} findings)")

    return divergences, unmapped, errors


def parse_fuzz_log(
    log_path: Path,
) -> tuple[str, int | None, int | None, list[str]]:
    """Return (run_status, run_duration_seconds, final_corpus_size, errors)."""
    if not log_path.is_file():
        return "unknown", None, None, ["missing fuzz.log"]

    duration: int | None = None
    corpus: int | None = None
    last_non_empty: str = ""

    try:
        with log_path.open("r", errors="replace") as f:
            for line in f:
                stripped = line.rstrip("\n")
                if stripped.strip():
                    last_non_empty = stripped
                m_t = RUN_TIME_RE.search(stripped)
                if m_t:
                    h, mn, s = (int(x) for x in m_t.groups())
                    duration = h * 3600 + mn * 60 + s
                m_c = CORPUS_RE.search(stripped)
                if m_c:
                    corpus = int(m_c.group(1))
    except OSError as e:
        return "unknown", None, None, [f"fuzz.log read error: {e}"]

    status = "completed" if COMPLETION_MARKER in last_non_empty else "incomplete"
    return status, duration, corpus, []


def relativize(path: Path) -> str:
    cwd = Path.cwd()
    try:
        return str(path.resolve().relative_to(cwd.resolve()))
    except ValueError:
        return str(path.resolve())


def build_record(
    project: str,
    cve: str,
    variant_name: str,
    config_variant_dir: Path,
    run_dir: Path,
    logger: Logger,
) -> dict:
    errors: list[str] = []

    rules, output, cfg_errs = parse_runtime_config(config_variant_dir)
    errors.extend(cfg_errs)
    rule_ids = [r["id"] for r in rules if r["id"]]

    findings_dir, find_errs = find_findings_dir(run_dir)
    errors.extend(find_errs)

    if findings_dir is not None:
        divergences, unmapped, div_errs = count_divergences(findings_dir, rule_ids)
        errors.extend(div_errs)
        findings_dir_name = findings_dir.name
    else:
        divergences = {rid: 0 for rid in rule_ids}
        unmapped = {}
        findings_dir_name = None

    status, duration, corpus, log_errs = parse_fuzz_log(run_dir / "fuzz.log")
    errors.extend(log_errs)

    for err in errors:
        logger.warn(f"{project}/{cve}/{variant_name}/{run_dir.name}: {err}")

    return {
        "project": project,
        "cve": cve,
        "variant": variant_name,
        "run": run_dir.name,
        "run_path": relativize(run_dir),
        "findings_dir_name": findings_dir_name,
        "run_status": status,
        "run_duration_seconds": duration,
        "final_corpus_size": corpus,
        "rules_enabled": rule_ids,
        "compare_stdout": output["compare_stdout"],
        "comparison": output["comparison"],
        "divergences": divergences,
        "divergences_unmapped": unmapped,
        "total_divergences": sum(divergences.values()),
        "errors": errors,
    }


# --------------------------------------------------------------------------- #
# Top-level walk + run selection                                              #
# --------------------------------------------------------------------------- #

def discover_records(
    results_root: Path,
    configs_root: Path,
    include_set: set[str],
    exclude_set: set[str],
    exclude_globs: list[str],
    run_selection: str,
    logger: Logger,
) -> list[dict]:
    records: list[dict] = []

    if not results_root.is_dir():
        raise SystemExit(f"[error] --input (results root) does not exist: {results_root}")
    if not configs_root.is_dir():
        raise SystemExit(f"[error] --configs-root does not exist: {configs_root}")

    # Run dirs live under the results root; the matching config TOMLs live at the
    # identical relative path under the configs root.
    project_dirs = sorted(
        p for p in results_root.iterdir() if p.is_dir() and not p.name.startswith((".", "_"))
    )

    for proj_dir in project_dirs:
        cve_dirs = sorted(p for p in proj_dir.iterdir() if p.is_dir())
        for cve_dir in cve_dirs:
            m = CVE_DIR_RE.match(cve_dir.name)
            if not m:
                continue
            cve_id = f"CVE-{m.group('year')}-{m.group('num')}"

            if include_set and cve_id not in include_set:
                continue
            if cve_id in exclude_set:
                continue

            variant_dirs = sorted(p for p in cve_dir.iterdir() if p.is_dir())
            for variant_dir in variant_dirs:
                runs = find_run_dirs_for_variant(variant_dir)
                if not runs:
                    continue

                config_variant_dir = (
                    configs_root / proj_dir.name / cve_dir.name / variant_dir.name
                )

                kept: list[Path] = []
                for run_dir in runs:
                    try:
                        rel = str(run_dir.resolve().relative_to(results_root.resolve()))
                    except ValueError:
                        rel = str(run_dir)
                    if path_matches_any(rel, exclude_globs):
                        continue
                    kept.append(run_dir)

                if not kept:
                    continue

                kept.sort(key=lambda p: (extract_date_prefix(p.name) or "", p.name))

                if run_selection == "latest":
                    selected = [kept[-1]]
                elif run_selection == "first":
                    selected = [kept[0]]
                else:
                    selected = kept

                for run_dir in selected:
                    records.append(
                        build_record(
                            proj_dir.name, cve_id, variant_dir.name,
                            config_variant_dir, run_dir, logger,
                        )
                    )

    records.sort(key=lambda r: (r["project"], r["cve"], r["variant"], r["run"]))
    return records


# --------------------------------------------------------------------------- #
# Output                                                                      #
# --------------------------------------------------------------------------- #

def build_top_level(
    results_root: Path,
    configs_root: Path,
    include_set: set[str],
    exclude_set: set[str],
    exclude_globs: list[str],
    run_selection: str,
    records: list[dict],
) -> dict:
    return {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "results_root": relativize(results_root),
        "configs_root": relativize(configs_root),
        "filters": {
            "include_cves": sorted(include_set) if include_set else None,
            "exclude_cves": sorted(exclude_set),
            "exclude_paths": list(exclude_globs),
            "run_selection": run_selection,
        },
        "summary": {
            "total_records": len(records),
            "total_cves": len({r["cve"] for r in records}),
            "total_projects": len({r["project"] for r in records}),
            "records_with_findings": sum(1 for r in records if r["total_divergences"] > 0),
            "records_with_errors": sum(1 for r in records if r["errors"]),
        },
        "records": records,
    }


def resolve_output_path(arg: Path | None) -> Path:
    if arg is not None:
        return arg
    today = dt.date.today().isoformat()
    return DEFAULT_OUTPUT_DIR / f"summary_{today}.json"


def write_output(payload: dict, out_path: Path, pretty: bool) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    indent = 4 if pretty else None
    with out_path.open("w") as f:
        json.dump(payload, f, indent=indent, sort_keys=False)
        f.write("\n")


# --------------------------------------------------------------------------- #
# main                                                                        #
# --------------------------------------------------------------------------- #

def main(argv: list[str] | None = None) -> int:
    args = parse_cli_args(argv)
    logger = Logger(quiet=args.quiet)

    include_set = expand_cve_specs(args.include_cves, logger)
    exclude_set = expand_cve_specs(args.exclude_cves, logger)

    exclude_globs = list(DEFAULT_EXCLUDE_PATHS) + list(args.exclude_path)

    records = discover_records(
        results_root=args.input,
        configs_root=args.configs_root,
        include_set=include_set,
        exclude_set=exclude_set,
        exclude_globs=exclude_globs,
        run_selection=args.run_selection,
        logger=logger,
    )

    payload = build_top_level(
        results_root=args.input,
        configs_root=args.configs_root,
        include_set=include_set,
        exclude_set=exclude_set,
        exclude_globs=exclude_globs,
        run_selection=args.run_selection,
        records=records,
    )

    out_path = resolve_output_path(args.output)
    try:
        write_output(payload, out_path, args.pretty)
    except OSError as e:
        print(f"[error] failed to write {out_path}: {e}", file=sys.stderr)
        return 1

    print(
        f"Wrote {len(records)} records "
        f"({payload['summary']['total_cves']} CVEs, "
        f"{payload['summary']['total_projects']} projects) "
        f"→ {relativize(out_path)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
