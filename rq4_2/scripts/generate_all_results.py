#!/usr/bin/env python3
"""Generate the COMPLETE RQ4.2 3-set Venn result package from a finished run.

Run this once evaluation is done (it is purely mechanical — no API key needed):

    uv run python rq4_2/scripts/generate_all_results.py rq4_2/agent_generated_tests_runs/<run_id>

It orchestrates the existing tools and adds the dropout-corrected analysis the
paper needs. Writes everything under <run_dir>/analysis/:

  venn_counts.json, report.md                      standard Venn over all 402   (analyze)
  figure5_3set_venn.{pdf,png}                       standard figure              (draw_venn)
  venn_counts_evaluable.json                        Venn over the evaluable universe only
  figure5_3set_venn_evaluable.{pdf,png}             dropout-corrected figure (the honest one)
  results_final.json                                every number, both scopes
  RESULTS_FINAL.md                                  consolidated human-readable report

Two scopes are reported on purpose:
  - over 402      : A,B over all 402; non-evaluable rows force C=False (generous to fuzzing,
                    inflated by generation dropout — the attackable number).
  - over evaluable: A,B,C all restricted to rows where the agent produced a valid test that
                    passed on the vulnerable baseline and the patched variant built
                    (the defensible A∖(B∪C)).
"""
from __future__ import annotations

import csv
import json
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
RQ42 = SCRIPTS.parent
EXPERIMENT = SCRIPTS / "run_agent_generated_tests_experiment.py"
SOURCE_ORDER = [
    "dev_patch", "model_patch",
    "agenticrepair_gpt-5-mini", "agenticrepair_gpt-5.2",
    "smola_gpt-5-mini", "smola_gpt-5.2",
]


def truthy(v) -> bool:
    return str(v).strip().lower() in ("true", "1", "yes")


def read_csv(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with path.open() as fh:
        return list(csv.DictReader(fh))


def venn_regions(rows: list[dict]) -> dict:
    """The 7 disjoint regions + totals, computed over whatever row set is passed."""
    A = {r["patch_evaluation_id"] for r in rows if truthy(r["fuzz_divergent"])}
    B = {r["patch_evaluation_id"] for r in rows if truthy(r["regression_failed"])}
    C = {r["patch_evaluation_id"] for r in rows if truthy(r["agent_generated_failure"])}
    U = {r["patch_evaluation_id"] for r in rows}
    only = lambda s, *rest: len(s - set().union(*rest)) if rest else len(s)
    return {
        "n_patch_evaluations": len(U),
        "fuzz_total": len(A),
        "regression_total": len(B),
        "agent_generated_total": len(C),
        "fuzz_only": only(A, B, C),
        "regression_only": only(B, A, C),
        "agent_generated_only": only(C, A, B),
        "fuzz_and_regression_only": len((A & B) - C),
        "fuzz_and_agent_generated_only": len((A & C) - B),
        "regression_and_agent_generated_only": len((B & C) - A),
        "all_three": len(A & B & C),
        "none": len(U - (A | B | C)),
        # headline aliases
        "fuzz_only_not_in_existing_or_agent": only(A, B, C),
        "agent_finds_fuzz_misses": len(C - A),  # C∖A
    }


def run(cmd: list[str]) -> tuple[int, str]:
    p = subprocess.run(cmd, capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr)


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    run_dir = Path(sys.argv[1]).resolve()
    run_id = run_dir.name
    analysis = run_dir / "analysis"
    analysis.mkdir(parents=True, exist_ok=True)

    eval_csv = run_dir / "patch_evaluation_results.csv"
    rows = read_csv(eval_csv)
    if not rows:
        print(f"ERROR: no patch_evaluation_results.csv at {eval_csv}")
        return 1
    if len(rows) < 402:
        print(f"WARNING: only {len(rows)}/402 rows present — eval may be incomplete.")

    # 1) standard analyze (over 402) + standard figure
    captured = {}
    rc, out = run([sys.executable, str(EXPERIMENT), "analyze",
                   "--run-id", run_id, "--output", str(run_dir)])
    captured["analyze"] = out
    rc, out = run([sys.executable, str(SCRIPTS / "draw_venn.py"), str(run_dir)])
    captured["draw_venn"] = out

    # 2) dropout-corrected (evaluable-only) Venn + figure
    evaluable = [r for r in rows if truthy(r["agent_evaluable"])]
    counts_all = venn_regions(rows)
    counts_ev = venn_regions(evaluable)
    counts_ev["agent_evaluable_total"] = len(evaluable)
    counts_all["agent_evaluable_total"] = len(evaluable)
    (analysis / "venn_counts_evaluable.json").write_text(
        json.dumps(counts_ev, indent=2) + "\n", encoding="utf-8")

    try:
        sys.path.insert(0, str(SCRIPTS))
        import draw_venn  # reuse the exact rendering
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        fig, ax = plt.subplots(figsize=(7.5, 7))
        degenerate = min(counts_ev["fuzz_total"], counts_ev["regression_total"],
                         counts_ev["agent_generated_total"]) == 0
        if degenerate:  # keep an empty set as a visible labeled circle
            draw_venn.draw_fallback(counts_ev, ax)
            mode = "fixed layout (empty set kept visible)"
        else:
            try:
                draw_venn.draw_proportional(counts_ev, ax)
                mode = "matplotlib-venn"
            except ImportError:
                draw_venn.draw_fallback(counts_ev, ax)
                mode = "fallback circles"
        ax.set_title(
            f"Patch-divergence detection over {len(evaluable)} agent-evaluable patch evaluations",
            fontsize=10)
        out = analysis / "figure5_3set_venn_evaluable"
        fig.savefig(out.with_suffix(".pdf"), bbox_inches="tight")
        fig.savefig(out.with_suffix(".png"), dpi=200, bbox_inches="tight")
        captured["evaluable_figure"] = f"wrote {out}.pdf/.png [{mode}]"
    except Exception as exc:  # figure is a nicety; never block the numbers
        captured["evaluable_figure"] = f"skipped: {type(exc).__name__}: {exc}"

    # 3) generation success + per-project dropout
    gen = read_csv(run_dir / "generation_status.csv")
    gen_status = Counter(r["status"] for r in gen)
    gen_with_tests = sum(1 for r in gen if truthy(r.get("run_generated_tests_exists")))
    status_counts = Counter(r["status"] for r in rows)
    by_project = defaultdict(lambda: {"rows": 0, "evaluable": 0})
    for r in rows:
        by_project[r["project"]]["rows"] += 1
        if truthy(r["agent_evaluable"]):
            by_project[r["project"]]["evaluable"] += 1

    # per-source (over 402 and over evaluable)
    per_source = {}
    for src in SOURCE_ORDER:
        s_all = [r for r in rows if r["source"] == src]
        s_ev = [r for r in s_all if truthy(r["agent_evaluable"])]
        per_source[src] = {"all": venn_regions(s_all), "evaluable": venn_regions(s_ev)}

    # 4) sanity + audit (capture, non-fatal)
    for name, script in (("sanity_checks", "sanity_checks.py"), ("audit_agent_set", "audit_agent_set.py")):
        rc, out = run([sys.executable, str(SCRIPTS / script), str(run_dir)])
        captured[name] = out

    results = {
        "run_id": run_id,
        "n_rows_evaluated": len(rows),
        "scope_402": counts_all,
        "scope_evaluable": counts_ev,
        "evaluable_total": len(evaluable),
        "evaluable_fraction": round(len(evaluable) / len(rows), 4) if rows else 0,
        "generation": {
            "status": dict(gen_status),
            "with_tests": gen_with_tests,
            "n_cves": len(gen),
        },
        "eval_status": dict(status_counts),
        "by_project": {k: v for k, v in sorted(by_project.items())},
        "per_source": per_source,
    }
    (analysis / "results_final.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

    # 5) consolidated markdown
    a, e = counts_all, counts_ev
    md = []
    md.append(f"# RQ4.2 — 3-set Venn results ({run_id})\n")
    md.append(f"Evaluated **{len(rows)}/402** patch evaluations. "
              f"Agent-evaluable universe: **{len(evaluable)}** "
              f"({100*len(evaluable)//len(rows)}% of evaluated).\n")
    md.append("## Headline\n")
    md.append("| metric | over 402 (generous) | over evaluable (defensible) |")
    md.append("| --- | ---: | ---: |")
    md.append(f"| A — DiffFuzzer divergence | {a['fuzz_total']} | {e['fuzz_total']} |")
    md.append(f"| B — existing regression | {a['regression_total']} | {e['regression_total']} |")
    md.append(f"| C — agent-generated failure | {a['agent_generated_total']} | {e['agent_generated_total']} |")
    md.append(f"| **A∖(B∪C) — fuzz-only** | **{a['fuzz_only']}** | **{e['fuzz_only']}** |")
    md.append(f"| C∖A — agent finds, fuzz misses | {a['agent_finds_fuzz_misses']} | {e['agent_finds_fuzz_misses']} |")
    md.append(f"| A∩B∩C | {a['all_three']} | {e['all_three']} |\n")
    md.append("## Generation (agent test production)\n")
    md.append(f"- CVEs: {len(gen)} | with usable tests: {gen_with_tests} | status: {dict(gen_status)}\n")
    md.append("## Eval status breakdown\n")
    for k, v in status_counts.most_common():
        md.append(f"- {k}: {v}")
    md.append("\n## Evaluable coverage by project\n")
    md.append("| project | evaluable / rows |")
    md.append("| --- | ---: |")
    for proj, v in sorted(by_project.items()):
        md.append(f"| {proj} | {v['evaluable']}/{v['rows']} |")
    md.append("\n## Captured tool output\n")
    for name in ("sanity_checks", "audit_agent_set"):
        md.append(f"### {name}\n```\n{captured.get(name, '').strip()}\n```\n")
    md.append("## Figures\n")
    md.append("- `analysis/figure5_3set_venn.pdf` — over 402 (annotated with evaluable-N)")
    md.append("- `analysis/figure5_3set_venn_evaluable.pdf` — dropout-corrected (the honest figure)\n")
    (analysis / "RESULTS_FINAL.md").write_text("\n".join(md) + "\n", encoding="utf-8")

    # console summary
    print(f"== RESULTS for {run_id} ({len(rows)}/402 evaluated, {len(evaluable)} evaluable) ==")
    print(f"[over 402]       A={a['fuzz_total']} B={a['regression_total']} C={a['agent_generated_total']} "
          f"fuzz_only={a['fuzz_only']} C\\A={a['agent_finds_fuzz_misses']}")
    print(f"[over evaluable] A={e['fuzz_total']} B={e['regression_total']} C={e['agent_generated_total']} "
          f"fuzz_only={e['fuzz_only']} C\\A={e['agent_finds_fuzz_misses']}")
    print(f"wrote: {analysis}/RESULTS_FINAL.md, results_final.json, "
          f"venn_counts_evaluable.json, figure5_3set_venn[_evaluable].pdf")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
