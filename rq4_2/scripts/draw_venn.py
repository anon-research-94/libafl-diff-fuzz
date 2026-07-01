#!/usr/bin/env python3
"""Draw the 3-set Venn (paper Figure 5 extension) from a run's venn_counts.json.

A = DiffFuzzer divergence, B = Existing regression, C = Agent-generated tests.
Prefers matplotlib-venn (proportional, paper-style); falls back to plain matplotlib
circles if it is not installed, so this runs anywhere with just matplotlib.

Usage:
    uv run python rq4_2/scripts/draw_venn.py <run_dir> [out_basename]
e.g. rq4_2/scripts/draw_venn.py rq4_2/agent_generated_tests_runs/ag_func_gpt52_<stamp>
Writes <out>.pdf and <out>.png under <run_dir>/analysis/.
"""
import json
import sys
from pathlib import Path

LABELS = ("DiffFuzzer divergence", "Existing regression", "Agent-generated tests")
COLORS = ("#fc8d62", "#4c72b0", "#55a868")


def regions(c):
    # venn3 subset order: (A, B, AB, C, AC, BC, ABC)
    return (
        c["fuzz_only"], c["regression_only"], c["fuzz_and_regression_only"],
        c["agent_generated_only"], c["fuzz_and_agent_generated_only"],
        c["regression_and_agent_generated_only"], c["all_three"],
    )


def title(c):
    return (f"Patch-divergence detection across {c['n_patch_evaluations']} patch evaluations "
            f"(agent set scored over {c.get('agent_evaluable_total', '?')} evaluable)")


def draw_proportional(c, ax):
    from matplotlib_venn import venn3, venn3_circles
    s = regions(c)
    venn3(subsets=s, set_labels=LABELS, set_colors=COLORS, alpha=0.45, ax=ax)
    venn3_circles(subsets=s, linewidth=1.2, ax=ax)


def draw_fallback(c, ax):
    # Fixed-layout 3-circle Venn (no matplotlib-venn dependency).
    from matplotlib.patches import Circle
    centers = {"A": (3.8, 3.9), "B": (6.0, 3.9), "C": (4.9, 2.5)}
    for (cx, cy), col, lab, (lx, ly) in zip(
        centers.values(), COLORS, LABELS, [(2.3, 6.2), (6.1, 6.2), (3.4, 0.3)]
    ):
        ax.add_patch(Circle((cx, cy), 2.3, facecolor=col, alpha=0.42, edgecolor=col, lw=2))
        ax.text(lx, ly, lab, fontsize=13, fontweight="bold")
    pos = {  # region -> (x, y)
        "fuzz_only": (2.5, 4.05), "regression_only": (7.2, 4.05), "agent_generated_only": (4.9, 1.6),
        "fuzz_and_regression_only": (4.9, 4.55), "fuzz_and_agent_generated_only": (3.7, 2.85),
        "regression_and_agent_generated_only": (6.1, 2.85), "all_three": (4.9, 3.3),
    }
    for key, (x, y) in pos.items():
        ax.text(x, y, str(c[key]), ha="center", va="center", fontsize=15, fontweight="bold")
    ax.set_xlim(0, 9.2); ax.set_ylim(0, 6.6); ax.set_aspect("equal"); ax.axis("off")


def main() -> int:
    run_dir = Path(sys.argv[1])
    counts = json.loads((run_dir / "analysis" / "venn_counts.json").read_text())
    base = sys.argv[2] if len(sys.argv) > 2 else "figure5_3set_venn"
    out = run_dir / "analysis" / base

    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig, ax = plt.subplots(figsize=(7.5, 7))
    # An empty set (e.g. C=0) collapses to a zero-area blob under matplotlib-venn and
    # visually disappears. Use the fixed 3-circle layout so it stays a labeled "0" circle —
    # which is itself the finding ("agent tests caught nothing").
    degenerate = min(counts["fuzz_total"], counts["regression_total"], counts["agent_generated_total"]) == 0
    if degenerate:
        draw_fallback(counts, ax)
        mode = "fixed layout (a set is empty — kept as a labeled circle)"
    else:
        try:
            draw_proportional(counts, ax)
            mode = "matplotlib-venn (proportional)"
        except ImportError:
            draw_fallback(counts, ax)
            mode = "fallback circles (install matplotlib-venn for proportional)"
    ax.set_title(title(counts), fontsize=10)
    fig.savefig(out.with_suffix(".pdf"), bbox_inches="tight")
    fig.savefig(out.with_suffix(".png"), dpi=200, bbox_inches="tight")
    print(f"wrote {out}.pdf and {out}.png  [{mode}]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
