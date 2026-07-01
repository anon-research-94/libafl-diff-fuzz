#!/usr/bin/env python3
"""RQ 3.1 Analyses A-D on rq3_1/rq31_table.csv."""
from __future__ import annotations

import os

from rq31_analysis.analysis_a import analysis_a
from rq31_analysis.analysis_b import analysis_b
from rq31_analysis.analysis_c import analysis_c
from rq31_analysis.analysis_d import analysis_d
from rq31_analysis.constants import OUT, REPO
from rq31_analysis.data import load, validate


def main(out_dir: str = OUT) -> None:
    os.makedirs(out_dir, exist_ok=True)
    df = load()
    validate(df)
    print(f"loaded {len(df)} rows; {df.cve_id.nunique()} bugs x {df.source.nunique()} sources; "
          f"div_binary positives {int(df.div_binary.sum())}/{len(df)}")
    analysis_a(df, out_dir)
    analysis_b(df, out_dir)
    analysis_c(df, out_dir)
    analysis_d(df, out_dir)
    print(f"\nArtifacts written under {os.path.relpath(out_dir, REPO)}/")


if __name__ == "__main__":
    main()
