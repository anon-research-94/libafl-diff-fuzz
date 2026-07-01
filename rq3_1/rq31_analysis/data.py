from __future__ import annotations

import numpy as np
import pandas as pd

from rq31_analysis.constants import SIZE_METRICS, SOURCES, TABLE


def load(table_path: str = TABLE) -> pd.DataFrame:
    df = pd.read_csv(table_path)
    for metric in SIZE_METRICS:
        df[f"log_{metric}"] = np.log1p(df[metric])
    df["log_churn"] = np.log1p(df["loc_added"] + df["loc_removed"])
    return df


def validate(df: pd.DataFrame) -> None:
    assert len(df) == 474, f"expected 474 rows, got {len(df)}"
    assert not df.isna().any().any(), "table has NaNs"
    assert df.groupby(["cve_id", "source"]).size().eq(1).all(), "duplicate (cve, source)"
    assert df.cve_id.nunique() == 79 and set(df.source) == set(SOURCES), "not a 79x6 block"
