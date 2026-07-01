from __future__ import annotations

import os

import numpy as np

np.random.seed(0)
RNG = np.random.default_rng(0)
N_BOOT = 2000

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TABLE = os.path.join(REPO, "rq3_1", "rq31_table.csv")
OUT = os.path.join(REPO, "rq3_1", "out")

SIZE_METRICS = ["files_edited", "num_hunks", "loc_added", "loc_removed"]
OUTCOMES = ["div_binary", "div_diversity"]
SOURCES = [
    "developer",
    "secbench",
    "agenticrepair_gpt-5-mini",
    "agenticrepair_gpt-5.2",
    "smola_gpt-5-mini",
    "smola_gpt-5.2",
]
SRC = "C(source, Treatment('developer'))"
SIZE_TERMS = ["log_loc_added", "log_loc_removed", "log_churn"]
