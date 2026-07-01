import unittest
import sys
from pathlib import Path

import numpy as np
import pandas as pd

RQ31 = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RQ31))

from rq31_analysis.analysis_a import correlation_rows, with_bh_correction
from rq31_analysis.data import validate
from rq31_analysis.effects import paired_prop_ci


class AnalysisATests(unittest.TestCase):
    def test_correlation_rows_include_pooled_and_per_source_scopes(self):
        df = pd.DataFrame({
            "cve_id": ["bug1", "bug1", "bug2", "bug2"],
            "source": ["developer", "secbench", "developer", "secbench"],
            "files_edited": [1, 2, 3, 4],
            "div_binary": [0, 1, 0, 1],
        })

        rows = correlation_rows(
            df,
            outcomes=["div_binary"],
            metrics=["files_edited"],
            sources=["developer", "secbench"],
        )

        self.assertEqual([row["scope"] for row in rows], ["pooled", "developer", "secbench"])
        self.assertEqual([row["n"] for row in rows], [4, 2, 2])

    def test_with_bh_correction_leaves_nan_p_values_unadjusted(self):
        res = pd.DataFrame({"p_raw": [0.01, np.nan, 0.04]})

        corrected = with_bh_correction(res)

        self.assertFalse(np.isnan(corrected.loc[0, "p_bh"]))
        self.assertTrue(np.isnan(corrected.loc[1, "p_bh"]))
        self.assertFalse(np.isnan(corrected.loc[2, "p_bh"]))


class EffectSizeTests(unittest.TestCase):
    def test_paired_prop_ci_counts_discordant_pairs(self):
        a = np.array([1, 1, 0, 0])
        b = np.array([0, 1, 1, 0])

        diff, lo, hi, disc_b, disc_c = paired_prop_ci(a, b)

        self.assertEqual(diff, 0.0)
        self.assertLess(lo, diff)
        self.assertGreater(hi, diff)
        self.assertEqual(disc_b, 1)
        self.assertEqual(disc_c, 1)


class DataValidationTests(unittest.TestCase):
    def test_validate_rejects_duplicate_bug_source_rows(self):
        rows = []
        for i in range(79):
            bug = f"bug{i}"
            for source in [
                "developer",
                "secbench",
                "agenticrepair_gpt-5-mini",
                "agenticrepair_gpt-5.2",
                "smola_gpt-5-mini",
                "smola_gpt-5.2",
            ]:
                rows.append({"cve_id": bug, "source": source, "div_binary": 0})
        rows[1]["source"] = "developer"

        with self.assertRaisesRegex(AssertionError, "duplicate"):
            validate(pd.DataFrame(rows))


if __name__ == "__main__":
    unittest.main()
