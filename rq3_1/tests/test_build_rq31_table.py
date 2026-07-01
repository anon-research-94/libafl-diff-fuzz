import sys
import unittest
from pathlib import Path

RQ31 = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RQ31))

import build_rq31_table as rq31


class NormalizedMetricsTests(unittest.TestCase):
    def test_is_counted_change_line_rejects_blank_and_comments(self):
        skipped_lines = ("", "   ", "// note", " /* block", " * block body")
        for line in skipped_lines:
            with self.subTest(line=line):
                self.assertFalse(rq31._is_counted_change_line(line))

        self.assertTrue(rq31._is_counted_change_line("return value;"))

    def test_normalized_metrics_ignores_comments_and_whitespace_only_changes(self):
        patch_text = (
            "diff --git a/foo.c b/foo.c\n"
            "--- a/foo.c\n"
            "+++ b/foo.c\n"
            "@@ -1,2 +1,3 @@\n"
            " int main(void) {\n"
            "+// explain why\n"
            " }\n"
            "diff --git a/bar.c b/bar.c\n"
            "--- a/bar.c\n"
            "+++ b/bar.c\n"
            "@@ -1,2 +1,2 @@\n"
            " int value(void) {\n"
            "-    return 1;\n"
            "+    return 1;   \n"
        )

        self.assertEqual(rq31.normalized_metrics(patch_text), (0, 0, 0, 0))

    def test_normalized_metrics_counts_semantic_changes_only(self):
        patch_text = (
            "diff --git a/foo.c b/foo.c\n"
            "--- a/foo.c\n"
            "+++ b/foo.c\n"
            "@@ -1,3 +1,4 @@\n"
            " int value(void) {\n"
            "-    return 1;\n"
            "+// explain why\n"
            "+    return 2;\n"
            " }\n"
        )

        self.assertEqual(rq31.normalized_metrics(patch_text), (1, 1, 1, 1))


if __name__ == "__main__":
    unittest.main()
