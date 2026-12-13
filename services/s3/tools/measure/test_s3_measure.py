#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Offline tests of s3_measure.py's arithmetic: sizes, percentiles, the
summary and the table row. The load itself needs an endpoint
(measure_layouts.sh)."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import s3_measure as m  # noqa: E402


class Arithmetic(unittest.TestCase):
    def test_sizes(self):
        self.assertEqual(m.parse_size("4K"), 4096)
        self.assertEqual(m.parse_size("64MiB"), 64 << 20)
        self.assertEqual(m.parse_size("1m"), 1 << 20)
        self.assertEqual(m.parse_size("100"), 100)
        self.assertEqual(m.size_label(4096), "4 KiB")
        self.assertEqual(m.size_label(64 << 20), "64 MiB")
        self.assertEqual(m.size_label(1000), "1000 B")

    def test_nearest_rank_percentiles(self):
        values = list(range(1, 101))
        self.assertEqual(m.percentile(values, 50), 50)
        self.assertEqual(m.percentile(values, 99), 99)
        self.assertEqual(m.percentile([7], 99), 7)
        self.assertIsNone(m.percentile([], 50))

    def test_summary_and_row(self):
        s = m.summarise([0.010, 0.020, 0.030, 0.040], 1, 1 << 20, 2.0)
        self.assertEqual(s["requests"], 4)
        self.assertEqual(s["errors"], 1)
        self.assertEqual(s["per_second"], 2.0)
        self.assertEqual(s["mib_per_second"], 2.0)
        self.assertEqual((s["p50_ms"], s["p90_ms"], s["p99_ms"]), (20.0, 40.0, 40.0))
        row = m.markdown("split", [{"size": 1 << 20, "put": s, "get": s}])
        self.assertEqual(row, "| split | 1 MiB | 2.0 / 2.0 | 20.0 / 40.0 / 40.0 | "
                              "2.0 / 2.0 | 20.0 / 40.0 / 40.0 | 2 |")
        self.assertEqual(m.HEADER.count("|"), row.count("|") * 2)


if __name__ == "__main__":
    unittest.main()
