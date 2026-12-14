#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Fixture tests for scripts/report-slow-tus.py.

Each test writes a small `.ninja_log` (and, where the case needs one, an
sccache server log and a compile_commands.json) into a temporary directory
and runs the script on it, so the cases document which edges it reports.

Run: python3 scripts/tests/test_report_slow_tus.py
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / "report-slow-tus.py"

NINJA_LOG = "\n".join(
    [
        "# ninja log v6",
        # An earlier build of the same object, superseded by the last record.
        "0\t300000\t1\ttests/CMakeFiles/a.dir/a.cpp.o\th",
        "0\t130000\t1\ttests/CMakeFiles/a.dir/a.cpp.o\th",
        "0\t5000\t1\ttests/CMakeFiles/b.dir/b.cpp.o\th",
        "0\t250000\t1\tcmd/CMakeFiles/c.dir/c.cpp.o\th",
        # Not compiles: an archive and a link are never reported.
        "0\t400000\t1\tlibbig.a\th",
        "0\t400000\t1\tbig_test\th",
        "0\t150000\t1\ttests/CMakeFiles/pch.dir/cmake_pch.hxx.pch\th",
        "",
    ]
)


def run(*extra: str, ninja_log: str | None = NINJA_LOG, files: dict[str, str] | None = None):
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        log = root / ".ninja_log"
        if ninja_log is not None:
            log.write_text(ninja_log)
        for name, text in (files or {}).items():
            (root / name).write_text(text)
        args = [a.replace("@", str(root) + "/") for a in extra]
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), str(log), *args],
            capture_output=True,
            text=True,
            check=False,
        )
        summary = (root / "summary.md").read_text() if (root / "summary.md").exists() else ""
        return proc.returncode, proc.stdout, summary


class ReportSlowTus(unittest.TestCase):
    def test_reports_compiles_over_budget_slowest_first(self):
        code, out, _ = run()
        self.assertEqual(code, 0)
        self.assertIn("3 translation unit(s) over the 120 s budget", out)
        rows = [line for line in out.splitlines() if line.startswith("| ") and "`" in line]
        self.assertEqual(
            [row.split("`")[1] for row in rows],
            [
                "cmd/CMakeFiles/c.dir/c.cpp.o",
                "tests/CMakeFiles/pch.dir/cmake_pch.hxx.pch",
                "tests/CMakeFiles/a.dir/a.cpp.o",
            ],
        )
        self.assertIn("| 130 |", out, "the last record of an object wins")
        self.assertNotIn("b.cpp.o", out)
        self.assertNotIn("libbig.a", out)
        self.assertNotIn("big_test", out)
        self.assertIn("::warning title=Slow translation units::3 translation unit(s)", out)

    def test_budget_is_configurable(self):
        _, out, _ = run("--budget", "200")
        self.assertIn("1 translation unit(s) over the 200 s budget", out)

    def test_sccache_log_keeps_only_misses(self):
        sccache_log = "\n".join(
            [
                "[2026-12-14T00:00:00Z DEBUG sccache::compiler::compiler] [a.cpp.o]: Cache miss in 0.01 s",
                "[2026-12-14T00:00:00Z DEBUG sccache::compiler::compiler] [c.cpp.o]: Cache hit in 0.01 s",
                "",
            ]
        )
        _, out, _ = run("--sccache-log", "@sccache.log", files={"sccache.log": sccache_log})
        self.assertIn("1 translation unit(s)", out)
        self.assertIn("a.cpp.o", out)
        self.assertNotIn("c.cpp.o", out)

    def test_compile_commands_names_sources(self):
        commands = json.dumps(
            [{"file": "/src/cmd/c.cpp", "output": "cmd/CMakeFiles/c.dir/c.cpp.o"}]
        )
        _, out, _ = run("--compile-commands", "@cc.json", files={"cc.json": commands})
        self.assertIn("`/src/cmd/c.cpp`", out)

    def test_summary_file_gets_the_report_but_not_the_annotation(self):
        _, out, summary = run("--summary", "@summary.md")
        self.assertIn("| Seconds | Translation unit |", summary)
        self.assertNotIn("::warning", summary)
        self.assertIn("::warning", out)

    def test_nothing_over_budget_prints_no_table_or_warning(self):
        _, out, _ = run("--budget", "1000")
        self.assertIn("0 translation unit(s)", out)
        self.assertNotIn("| Seconds |", out)
        self.assertNotIn("::warning", out)

    def test_never_fails(self):
        code, out, _ = run(ninja_log=None)
        self.assertEqual(code, 0)
        self.assertIn("No Ninja log", out)
        code, out, _ = run("--sccache-log", "@missing.log")
        self.assertEqual(code, 0)
        self.assertIn("sccache log unreadable", out)
        code, _, _ = run(ninja_log="garbage\n1\t2\n\tx\ty\tz\n")
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
