#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Fixture tests for scripts/merge-coverage-profiles.py.

Each case writes .profraw files and a ctest log into a temporary directory
and runs the script with a stand-in llvm-profdata, which behaves like the
real one under --failure-mode=all: it warns about every input whose content
is "corrupt", writes the output, and fails only when it read nothing.

Run: python3 scripts/tests/test_merge_coverage_profiles.py
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / "merge-coverage-profiles.py"

FAKE_PROFDATA = textwrap.dedent(
    """\
    #!/usr/bin/env python3
    import sys
    args = sys.argv[1:]
    assert args[:3] == ["merge", "-sparse", "--failure-mode=all"], args
    inputs = [l for l in open(args[3].split("=", 1)[1]).read().splitlines() if l]
    out = args[args.index("-o") + 1]
    good = 0
    for i in inputs:
        if open(i).read() == "corrupt":
            print(f"warning: {i}: invalid instrumentation profile data "
                  "(file header is corrupt)", file=sys.stderr)
        else:
            good += 1
    if good == 0:
        print("error: no profile can be merged", file=sys.stderr)
        sys.exit(1)
    open(out, "w").write("merged")
    """
)

CRASHED_THEN_PASSED = (
    " 929/1169 Test  #960: dynamodb_migration_paths_test ........***Exception: SegFault 18.89 sec\n"
    "          Test  #960: dynamodb_migration_paths_test ........   Passed  162.83 sec\n"
    " 930/1169 Test  #961: other_test ...........................   Passed    1.00 sec\n"
)
FAILED_THEN_PASSED = (
    " 929/1169 Test  #960: dynamodb_migration_paths_test ........***Failed   18.89 sec\n"
    "          Test  #960: dynamodb_migration_paths_test ........   Passed  162.83 sec\n"
)
ALL_PASSED = " 930/1169 Test  #961: other_test ...........................   Passed    1.00 sec\n"


class MergeCoverageProfilesTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.fake = self.root / "llvm-profdata"
        self.fake.write_text(FAKE_PROFDATA)
        self.fake.chmod(0o755)
        self.profiles = self.root / "build" / "profiles"
        self.profiles.mkdir(parents=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def run_merge(self, log: str) -> subprocess.CompletedProcess[str]:
        (self.root / "ctest.log").write_text(log)
        return subprocess.run(
            [
                sys.executable, str(SCRIPT), str(self.root / "build"),
                "--ctest-log", str(self.root / "ctest.log"),
                "--output", str(self.root / "build" / "merged.profdata"),
                "--profdata", str(self.fake),
            ],
            capture_output=True, text=True, check=False,
        )

    def profile(self, name: str, content: str = "counters") -> None:
        (self.profiles / f"{name}.profraw").write_text(content)

    def test_clean_profiles_merge(self) -> None:
        self.profile("a")
        self.profile("b")
        r = self.run_merge(ALL_PASSED)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("merged 2 of 2 profiles", r.stdout)
        self.assertNotIn("::warning", r.stdout)

    def test_a_profile_corrupted_by_a_crash_is_left_out_with_a_warning(self) -> None:
        self.profile("a")
        self.profile("b", "corrupt")
        r = self.run_merge(CRASHED_THEN_PASSED)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("merged 1 of 2 profiles", r.stdout)
        self.assertIn("::warning title=Coverage profile lost to a crash::", r.stdout)
        self.assertIn("b.profraw", r.stdout)
        self.assertIn("dynamodb_migration_paths_test", r.stdout)
        self.assertTrue((self.root / "build" / "merged.profdata").exists())

    def test_a_corrupt_profile_no_crash_explains_fails(self) -> None:
        self.profile("a")
        self.profile("b", "corrupt")
        r = self.run_merge(ALL_PASSED)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("::error title=Unreadable coverage profile::", r.stdout)

    def test_a_plain_failure_does_not_explain_a_corrupt_profile(self) -> None:
        # A test that exits non-zero writes its profile normally.
        self.profile("a")
        self.profile("b", "corrupt")
        r = self.run_merge(FAILED_THEN_PASSED)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)

    def test_more_corrupt_profiles_than_crashes_fails(self) -> None:
        self.profile("a")
        self.profile("b", "corrupt")
        self.profile("c", "corrupt")
        r = self.run_merge(CRASHED_THEN_PASSED)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("2 profile(s) unreadable but only 1 test(s)", r.stdout)

    def test_nothing_readable_fails(self) -> None:
        self.profile("b", "corrupt")
        r = self.run_merge(CRASHED_THEN_PASSED)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("llvm-profdata merge failed", r.stdout)

    def test_no_profiles_fails(self) -> None:
        r = self.run_merge(ALL_PASSED)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("no .profraw files", r.stdout)


if __name__ == "__main__":
    unittest.main()
