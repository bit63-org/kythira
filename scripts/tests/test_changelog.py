#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Fixture tests for scripts/changelog.py.

Each test points the script at a temporary doc/ tree, so the cases
document how an old single-file changelog splits, what renders, and what
the CI check refuses.

Run: python3 scripts/tests/test_changelog.py
"""

from __future__ import annotations

import importlib.util
import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("changelog", HERE.parent / "changelog.py")
changelog = importlib.util.module_from_spec(spec)
spec.loader.exec_module(changelog)

OLD = """# Changelog

Intro text.

### What Changed (December 30, 2026)

- **Second thing.** Detail that wraps
  onto a second line, see [TODO.md](TODO.md).

  A second paragraph of the same entry.

- **First thing.** One line.

### What Changed (July 30, 2026, continued)

- **Continued day.** Merges with the next heading.

### What Changed (July 30, 2026)

- **Same day.** Another.
- **Same day.** Same slug as the one above.

### What Changed (July 11\u201312, 2026)

- plain bullet without a bold lead sentence

---

## Historical Notes

Not an entry.
"""


class ChangelogTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        (root / "doc").mkdir()
        (root / "doc" / "TODO.md").write_text("todo\n")
        self.old = root / "old.md"
        self.old.write_text(OLD)
        self.saved = (changelog.ROOT, changelog.FRAGMENT_DIR, changelog.STUB)
        changelog.ROOT = root
        changelog.FRAGMENT_DIR = root / "doc" / "changelog"
        changelog.STUB = root / "doc" / "CHANGELOG.md"
        changelog.STUB.write_text("# Changelog\n\nA pointer.\n")

    def tearDown(self) -> None:
        changelog.ROOT, changelog.FRAGMENT_DIR, changelog.STUB = self.saved
        self.tmp.cleanup()

    def run_cmd(self, *argv: str) -> tuple[int, str]:
        out = io.StringIO()
        with redirect_stdout(out):
            rc = changelog.main(list(argv))
        return rc, out.getvalue()

    def names(self) -> list[str]:
        return sorted(p.name for p in changelog.FRAGMENT_DIR.iterdir())

    def test_split_names_one_file_per_entry(self) -> None:
        self.run_cmd("split", "--from", str(self.old))
        self.assertEqual(self.names(), [
            "2026-07-12-plain-bullet-without-a-bold-lead-sentence.md",
            "2026-07-30-continued-day.md",
            "2026-07-30-same-day-2.md",
            "2026-07-30-same-day.md",
            "2026-12-30-first-thing.md",
            "2026-12-30-second-thing.md",
        ])

    def test_split_keeps_paragraphs_and_rebases_links(self) -> None:
        self.run_cmd("split", "--from", str(self.old))
        text = (changelog.FRAGMENT_DIR / "2026-12-30-second-thing.md").read_text()
        self.assertIn("[TODO.md](../TODO.md)", text)
        self.assertIn("\n\n  A second paragraph of the same entry.\n", text)
        self.assertTrue(text.endswith("entry.\n"))

    def test_render_round_trips_every_entry(self) -> None:
        self.run_cmd("split", "--from", str(self.old))
        rendered = changelog.render_text(changelog.STUB.parent)
        self.assertEqual(sorted(changelog.parse_old(rendered)),
                         sorted(changelog.parse_old(OLD)))
        self.assertIn("[TODO.md](TODO.md)", rendered)
        days = [l for l in rendered.splitlines() if l.startswith("### ")]
        self.assertEqual(days, [
            "### What Changed (December 30, 2026)",
            "### What Changed (July 30, 2026)",
            "### What Changed (July 12, 2026)",
        ])

    def test_split_again_leaves_existing_alone_and_adds_new(self) -> None:
        self.run_cmd("split", "--from", str(self.old))
        edited = changelog.FRAGMENT_DIR / "2026-12-30-first-thing.md"
        edited.write_text("- **First thing.** Edited on main.\n")
        branch = OLD.replace("### What Changed (December 30, 2026)\n",
                             "### What Changed (December 31, 2026)\n\n"
                             "- **Branch entry.** New.\n\n"
                             "### What Changed (December 30, 2026)\n")
        self.old.write_text(branch)
        _, out = self.run_cmd("split", "--from", str(self.old))
        self.assertIn("1 written, 5 already present, 1 differ", out)
        self.assertIn("2026-12-31-branch-entry.md", self.names())
        self.assertIn("Edited on main", edited.read_text())

    def test_check_passes_a_clean_tree(self) -> None:
        self.run_cmd("split", "--from", str(self.old))
        rc, out = self.run_cmd("check")
        self.assertEqual(rc, 0, out)

    def test_check_refuses_bad_fragments(self) -> None:
        d = changelog.FRAGMENT_DIR
        d.mkdir()
        cases = {
            "2026-12-30-Bad_Name.md": "- **x.** y\n",
            "2026-02-30-no-such-day.md": "- **x2.** y\n",
            "2026-12-30-prose.md": "Prose first.\n- **x3.** y\n",
            "2026-12-30-heading.md": "- **x4.** y\n# Heading\n",
            "2026-12-30-link.md": "- **x5.** see [a](../missing.md)\n",
            "2026-12-30-empty.md": "\n",
        }
        for name, body in cases.items():
            (d / name).write_text(body)
        rc, out = self.run_cmd("check")
        self.assertEqual(rc, 1)
        for needle in ("Bad_Name", "not a real date", "only `- ` bullets",
                       "has a heading", "does not resolve", "empty"):
            self.assertIn(needle, out)

    def test_check_refuses_entries_in_the_pointer_file(self) -> None:
        changelog.STUB.write_text(OLD)
        rc, out = self.run_cmd("check")
        self.assertEqual(rc, 1)
        self.assertIn("doc/CHANGELOG.md: holds changelog entries", out)

    def test_new_creates_a_placeholder_that_checks(self) -> None:
        rc, out = self.run_cmd("new", "--date", "2026-12-31", "Make `foo` faster.")
        self.assertEqual(rc, 0)
        self.assertEqual(out.strip(), "doc/changelog/2026-12-31-make-foo-faster.md")
        self.assertEqual(self.run_cmd("check")[0], 0)


if __name__ == "__main__":
    unittest.main()
