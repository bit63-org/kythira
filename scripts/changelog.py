#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Keep Kythira's changelog as one file per entry, and render it whole.

Every change used to add its entry to the top of doc/CHANGELOG.md, so any
two open pull requests conflicted there, and a kythira PR that conflicts
gets no CI at all and sits until someone notices. Each entry now lives in
its own file under doc/changelog/, named

    doc/changelog/YYYY-MM-DD-short-slug.md

where the date is the day the change was written (the date its heading
used to carry) and the slug is any lowercase-and-hyphens name unique for
that day. The file holds the entry exactly as it reads in the changelog:
one Markdown bullet, `- **Lead sentence.** Detail...`, wrapped at 72
columns. A file may hold more than one bullet. Relative links are written
from the fragment's own directory, so they work when the file is viewed
on its own; `render` rewrites them for wherever the rendered file goes.

Subcommands:

  new TITLE            create today's fragment for TITLE and print its path
  render [-o PATH]     print the whole changelog, newest day first
                       (to PATH instead, with links rewritten for it)
  check                fail on a misnamed or malformed fragment, a broken
                       relative link, or entries added to doc/CHANGELOG.md
  split [--from FILE | --rev REV] [--overwrite]
                       turn an old single-file doc/CHANGELOG.md into
                       fragments. Run on a branch that still edits the old
                       file: `split --rev <its old head>` after the rebase
                       writes that branch's own entries as fragments, and
                       leaves the ones main already has alone.

Within one day, entries render in file-name order.
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FRAGMENT_DIR = ROOT / "doc" / "changelog"
STUB = ROOT / "doc" / "CHANGELOG.md"
OLD_PATH = "doc/CHANGELOG.md"

NAME_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})-([a-z0-9]+(?:-[a-z0-9]+)*)\.md$")
OLD_HEADING_RE = re.compile(
    r"^### What Changed \(([A-Z][a-z]+) (\d{1,2})(?:\s*[\u2013-]\s*(\d{1,2}))?, (\d{4})"
    r"(?:,[^)]*)?\)\s*$"
)
# A Markdown inline link or image target: ](target) or ](target "title").
LINK_RE = re.compile(r"\]\(([^)\s]+)((?:\s+\"[^\"]*\")?)\)")

HEADER = """# Changelog

Chronological log of notable changes to Kythira, newest first. For the
current list of outstanding work, see [TODO.md](TODO.md).

This file is rendered by `scripts/changelog.py render` from the one-entry
files in [doc/changelog/](changelog/); add an entry there, not here.
"""

FOOTER = """---

## Historical Notes

Full task-by-task implementation history is preserved in the spec files under
`.kiro/specs/`. Per-component status details are in `doc/RAFT_IMPLEMENTATION_STATUS.md`,
`doc/RAFT_TESTS_FINAL_STATUS.md`, and `doc/PERFORMANCE_VALIDATION.md`.
"""

MONTHS = {m: i for i, m in enumerate(
    ["January", "February", "March", "April", "May", "June", "July",
     "August", "September", "October", "November", "December"], 1)}


def fail(msg: str) -> None:
    print(f"changelog.py: {msg}", file=sys.stderr)
    sys.exit(2)


def is_relative_target(target: str) -> bool:
    return not (target.startswith(("#", "/", "mailto:"))
                or re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", target))


def rebase_links(text: str, from_dir: Path, to_dir: Path) -> str:
    """Rewrite relative link targets written from from_dir to read from to_dir."""
    def fix(m: re.Match) -> str:
        target, title = m.group(1), m.group(2)
        if not is_relative_target(target):
            return m.group(0)
        path, frag = (target.split("#", 1) + [""])[:2]
        if not path:
            return m.group(0)
        resolved = os.path.normpath(from_dir / path)
        new = Path(os.path.relpath(resolved, to_dir)).as_posix()
        if frag:
            new += "#" + frag
        return f"]({new}{title})"
    return LINK_RE.sub(fix, text)


def split_bullets(text: str) -> list[str]:
    """Split Markdown text into its top-level `- ` bullets, trimmed."""
    entries: list[list[str]] = []
    for line in text.splitlines():
        if line.startswith("- "):
            entries.append([line])
        elif entries:
            entries[-1].append(line)
        elif line.strip():
            raise ValueError(f"text before the first bullet: {line!r}")
    return ["\n".join(e).rstrip() for e in entries]


def slugify(entry: str, limit: int = 60) -> str:
    m = re.match(r"- \*\*(.+?)\*\*", entry, re.S)
    words = m.group(1) if m else " ".join(entry[2:].split()[:10])
    words = re.sub(r"`|\[|\]\([^)]*\)|\]", "", words)
    slug = re.sub(r"[^a-z0-9]+", "-", words.lower()).strip("-")
    if len(slug) > limit:
        cut = slug[:limit + 1].rfind("-")
        slug = slug[:cut if cut > 20 else limit].strip("-")
    return slug or "entry"


def parse_old(text: str) -> list[tuple[dt.date, str]]:
    """Read an old single-file changelog into (day, entry) pairs, in order."""
    out: list[tuple[dt.date, str]] = []
    day: dt.date | None = None
    block: list[str] = []

    def flush() -> None:
        if day is not None and block:
            for entry in split_bullets("\n".join(block)):
                out.append((day, entry))
        block.clear()

    for line in text.splitlines():
        if line.startswith("### "):
            flush()
            m = OLD_HEADING_RE.match(line)
            if not m:
                raise ValueError(f"unrecognised heading: {line!r}")
            month, first, last, year = m.groups()
            if month not in MONTHS:
                raise ValueError(f"unknown month in heading: {line!r}")
            # A range ("July 11–12") files under its last day.
            day = dt.date(int(year), MONTHS[month], int(last or first))
        elif line.rstrip() == "---" or line.startswith(("# ", "## ")):
            flush()
            day = None
        elif day is not None:
            block.append(line)
    flush()
    return out


def fragments() -> list[Path]:
    if not FRAGMENT_DIR.is_dir():
        return []
    return sorted(p for p in FRAGMENT_DIR.iterdir()
                  if p.suffix == ".md" and p.name != "README.md")


def heading(day: dt.date) -> str:
    return f"### What Changed ({day.strftime('%B')} {day.day}, {day.year})"


def render_text(out_dir: Path) -> str:
    by_day: dict[dt.date, list[str]] = defaultdict(list)
    for path in fragments():
        m = NAME_RE.match(path.name)
        if not m:
            fail(f"{path.relative_to(ROOT)}: not named YYYY-MM-DD-slug.md (run check)")
        day = dt.date.fromisoformat(m.group(1))
        text = rebase_links(path.read_text(), FRAGMENT_DIR, out_dir)
        by_day[day].extend(split_bullets(text))
    parts = [HEADER.rstrip()]
    if out_dir != STUB.parent:
        parts[0] = rebase_links(parts[0], STUB.parent, out_dir)
    for day in sorted(by_day, reverse=True):
        parts.append(heading(day))
        parts.extend(by_day[day])
    parts.append(FOOTER.rstrip())
    return "\n\n".join(parts) + "\n"


def cmd_render(args: argparse.Namespace) -> int:
    if args.output:
        out = Path(args.output).resolve()
        if out == STUB:
            fail("doc/CHANGELOG.md is a committed pointer; render somewhere else")
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(render_text(out.parent))
        print(out)
    else:
        sys.stdout.write(render_text(STUB.parent))
    return 0


def cmd_new(args: argparse.Namespace) -> int:
    title = " ".join(args.title).strip().rstrip(".")
    if not title:
        fail("give the entry's lead sentence as the title")
    day = dt.date.fromisoformat(args.date) if args.date else dt.date.today()
    slug = slugify(f"- **{title}**")
    path = FRAGMENT_DIR / f"{day.isoformat()}-{slug}.md"
    if path.exists():
        fail(f"{path.relative_to(ROOT)} already exists")
    FRAGMENT_DIR.mkdir(parents=True, exist_ok=True)
    path.write_text(f"- **{title}.** Say what changed for a user of Kythira,\n"
                    f"  why, and anything they must do, wrapped at 72 columns.\n")
    print(path.relative_to(ROOT))
    return 0


def cmd_check(_: argparse.Namespace) -> int:
    errors: list[str] = []
    seen = set()
    for path in fragments():
        rel = path.relative_to(ROOT)
        m = NAME_RE.match(path.name)
        if not m:
            errors.append(f"{rel}: name must be YYYY-MM-DD-slug.md, slug "
                          f"lowercase letters, digits and single hyphens")
            continue
        try:
            dt.date.fromisoformat(m.group(1))
        except ValueError:
            errors.append(f"{rel}: {m.group(1)} is not a real date")
        text = path.read_text()
        try:
            bullets = split_bullets(text)
        except ValueError as exc:
            errors.append(f"{rel}: {exc}; a fragment is only `- ` bullets")
            continue
        if not bullets:
            errors.append(f"{rel}: empty; it must hold at least one `- ` bullet")
        for line in text.splitlines():
            if line.startswith("#"):
                errors.append(f"{rel}: has a heading; render adds the date heading")
                break
        for bullet in bullets:
            if bullet in seen:
                errors.append(f"{rel}: repeats an entry another fragment already has")
            seen.add(bullet)
        for lm in LINK_RE.finditer(text):
            target = lm.group(1)
            if not is_relative_target(target):
                continue
            path_part = target.split("#", 1)[0]
            if path_part and not (path.parent / path_part).exists():
                errors.append(f"{rel}: relative link {target} does not resolve "
                              f"(write it from doc/changelog/)")
    stub = STUB.read_text() if STUB.exists() else ""
    if any(l.startswith("### ") or l.startswith("- ") for l in stub.splitlines()):
        errors.append("doc/CHANGELOG.md: holds changelog entries. Add each as its "
                      "own file under doc/changelog/; on a rebase of a branch that "
                      "edited the old file, run `scripts/changelog.py split --rev "
                      "<old head>` and take main's doc/CHANGELOG.md")
    for e in errors:
        print(f"::error::{e}" if os.environ.get("GITHUB_ACTIONS") else e)
    print(f"{len(fragments())} fragment(s), {len(errors)} problem(s)")
    return 1 if errors else 0


def cmd_split(args: argparse.Namespace) -> int:
    if args.rev:
        try:
            text = subprocess.run(["git", "-C", str(ROOT), "show", f"{args.rev}:{OLD_PATH}"],
                                  check=True, capture_output=True, text=True).stdout
        except subprocess.CalledProcessError as exc:
            fail(f"git show {args.rev}:{OLD_PATH} failed: {exc.stderr.strip()}")
    else:
        text = Path(args.source).read_text()
    try:
        entries = parse_old(text)
    except ValueError as exc:
        fail(str(exc))
    FRAGMENT_DIR.mkdir(parents=True, exist_ok=True)
    used: dict[str, int] = defaultdict(int)
    created = same = differs = 0
    for day, entry in entries:
        base = f"{day.isoformat()}-{slugify(entry)}"
        used[base] += 1
        name = base if used[base] == 1 else f"{base}-{used[base]}"
        path = FRAGMENT_DIR / f"{name}.md"
        body = rebase_links(entry, STUB.parent, FRAGMENT_DIR) + "\n"
        if path.exists():
            if path.read_text() == body:
                same += 1
                continue
            if not args.overwrite:
                differs += 1
                print(f"differs, left alone: {path.relative_to(ROOT)}")
                continue
        path.write_text(body)
        created += 1
        if args.verbose or args.rev:
            print(f"wrote {path.relative_to(ROOT)}")
    print(f"{len(entries)} entries: {created} written, {same} already present, "
          f"{differs} differ from an existing fragment")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("new", help="create today's fragment")
    p.add_argument("title", nargs="+")
    p.add_argument("--date", help="YYYY-MM-DD instead of today")
    p.set_defaults(fn=cmd_new)
    p = sub.add_parser("render", help="print the whole changelog")
    p.add_argument("-o", "--output")
    p.set_defaults(fn=cmd_render)
    p = sub.add_parser("check", help="lint the fragments")
    p.set_defaults(fn=cmd_check)
    p = sub.add_parser("split", help="turn an old doc/CHANGELOG.md into fragments")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--from", dest="source", default=str(STUB))
    g.add_argument("--rev")
    p.add_argument("--overwrite", action="store_true")
    p.add_argument("-v", "--verbose", action="store_true")
    p.set_defaults(fn=cmd_split)
    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
