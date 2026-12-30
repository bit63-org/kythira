# Changelog entries

Each file here is one entry (or a few) of Kythira's changelog. A change
that used to add its entry to the top of `doc/CHANGELOG.md` adds a file
here instead, so two pull requests never touch the same lines.

## Adding an entry

```sh
python3 scripts/changelog.py new "Snapshot isolation collects old versions early"
```

creates `doc/changelog/<today>-snapshot-isolation-collects-old-versions-early.md`
with a placeholder to replace. Or write the file by hand:

- Name it `YYYY-MM-DD-slug.md`: the date you write the entry, then any
  name of lowercase letters, digits and hyphens that is unique for that
  day.
- Write one Markdown bullet, as it should read in the changelog, wrapped
  at 72 columns:

  ```markdown
  - **A lead sentence in bold.** What changed for someone using Kythira,
    why, and anything they must do. Name the spec task it closes.
  ```

  Several bullets in one file are fine; headings are not (the date
  heading comes from the file name). Relative links are written from
  this directory, for example `[TODO.md](../TODO.md)`.

To change an entry, edit its file. `python3 scripts/changelog.py check`
runs in CI and fails on a misnamed or malformed file, a relative link that
does not resolve, or an entry added to `doc/CHANGELOG.md`.

## Reading the changelog

```sh
python3 scripts/changelog.py render -o build/CHANGELOG.md
```

writes the whole changelog as one file, newest day first, with the
entries of one day in file-name order.

## A branch that still edits the old doc/CHANGELOG.md

A branch started before December 30, 2026 adds its entry to the old
single file, and conflicts with main there. Rebase it like this:

```sh
old=$(git rev-parse HEAD)
git fetch origin main
git rebase origin/main
# On the doc/CHANGELOG.md conflict, keep main's copy:
#   git checkout origin/main -- doc/CHANGELOG.md && git add doc/CHANGELOG.md
#   git rebase --continue
python3 scripts/changelog.py split --rev "$old"
git add doc/changelog && git commit --amend --no-edit
```

`split --rev` reads the branch's old copy of the file, writes the
branch's own entries as new files here, and leaves the entries main
already has untouched. It names each new file from the entry's bold lead
sentence; rename it if you like.
