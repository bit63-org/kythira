- **Changelog entries are one file each.** Every change added its entry
  to the top of `doc/CHANGELOG.md`, so any two open pull requests
  conflicted there, and a conflicting PR gets no CI until it is rebased;
  one lost half a day this way. Each entry now lives in its own file
  under [doc/changelog/](.), all 410 earlier ones included, and
  `scripts/changelog.py render` prints them as one changelog, newest day
  first. `doc/CHANGELOG.md` is now a pointer, and CI fails a change that
  adds entries to it. A branch that still edits the old file rebases with
  `scripts/changelog.py split --rev <old head>`
  ([how](README.md#a-branch-that-still-edits-the-old-docchangelogmd)).
