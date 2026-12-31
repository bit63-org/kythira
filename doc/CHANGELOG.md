# Changelog

Kythira's changelog is kept as one file per entry in
[doc/changelog/](changelog/), so pull requests that each add an entry no
longer conflict with one another. See
[doc/changelog/README.md](changelog/README.md) for how to add one.

To read the whole changelog as one file, newest day first:

```sh
python3 scripts/changelog.py render -o build/CHANGELOG.md
```

This file is only a pointer. Do not add entries to it: CI's changelog
check fails a change that does.
