#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Compares a conformance run with its expected failures
(.kiro/specs/s3-compatible-storage/ task 21, Requirement 17.2).

usage: check_results.py <results> <expected failures file> <layout>
       check_results.py --write <results> <expected failures file> <layout>

<results> is a JUnit XML file (Ceph s3-tests through pytest) or a mint
log.json (one JSON object per line, `name`, `function`, `status`).

The expected failures file lists one test per line:

    test_name                     # why it fails today
    test_name [split]             # fails in that layout only

Blank lines and lines starting with `#` are ignored. The run passes only
when the tests that failed are exactly the listed ones for this layout:

  - a test that fails but is not listed is a regression;
  - a listed test that passes must come off the list, so the list only
    shrinks (a test that did not run is neither).

--write rewrites the file's entries for this layout from the run, keeping
each surviving line's comment and the other layout's entries.
"""

import json
import re
import sys
import xml.etree.ElementTree as ET


def results_of(path):
    """{test: passed?} for every test that ran (skipped ones left out)."""
    out = {}
    if path.endswith(".xml"):
        for tc in ET.parse(path).iter("testcase"):
            if tc.find("skipped") is not None:
                continue
            failed = tc.find("failure") is not None or tc.find("error") is not None
            name = tc.get("name")
            # A setup error and a call failure of one test: either fails it.
            out[name] = out.get(name, True) and not failed
        return out
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line.startswith("{"):
                continue
            entry = json.loads(line)
            status = entry.get("status")
            if status not in ("PASS", "FAIL"):
                continue  # NA: the suite left it out
            # `suite:function` without the argument list, blanks joined
            # with `_` ("minio-go: testFunctional", "S3Client.putObject
            # versions"), so every name is one word of the list's format.
            # awscli's function is its command line: the endpoint and the
            # random bucket and object names go.
            function = (entry.get("function") or "").split("(")[0]
            function = re.sub(r"\b(https?|s3)://\S+", "", function).strip()
            name = re.sub(r"\s+", "_", f"{entry.get('name', '').strip()}:{function}".rstrip(":"))
            out[name] = out.get(name, True) and status == "PASS"
    return out


LINE = re.compile(r"^(?P<name>\S+)(?:\s+\[(?P<layout>[^\]]+)\])?\s*(?:#\s*(?P<why>.*))?$")


def read_expected(path):
    entries = []
    with open(path) as f:
        for raw in f:
            text = raw.rstrip("\n")
            if not text.strip() or text.lstrip().startswith("#"):
                entries.append((None, None, text))
                continue
            m = LINE.match(text.strip())
            if not m:
                raise SystemExit(f"{path}: cannot read line {text!r}")
            entries.append((m.group("name"), m.group("layout"), text))
    return entries


def applies(layout_tag, layout):
    return layout_tag is None or layout in [t.strip() for t in layout_tag.split(",")]


def main():
    args = sys.argv[1:]
    write = bool(args) and args[0] == "--write"
    if write:
        args = args[1:]
    if len(args) != 3:
        print(__doc__)
        return 2
    results_path, expected_path, layout = args
    results = results_of(results_path)
    entries = read_expected(expected_path)
    expected = {n for n, tag, _ in entries if n is not None and applies(tag, layout)}
    failed = {n for n, ok in results.items() if not ok}
    passed = {n for n, ok in results.items() if ok}
    unexpected = sorted(failed - expected)
    fixed = sorted(expected & passed)

    if write:
        keep = []
        for n, tag, text in entries:
            if n is None or not applies(tag, layout) or n in failed or n not in results:
                keep.append(text)
        listed = {n for n, tag, _ in entries if n is not None and applies(tag, layout)}
        for n in unexpected:
            if n not in listed:
                keep.append(f"{n} [{layout}]  # new")
        with open(expected_path, "w") as f:
            f.write("\n".join(keep).rstrip("\n") + "\n")
        print(f"{expected_path}: {len(unexpected)} added, {len(fixed)} removed")
        return 0

    print(f"{layout}: {len(passed)} passed, {len(failed)} failed "
          f"({len(failed & expected)} expected), {len(expected - set(results))} listed did not run")
    for n in unexpected:
        print(f"UNEXPECTED FAILURE: {n}")
    for n in fixed:
        print(f"NOW PASSES, take it off {expected_path}: {n}")
    return 1 if unexpected or fixed else 0


if __name__ == "__main__":
    sys.exit(main())
