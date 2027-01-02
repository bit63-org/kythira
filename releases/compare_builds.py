#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Compares two builds of one release (.kiro/specs/image-release-pipeline/
Requirement 2, task 6): build-images.sh run on two runner pools from the
same inputs must give byte-identical images before anything is signed.

    compare_builds.py A_DIR B_DIR [--diffoscope DIR]

Each directory is build-images.sh's --out. The manifests must agree on
fleet, epoch, profile digest and the list of images; each image's size,
SHA-256 and predicted PCR must match, and so must the file itself
(hashed again here, so a manifest that lies is caught). The toolchain
lines may differ only if the images still match; they are reported.

On a mismatch, with --diffoscope DIR, diffoscope's text report for each
differing file goes to DIR/<name>.txt, the artifact a maintainer reads
to find what does not reproduce. Exit 0 when the builds match, 1 when
they do not, 2 on a usage or input error.
"""

import argparse
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys

SAME_KEYS = ("format", "fleet", "epoch", "profile")
IMAGE_KEYS = ("kind", "service", "file", "size", "sha256", "pcr")


class InputError(Exception):
    pass


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def load(build_dir):
    p = pathlib.Path(build_dir) / "build-manifest.json"
    try:
        m = json.loads(p.read_text())
    except (OSError, ValueError) as e:
        raise InputError(f"{p}: {e}") from e
    if m.get("format") != 1 or not isinstance(m.get("images"), list):
        raise InputError(f"{p}: not a format 1 build manifest")
    names = [i.get("name") for i in m["images"]]
    if len(set(names)) != len(names):
        raise InputError(f"{p}: an image name is listed twice")
    return m


def compare(a_dir, b_dir):
    """(differences, notes, mismatched, ai, bi): differences fail the
    comparison, notes do not. antikythera's build (DIR/ak, its own
    manifest) is compared the same way, its names as ak/<name>."""
    diffs, notes, mismatched, ai, bi = compare_one(a_dir, b_dir)
    has = [(pathlib.Path(d) / "ak" / "build-manifest.json").is_file() for d in (a_dir, b_dir)]
    if has[0] != has[1]:
        diffs.append(f"ak: antikythera's build only in {'A' if has[0] else 'B'}")
    elif has[0]:
        d2, n2, m2, a2, b2 = compare_one(pathlib.Path(a_dir) / "ak", pathlib.Path(b_dir) / "ak")
        diffs += [f"ak/{d}" for d in d2]
        notes += [f"ak/{n}" for n in n2]
        mismatched += [f"ak/{m}" for m in m2]
        for src, dst in ((a2, ai), (b2, bi)):
            for name, i in src.items():
                dst[f"ak/{name}"] = {**i, "file": f"ak/{i['file']}"}
    return diffs, notes, mismatched, ai, bi


def compare_one(a_dir, b_dir):
    a, b = load(a_dir), load(b_dir)
    diffs, notes = [], []
    for k in SAME_KEYS:
        if a.get(k) != b.get(k):
            diffs.append(f"{k}: {a.get(k)!r} != {b.get(k)!r}")
    ai = {i["name"]: i for i in a["images"]}
    bi = {i["name"]: i for i in b["images"]}
    for name in sorted(set(ai) ^ set(bi)):
        diffs.append(f"{name}: only in {'A' if name in ai else 'B'}")
    mismatched = []
    for name in [i["name"] for i in a["images"] if i["name"] in bi]:
        x, y = ai[name], bi[name]
        bad = [k for k in IMAGE_KEYS if x.get(k) != y.get(k)]
        # The files themselves, whatever the manifests say.
        for side, d, i in (("A", a_dir, x), ("B", b_dir, y)):
            f = pathlib.Path(d) / i["file"]
            if not f.is_file():
                raise InputError(f"{side}: {name}: {i['file']} missing")
            if file_sha256(f) != i["sha256"]:
                diffs.append(f"{name}: {side}'s {i['file']} is not its manifest's SHA-256")
        if bad:
            diffs.append(f"{name}: {', '.join(bad)} differ "
                         f"({x.get('sha256', '')[:16]} != {y.get('sha256', '')[:16]})")
            mismatched.append(name)
    if a.get("toolchain") != b.get("toolchain"):
        notes.append(f"toolchain differs: {a.get('toolchain')} != {b.get('toolchain')}")
    return diffs, notes, mismatched, ai, bi


def run_diffoscope(a_dir, b_dir, names, ai, bi, out_dir, tool="diffoscope"):
    out = pathlib.Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    if not shutil.which(tool):
        (out / "README.txt").write_text(f"{tool} was not found; no reports\n")
        return
    for name in names:
        fa = pathlib.Path(a_dir) / ai[name]["file"]
        fb = pathlib.Path(b_dir) / bi[name]["file"]
        report = out / f"{name.replace('/', '-')}.txt"
        subprocess.run([tool, "--text", str(report), "--max-report-size", str(8 << 20),
                        str(fa), str(fb)], check=False, capture_output=True)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("a")
    ap.add_argument("b")
    ap.add_argument("--diffoscope", metavar="DIR",
                    help="write diffoscope's report for each differing image here")
    a = ap.parse_args(argv)
    try:
        diffs, notes, mismatched, ai, bi = compare(a.a, a.b)
    except InputError as e:
        print(f"compare-builds: {e}", file=sys.stderr)
        return 2
    for n in notes:
        print(f"compare-builds: note: {n}", file=sys.stderr)
    if not diffs:
        print(f"compare-builds: {len(ai)} images match")
        return 0
    for d in diffs:
        print(f"compare-builds: {d}", file=sys.stderr)
    if a.diffoscope and mismatched:
        run_diffoscope(a.a, a.b, mismatched, ai, bi, a.diffoscope)
    return 1


if __name__ == "__main__":
    sys.exit(main())
