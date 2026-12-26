#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
"""Write a reproducible newc cpio archive of a staged directory.

hull's initramfs (hull/build-image.sh, hull task 10) is the host's whole
root filesystem, so it is built without root: every entry is owned by
0:0, carries the same mtime (SOURCE_DATE_EPOCH, default 0) and comes in
sorted order, so the same staged tree always gives the same bytes and the
UKI the same PCR 11. Device nodes, which a staging directory built
without root cannot hold, are named with --node; the kernel needs
/dev/console in the initramfs to give init a console before devtmpfs is
mounted.

Kythira's copy, kept byte-compatible with antikythera's hull/mkcpio.py
(same author, same licence) so the two repositories' images are built
the same way; services/metal/images/uki/build.sh runs it.

Usage: mkcpio.py --root DIR --out FILE [--node PATH:MODE:c|b:MAJOR:MINOR]...
"""

import argparse
import os
import stat
import sys


def header(ino, mode, nlink, mtime, size, devmajor, devminor, name):
    fields = [ino, mode, 0, 0, nlink, mtime, size, 0, 0, devmajor, devminor,
              len(name) + 1, 0]
    return b"070701" + b"".join(b"%08X" % f for f in fields)


def pad(n):
    return b"\0" * ((4 - n % 4) % 4)


def entry(ino, mode, mtime, name, data=b"", nlink=1, dev=(0, 0)):
    name_b = name.encode()
    out = header(ino, mode, nlink, mtime, len(data), dev[0], dev[1], name_b)
    out += name_b + b"\0"
    out += pad(len(out))
    out += data + pad(len(data))
    return out


def parse_node(spec):
    try:
        path, mode, kind, major, minor = spec.split(":")
        kind_bits = {"c": stat.S_IFCHR, "b": stat.S_IFBLK}[kind]
        return path.strip("/"), kind_bits | int(mode, 8), (int(major), int(minor))
    except (ValueError, KeyError) as e:
        raise argparse.ArgumentTypeError(f"bad --node {spec!r}: {e}") from e


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--node", action="append", default=[], type=parse_node)
    args = ap.parse_args(argv)

    mtime = int(os.environ.get("SOURCE_DATE_EPOCH", "0"))
    root = os.path.abspath(args.root)
    paths = []
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames + filenames:
            paths.append(os.path.relpath(os.path.join(dirpath, name), root))
    nodes = {path: (mode, dev) for path, mode, dev in args.node}
    # A node's parent directories, when the staged tree lacks them.
    dirs = set()
    for path in nodes:
        parent = os.path.dirname(path)
        while parent:
            if parent not in paths:
                dirs.add(parent)
            parent = os.path.dirname(parent)

    out = bytearray()
    ino = 1
    for rel in sorted(set(paths) | set(nodes) | dirs):
        if rel in dirs:
            out += entry(ino, stat.S_IFDIR | 0o755, mtime, rel, nlink=2)
        elif rel in nodes:
            mode, dev = nodes[rel]
            out += entry(ino, mode, mtime, rel, dev=dev)
        else:
            full = os.path.join(root, rel)
            st = os.lstat(full)
            perm = stat.S_IMODE(st.st_mode)
            if stat.S_ISDIR(st.st_mode):
                out += entry(ino, stat.S_IFDIR | perm, mtime, rel, nlink=2)
            elif stat.S_ISLNK(st.st_mode):
                out += entry(ino, stat.S_IFLNK | 0o777, mtime, rel,
                             os.readlink(full).encode())
            elif stat.S_ISREG(st.st_mode):
                with open(full, "rb") as f:
                    out += entry(ino, stat.S_IFREG | perm, mtime, rel, f.read())
            else:
                print(f"mkcpio: {rel}: not a file, directory or link", file=sys.stderr)
                return 1
        ino += 1
    out += entry(0, 0, 0, "TRAILER!!!")
    with open(args.out, "wb") as f:
        f.write(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
