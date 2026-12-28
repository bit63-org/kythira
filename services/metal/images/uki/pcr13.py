#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
"""Predict the PCR 13 value a helm disk slot's extra files leave in the
TPM's SHA-256 bank (metal-host-lifecycle task 7c-2).

systemd's EFI stub (systemd-stub(7)) passes the `*.raw` files in the
directory beside the UKI (`<uki>.efi.extra.d/`) to the initrd as system
extensions, and before it does it measures each into PCR 13: in strcmp
order of their names, it extends the PCR with the SHA-256 of the file's
contents. On a kvm host that directory holds the helm guest image, the
storage VM and service VM images and their `.akhi.raw` descriptors
(antikythera helm-kvm-guests design, "Boot"), so PCR 13 says which of
them the host booted with. An S3 service VM's quote covers it, and the
image catalog records the value on the host's image (`PutImage`
`Pcr13`, task 7c-1).

Prints the value in lower-case hex, and with --digests each file's
SHA-256 too, in the order they are measured.

Usage: pcr13.py [--digests] FILE...
"""

import hashlib
import os
import sys


def measure(paths):
    """The files in systemd-stub's order and their SHA-256 digests."""
    named = sorted(paths, key=lambda p: os.path.basename(p).encode())
    out = []
    for p in named:
        with open(p, "rb") as f:
            out.append((p, hashlib.sha256(f.read()).digest()))
    return out


def pcr13(digests):
    pcr = bytes(32)
    for d in digests:
        pcr = hashlib.sha256(pcr + d).digest()
    return pcr


def main(argv):
    show = "--digests" in argv
    paths = [a for a in argv if a != "--digests"]
    if not paths:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    for p in paths:
        if not p.endswith(".raw"):
            print(f"pcr13.py: {p}: systemd-stub measures only *.raw files", file=sys.stderr)
            return 2
    measured = measure(paths)
    if show:
        for p, d in measured:
            print(f"{d.hex()}  {os.path.basename(p)}")
    print(pcr13([d for _, d in measured]).hex())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
