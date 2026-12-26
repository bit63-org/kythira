#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
"""Predict the PCR 11 value a UKI leaves in the TPM's SHA-256 bank.

systemd's EFI stub (systemd-stub(7)) measures the UKI's own sections into
PCR 11 before it starts the kernel: for each section it knows, in its
fixed order, it extends the PCR with the SHA-256 of the section's name
(with its terminating NUL) and then with the SHA-256 of the section's
contents (VirtualSize bytes). .pcrsig is not measured, since it holds
signatures of this very value. hull runs no systemd, so nothing extends
PCR 11 after the stub, and the value hull-init prints at boot
(measured_boot.hpp) must equal this prediction (hull task 10).

Works on any UKI the stub boots, so the kythira metal module's discovery
and wipe images can use it too. Prints the value in lower-case hex.

Kythira's copy, kept byte-compatible with antikythera's hull/pcr11.py
(same author, same licence) so the two repositories' images are built
the same way; services/metal/images/uki/build.sh runs it.

Usage: pcr11.py UKI.efi
"""

import hashlib
import struct
import sys

# systemd-stub's measurement order (src/fundamental/uki.h, v255).
MEASURED = [".linux", ".osrel", ".cmdline", ".initrd", ".splash", ".dtb",
            ".uname", ".sbat", ".pcrpkey"]


def sections(data):
    """Map section name to its contents (VirtualSize bytes)."""
    if data[:2] != b"MZ":
        raise ValueError("not a PE image (no MZ header)")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("not a PE image (no PE signature)")
    count, = struct.unpack_from("<H", data, pe + 6)
    opt_size, = struct.unpack_from("<H", data, pe + 20)
    table = pe + 24 + opt_size
    out = {}
    for i in range(count):
        off = table + 40 * i
        raw_name = data[off:off + 8].rstrip(b"\0").decode("ascii", "replace")
        vsize, _vaddr, rsize, rptr = struct.unpack_from("<IIII", data, off + 8)
        if vsize > rsize:
            # Zero-filled tail: never so for the stub's data sections.
            body = data[rptr:rptr + rsize] + b"\0" * (vsize - rsize)
        else:
            body = data[rptr:rptr + vsize]
        out[raw_name] = body
    return out


def predict(data):
    pcr = b"\0" * 32
    found = sections(data)
    if ".linux" not in found:
        raise ValueError("not a UKI: no .linux section")
    for name in MEASURED:
        if name not in found:
            continue
        for part in (name.encode() + b"\0", found[name]):
            pcr = hashlib.sha256(pcr + hashlib.sha256(part).digest()).digest()
    return pcr.hex()


def main(argv):
    if len(argv) != 2:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    with open(argv[1], "rb") as f:
        data = f.read()
    try:
        print(predict(data))
    except ValueError as e:
        print(f"pcr11: {argv[1]}: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
