#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""dbx entries for a revoked db key or revoked images
(.kiro/specs/image-release-pipeline/ Requirement 9.3, task 10).

    dbx_entry.py --owner GUID --cert REVOKED_DB_CERT.pem OUT.esl
    dbx_entry.py --owner GUID --image A.efi [--image B.efi ...] OUT.esl

Images are given as published (Secure Boot signed): the digest is the
one firmware computes for the image it loads, which leaves out the
certificate table.

Writes the EFI_SIGNATURE_LIST (UEFI 2.10, 32.4.1) to append to the
hosts' `dbx`: one EFI_CERT_X509 entry for a db certificate whose key is
withdrawn, which revokes every image it signed, or one EFI_CERT_SHA256
list of Authenticode digests for particular images when the key itself
is still good (a bad image, not a bad key). The bytes are the ones
sbsigntool's sbsiglist writes for the same input.

Applying the list is an authenticated variable update signed with the
hosts' KEK, through the provisioning path that enrolls `db` (Redfish
Secure Boot on BlueField-2 hosts, server-provisioning); the KEK is not
the release pipeline's, so this tool stops at the list.
"""

import argparse
import pathlib
import struct
import sys
import uuid

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import sb_sign  # noqa: E402

EFI_CERT_X509 = uuid.UUID("a5c059a1-94e4-4aa7-87b5-ab155c2bf072")
EFI_CERT_SHA256 = uuid.UUID("c1c41626-504c-4092-aca9-41f936934328")


class DbxError(Exception):
    pass


def signature_list(sig_type, owner, entries):
    """One EFI_SIGNATURE_LIST of same-sized entries."""
    if not entries or len({len(e) for e in entries}) != 1:
        raise DbxError("a signature list holds one or more entries of one size")
    size = 16 + len(entries[0])  # EFI_SIGNATURE_DATA: owner GUID, then the data
    body = b"".join(owner.bytes_le + e for e in entries)
    return sig_type.bytes_le + struct.pack("<III", 28 + len(body), 0, size) + body


def cert_entry(owner, cert_pem):
    return signature_list(EFI_CERT_X509, owner, [sb_sign.pem_to_der(cert_pem)])


def image_hashes(owner, images):
    digests = []
    for data in images:
        try:
            digests.append(sb_sign.Pe(data).authenticode_digest())
        except (sb_sign.SbSignError, ValueError, IndexError, struct.error) as e:
            raise DbxError(f"not a PE image: {e}") from e
    return signature_list(EFI_CERT_SHA256, owner, digests)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--owner", required=True, help="the signature owner GUID")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--cert", help="the revoked db certificate (PEM)")
    g.add_argument("--image", action="append", help="a revoked image (repeatable)")
    ap.add_argument("out")
    a = ap.parse_args(argv)
    try:
        owner = uuid.UUID(a.owner)
        if a.cert:
            esl = cert_entry(owner, pathlib.Path(a.cert).read_bytes())
        else:
            esl = image_hashes(owner, [pathlib.Path(p).read_bytes() for p in a.image])
    except (DbxError, ValueError, OSError) as e:
        print(f"dbx-entry: {e}", file=sys.stderr)
        return 1
    pathlib.Path(a.out).write_bytes(esl)
    return 0


if __name__ == "__main__":
    sys.exit(main())
