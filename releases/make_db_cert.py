#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Makes a fleet's Secure Boot db certificate over a key that never leaves
its signer (.kiro/specs/image-release-pipeline/ design "Secure Boot
signing", task 4).

The db certificate is self-signed over the db key's public key, with the
db key itself signing it, through kms_sign.py: so a KMS key (kms:KEY) gets
a certificate without its private half ever existing outside KMS.
It is made once per fleet and becomes the fleet profile's `db-cert`;
enrolling it in hosts' db is provisioning's (server-provisioning's
Redfish Secure Boot steps), not this tool's.

Firmware does not check a db certificate's validity window, so it runs
from --not-before to 9999-12-31 (RFC 5280's "no well-defined expiration
date"). The serial is the first 16 bytes of the SHA-256 of the public
key, positive, so the same key always gives the same certificate bytes.

Usage: make_db_cert.py --key REF --cn NAME --not-before EPOCH --out DB_PEM
"""

import argparse
import base64
import datetime
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kms_sign  # noqa: E402
from sb_sign import (NULL, SbSignError, context, integer, oid, seq, set_of,  # noqa: E402
                     tlv, utc_time)

OID_SHA256_WITH_RSA = "1.2.840.113549.1.1.11"
OID_COMMON_NAME = "2.5.4.3"
OID_BASIC_CONSTRAINTS = "2.5.29.19"
OID_KEY_USAGE = "2.5.29.15"
OID_SUBJECT_KEY_ID = "2.5.29.14"
SERIAL_BYTES = 16
MAX_CN = 64


def pem_body(pem, label):
    lines = pem.decode().strip().splitlines()
    if not lines or lines[0] != f"-----BEGIN {label}-----" or lines[-1] != f"-----END {label}-----":
        raise SbSignError(f"not one PEM {label}")
    return base64.b64decode("".join(lines[1:-1]), validate=True)


def name(cn):
    if not cn or len(cn) > MAX_CN or not cn.isprintable():
        raise SbSignError(f"--cn: 1 to {MAX_CN} printable characters")
    return seq(set_of(seq(oid(OID_COMMON_NAME), tlv(0x0C, cn.encode()))))


def extension(ext_oid, value, critical=False):
    parts = [oid(ext_oid)]
    if critical:
        parts.append(b"\x01\x01\xff")
    parts.append(tlv(0x04, value))
    return seq(*parts)


def make_cert(key_ref, cn, not_before, aws=None):
    spki = pem_body(kms_sign.signer_for(key_ref, aws).public_key_pem(), "PUBLIC KEY")
    serial = int.from_bytes(hashlib.sha256(spki).digest()[:SERIAL_BYTES], "big") >> 1
    key_id = hashlib.sha1(spki).digest()  # RFC 5280 4.2.1.2 method (1), over the SPKI
    alg = seq(oid(OID_SHA256_WITH_RSA), NULL)
    validity = seq(utc_time(not_before), tlv(0x18, b"99991231235959Z"))
    extensions = context(3, seq(
        extension(OID_BASIC_CONSTRAINTS, seq(), critical=True),
        # digitalSignature only.
        extension(OID_KEY_USAGE, tlv(0x03, b"\x07\x80"), critical=True),
        extension(OID_SUBJECT_KEY_ID, tlv(0x04, key_id)),
    ))
    tbs = seq(context(0, integer(2)), integer(serial), alg, name(cn), validity, name(cn), spki,
              extensions)
    signature = kms_sign.sign(key_ref, tbs, "rsa-pkcs1-sha256", aws)
    der = seq(tbs, alg, tlv(0x03, b"\x00" + signature))
    body = base64.encodebytes(der).replace(b"\n", b"")
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return b"-----BEGIN CERTIFICATE-----\n" + b"\n".join(lines) + b"\n-----END CERTIFICATE-----\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--key", required=True, help="kms:KEY or file:PATH (an RSA key)")
    ap.add_argument("--cn", required=True)
    ap.add_argument("--not-before", type=int, required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    try:
        if not 0 <= args.not_before < int(datetime.datetime(2050, 1, 1).timestamp()):
            raise SbSignError("--not-before must be before 2050")
        pem = make_cert(args.key, args.cn, args.not_before)
    except (SbSignError, kms_sign.SignError, OSError, ValueError) as e:
        print(f"make_db_cert: {e}", file=sys.stderr)
        return 1
    tmp = args.out + ".tmp"
    with open(tmp, "wb") as f:
        f.write(pem)
    os.replace(tmp, args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
