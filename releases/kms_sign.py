#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""The release pipeline's signer (.kiro/specs/image-release-pipeline/
Requirements 3.1-3.3, task 3).

Every signature a release carries is made through this one seam, so the
sign stage never holds a private key of a real fleet and never chooses
what kind of signature to make: the key reference says where the key is,
the algorithm says what to sign.

Key references:

  kms:KEY      an AWS KMS key (ID, ARN or alias/NAME), used through the
               `aws` CLI with whatever credentials the job assumed by OIDC.
               The key never leaves KMS.
  file:PATH    a PEM private key on disk, used through `openssl`: the test
               fleet's per-run keys only, which the sign job makes in its
               own temporary directory and which prove nothing outside
               the run (design "Fleets").

Algorithms:

  ed25519          pure Ed25519 (RFC 8032) over the message itself. KMS:
                   SigningAlgorithm ED25519_SHA_512 with MessageType RAW,
                   which is pure Ed25519 despite the name; the 64-byte
                   signature is what antikythera's records carry.
  rsa-pkcs1-sha256 RSASSA-PKCS1-v1_5 with SHA-256 over the message. KMS
                   is given the digest (MessageType DIGEST), so messages of
                   any length sign the same way; the signature is what a
                   PKCS#7 SignerInfo carries (sb_sign.py).

Only the standard library and the two CLIs are used, so the sign job
needs no Python packages.

Usage:
  kms_sign.py sign --key REF --alg ALG --in MESSAGE --out SIGNATURE
  kms_sign.py public-key --key REF --out PEM
"""

import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile

ALGORITHMS = ("ed25519", "rsa-pkcs1-sha256")
ED25519_SIGNATURE_SIZE = 64
# KMS refuses RAW messages over 4096 bytes; descriptors and releases are
# 0x40 and 0x60.
KMS_MAX_RAW = 4096
KMS_ALGORITHM = {"ed25519": "ED25519_SHA_512", "rsa-pkcs1-sha256": "RSASSA_PKCS1_V1_5_SHA_256"}


class SignError(Exception):
    pass


def _run(argv, stdin=None):
    try:
        p = subprocess.run(argv, input=stdin, capture_output=True, check=False)
    except FileNotFoundError as e:
        raise SignError(f"{argv[0]} not found") from e
    if p.returncode != 0:
        raise SignError(f"{argv[0]} {argv[1] if len(argv) > 1 else ''} failed: "
                        f"{p.stderr.decode(errors='replace').strip()}")
    return p.stdout


def parse_ref(ref):
    """('kms', key) or ('file', path); anything else is refused."""
    kind, sep, rest = ref.partition(":")
    if not sep or not rest or kind not in ("kms", "file"):
        raise SignError(f"key reference {ref!r}: expected kms:KEY or file:PATH")
    return kind, rest


class FileSigner:
    """A software key through openssl, for the test fleet's per-run keys."""

    def __init__(self, path):
        if not os.path.isfile(path):
            raise SignError(f"{path}: no such key file")
        self.path = path

    def sign(self, message, alg):
        with tempfile.TemporaryDirectory(prefix="kms-sign-") as tmp:
            msg = os.path.join(tmp, "message")
            with open(msg, "wb") as f:
                f.write(message)
            if alg == "ed25519":
                return _run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", self.path,
                             "-in", msg])
            return _run(["openssl", "dgst", "-sha256", "-sign", self.path, msg])

    def public_key_pem(self):
        return _run(["openssl", "pkey", "-in", self.path, "-pubout"])


class KmsSigner:
    """An AWS KMS key through the aws CLI."""

    def __init__(self, key_id, aws="aws"):
        self.key_id = key_id
        self.aws = aws

    def _call(self, *args):
        return json.loads(_run([self.aws, "kms", *args, "--key-id", self.key_id,
                                "--output", "json"]))

    def sign(self, message, alg):
        if alg == "ed25519":
            if len(message) > KMS_MAX_RAW:
                raise SignError(f"an Ed25519 message is at most {KMS_MAX_RAW} bytes")
            body, message_type = message, "RAW"
        else:
            body, message_type = hashlib.sha256(message).digest(), "DIGEST"
        with tempfile.TemporaryDirectory(prefix="kms-sign-") as tmp:
            msg = os.path.join(tmp, "message")
            with open(msg, "wb") as f:
                f.write(body)
            reply = self._call("sign", "--message", f"fileb://{msg}",
                               "--message-type", message_type,
                               "--signing-algorithm", KMS_ALGORITHM[alg])
        if reply.get("SigningAlgorithm") != KMS_ALGORITHM[alg]:
            raise SignError(f"KMS signed with {reply.get('SigningAlgorithm')}, "
                            f"not {KMS_ALGORITHM[alg]}")
        return base64.b64decode(reply["Signature"], validate=True)

    def public_key_pem(self):
        reply = self._call("get-public-key")
        der = base64.b64decode(reply["PublicKey"], validate=True)
        body = base64.encodebytes(der).replace(b"\n", b"")
        lines = [body[i:i + 64] for i in range(0, len(body), 64)]
        return b"-----BEGIN PUBLIC KEY-----\n" + b"\n".join(lines) + b"\n-----END PUBLIC KEY-----\n"


def signer_for(ref, aws=None):
    kind, rest = parse_ref(ref)
    if kind == "file":
        return FileSigner(rest)
    return KmsSigner(rest, aws or os.environ.get("KYTHIRA_AWS_CLI", "aws"))


def verify(public_pem, message, signature, alg):
    """Checks a signature with openssl, so every signature is proven before
    anything is built on it (a KMS key of the wrong spec, a truncated
    reply)."""
    with tempfile.TemporaryDirectory(prefix="kms-verify-") as tmp:
        pub, msg, sig = (os.path.join(tmp, n) for n in ("pub.pem", "message", "sig"))
        for path, data in ((pub, public_pem), (msg, message), (sig, signature)):
            with open(path, "wb") as f:
                f.write(data)
        if alg == "ed25519":
            argv = ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pub, "-rawin",
                    "-in", msg, "-sigfile", sig]
        else:
            argv = ["openssl", "dgst", "-sha256", "-verify", pub, "-signature", sig, msg]
        p = subprocess.run(argv, capture_output=True, check=False)
        return p.returncode == 0


def sign(ref, message, alg, aws=None):
    """Signs and verifies against the key's own public key."""
    if alg not in ALGORITHMS:
        raise SignError(f"algorithm {alg!r}: expected one of {', '.join(ALGORITHMS)}")
    s = signer_for(ref, aws)
    signature = s.sign(message, alg)
    if alg == "ed25519" and len(signature) != ED25519_SIGNATURE_SIZE:
        raise SignError(f"an Ed25519 signature is {ED25519_SIGNATURE_SIZE} bytes, "
                        f"got {len(signature)}")
    if not verify(s.public_key_pem(), message, signature, alg):
        raise SignError(f"{ref}: the signature does not verify under the key's public key")
    return signature


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="command", required=True)
    s = sub.add_parser("sign")
    s.add_argument("--key", required=True)
    s.add_argument("--alg", required=True, choices=ALGORITHMS)
    s.add_argument("--in", dest="infile", required=True)
    s.add_argument("--out", required=True)
    p = sub.add_parser("public-key")
    p.add_argument("--key", required=True)
    p.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    try:
        if args.command == "sign":
            with open(args.infile, "rb") as f:
                message = f.read()
            data = sign(args.key, message, args.alg)
        else:
            data = signer_for(args.key).public_key_pem()
    except (SignError, OSError, ValueError, KeyError) as e:
        print(f"kms_sign: {e}", file=sys.stderr)
        return 1
    tmp = args.out + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
