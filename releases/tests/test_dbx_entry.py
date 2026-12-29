#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""releases/dbx_entry.py (.kiro/specs/image-release-pipeline/ task 10)
byte for byte against sbsigntool's sbsiglist, on systemd's EFI stub as
the image. Needs sbsigntool and systemd-boot-efi (CI installs both);
KYTHIRA_SB_SIGN_SKIP_MISSING=1 skips instead."""

import hashlib
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import dbx_entry  # noqa: E402
import sb_sign  # noqa: E402

STUB = pathlib.Path("/usr/lib/systemd/boot/efi/linuxx64.efi.stub")
OWNER = "a6d8e5c4-3f2b-4d1e-9c8b-7a6f5e4d3c2b"


def need():
    if shutil.which("sbsiglist") and STUB.is_file():
        return
    if os.environ.get("KYTHIRA_SB_SIGN_SKIP_MISSING") == "1":
        raise unittest.SkipTest("needs sbsiglist and systemd's EFI stub")
    raise AssertionError("needs sbsiglist (sbsigntool) and systemd's EFI stub")


class DbxTest(unittest.TestCase):
    def setUp(self):
        need()
        t = tempfile.TemporaryDirectory(prefix="dbx-entry-test-")
        self.addCleanup(t.cleanup)
        self.tmp = pathlib.Path(t.name)
        self.key, self.cert = self.tmp / "db.key", self.tmp / "db.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout",
                        str(self.key), "-out", str(self.cert), "-subj", "/CN=revoked db",
                        "-days", "1"], check=True, capture_output=True)

    def sbsiglist(self, kind, data):
        f = self.tmp / f"in.{kind}"
        f.write_bytes(data)
        out = self.tmp / f"out.{kind}.esl"
        subprocess.run(["sbsiglist", "--owner", OWNER, "--type", kind, "--output", str(out),
                        str(f)], check=True, capture_output=True)
        return out.read_bytes()

    def test_a_revoked_certificate_matches_sbsiglist(self):
        pem = self.cert.read_bytes()
        ours = dbx_entry.cert_entry(uuid.UUID(OWNER), pem)
        self.assertEqual(ours, self.sbsiglist("x509", sb_sign.pem_to_der(pem)))

    def test_revoked_images_are_their_authenticode_digests(self):
        # Signed as the pipeline signs it; firmware hashes the image it
        # loads without its certificate table, so the signed and the
        # padded unsigned image give one digest.
        unsigned = STUB.read_bytes() + b"\0" * 3
        signed = sb_sign.sign_pe(unsigned, f"file:{self.key}", self.cert.read_bytes(), 0)
        padded = unsigned + b"\0" * ((-len(unsigned)) % 8)
        digest = sb_sign.Pe(signed).authenticode_digest()
        self.assertEqual(digest, sb_sign.Pe(padded).authenticode_digest())
        self.assertNotEqual(digest, hashlib.sha256(signed).digest())
        ours = dbx_entry.image_hashes(uuid.UUID(OWNER), [signed])
        self.assertEqual(ours, self.sbsiglist("sha256", digest))
        # Two images: one list, two entries.
        two = dbx_entry.image_hashes(uuid.UUID(OWNER), [signed, STUB.read_bytes()])
        self.assertEqual(len(two), 28 + 2 * (16 + 32))

    def test_cli(self):
        out = self.tmp / "dbx.esl"
        self.assertEqual(dbx_entry.main(["--owner", OWNER, "--cert", str(self.cert),
                                         str(out)]), 0)
        self.assertTrue(out.read_bytes().startswith(dbx_entry.EFI_CERT_X509.bytes_le))
        bad = self.tmp / "bad.efi"
        bad.write_bytes(b"not a PE")
        self.assertEqual(dbx_entry.main(["--owner", OWNER, "--image", str(bad), str(out)]), 1)
        self.assertEqual(dbx_entry.main(["--owner", "nope", "--cert", str(self.cert),
                                         str(out)]), 1)


if __name__ == "__main__":
    unittest.main()
