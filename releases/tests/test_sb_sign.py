#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""releases/sb_sign.py (.kiro/specs/image-release-pipeline/ task 4):
signing a PE with the key held elsewhere gives exactly sbsign's bytes for
the same key and signing time, sbverify accepts it under the db
certificate and refuses it under another, and the same holds with the
key behind the KMS stand-in (fake_aws.py).

Needs sbsign, sbverify and systemd's EFI stub (sbsigntool,
systemd-boot-efi); ukify (systemd-ukify) for the UKI case. CI installs
them, so a missing tool is a failure there; locally set
KYTHIRA_SB_SIGN_SKIP_MISSING=1 to skip instead.
"""

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import kms_sign  # noqa: E402
import make_db_cert  # noqa: E402
import sb_sign  # noqa: E402

FAKE_AWS = str(HERE / "fake_aws.py")
STUB = pathlib.Path("/usr/lib/systemd/boot/efi/linuxx64.efi.stub")
BOOT = pathlib.Path("/usr/lib/systemd/boot/efi/systemd-bootx64.efi")
SIGNING_TIME = re.compile(rb"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x09\x05\x31\x0f\x17\x0d(.{12})Z")


def need(*tools):
    missing = [t for t in tools if not (shutil.which(t) or pathlib.Path(t).exists())]
    if missing:
        if os.environ.get("KYTHIRA_SB_SIGN_SKIP_MISSING") == "1":
            raise unittest.SkipTest(f"missing {', '.join(missing)}")
        raise AssertionError(f"missing {', '.join(missing)} (sbsigntool, systemd-boot-efi, "
                             "systemd-ukify)")


def run(*args, ok=True):
    p = subprocess.run(list(map(str, args)), capture_output=True, check=False)
    if ok and p.returncode != 0:
        raise AssertionError(f"{args}: {p.stderr.decode()}")
    return p


def epoch_of(signed):
    """The signingTime sbsign put in `signed`, as seconds."""
    import datetime
    m = SIGNING_TIME.search(signed)
    assert m, "no signingTime in sbsign's signature"
    t = datetime.datetime.strptime(m.group(1).decode(), "%y%m%d%H%M%S")
    return int(t.replace(tzinfo=datetime.timezone.utc).timestamp())


class SbSignTest(unittest.TestCase):
    def setUp(self):
        need("sbsign", "sbverify", "openssl", str(STUB))
        t = tempfile.TemporaryDirectory(prefix="sb-sign-test-")
        self.addCleanup(t.cleanup)
        self.tmp = pathlib.Path(t.name)
        self.key, self.cert = self.db("db")

    def db(self, name):
        key, cert = self.tmp / f"{name}.key", self.tmp / f"{name}.pem"
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
            "-out", cert, "-days", "3650", "-subj", f"/CN=kythira test {name}")
        return key, cert

    def same_as_sbsign(self, unsigned, key_ref):
        ref = self.tmp / "sbsign.efi"
        run("sbsign", "--key", self.key, "--cert", self.cert, "--output", ref, unsigned)
        want = ref.read_bytes()
        got = sb_sign.sign_pe(unsigned.read_bytes(), key_ref, self.cert.read_bytes(),
                              epoch_of(want), aws=FAKE_AWS)
        self.assertEqual(len(got), len(want))
        self.assertEqual(got, want)
        out = self.tmp / "signed.efi"
        out.write_bytes(got)
        run("sbverify", "--cert", self.cert, out)
        _, other = self.db("other")
        self.assertNotEqual(run("sbverify", "--cert", other, out, ok=False).returncode, 0)
        return got

    def test_stub_matches_sbsign_byte_for_byte(self):
        self.same_as_sbsign(STUB, f"file:{self.key}")

    def test_unaligned_image_is_padded_like_sbsign(self):
        odd = self.tmp / "odd.efi"
        odd.write_bytes(STUB.read_bytes() + b"\x01\x02\x03")
        self.same_as_sbsign(odd, f"file:{self.key}")

    def test_uki_matches_sbsign(self):
        need("ukify", str(BOOT))
        initrd = self.tmp / "initrd"
        initrd.write_bytes(os.urandom(70001))
        uki = self.tmp / "uki.efi"
        # systemd-boot stands in for a kernel: ukify needs only a PE.
        run("ukify", "build", f"--linux={BOOT}", f"--initrd={initrd}",
            "--cmdline=console=ttyS0 panic=10", "--os-release=ID=kythira-test",
            f"--stub={STUB}", f"--output={uki}")
        self.same_as_sbsign(uki, f"file:{self.key}")

    def test_kms_key_matches_sbsign(self):
        self.same_as_sbsign(STUB, self.kms_db_key())

    def kms_db_key(self):
        keys = self.tmp / "keys.json"
        keys.write_text(json.dumps({"alias/db-test": {"pem": str(self.key), "spec": "RSA"}}))
        os.environ["FAKE_KMS_KEYS"] = str(keys)
        os.environ["FAKE_KMS_LOG"] = str(self.tmp / "calls.log")
        self.addCleanup(os.environ.pop, "FAKE_KMS_KEYS")
        self.addCleanup(os.environ.pop, "FAKE_KMS_LOG")
        return "kms:alias/db-test"

    def test_db_certificate_made_through_kms_signs_and_verifies(self):
        ref = self.kms_db_key()
        pem = make_db_cert.make_cert(ref, "kythira test fleet db", 1767225600, aws=FAKE_AWS)
        self.assertEqual(pem, make_db_cert.make_cert(ref, "kythira test fleet db", 1767225600,
                                                     aws=FAKE_AWS))
        cert = self.tmp / "kms-db.pem"
        cert.write_bytes(pem)
        text = run("openssl", "x509", "-in", cert, "-noout", "-text").stdout.decode()
        self.assertIn("Subject: CN = kythira test fleet db", text)
        self.assertIn("Dec 31 23:59:59 9999 GMT", text)
        # Self-signed by the db key: its signature verifies under its own key.
        der = run("openssl", "x509", "-in", cert, "-outform", "DER").stdout
        _, c, _ = sb_sign.read_tlv(der, 0)
        _, _, tbs_end = sb_sign.read_tlv(der, c)
        _, _, alg_end = sb_sign.read_tlv(der, tbs_end)
        _, sig_at, _ = sb_sign.read_tlv(der, alg_end)
        pub = kms_sign.signer_for(f"file:{self.key}").public_key_pem()
        self.assertTrue(kms_sign.verify(pub, der[c:tbs_end], der[sig_at + 1:], "rsa-pkcs1-sha256"))
        out = self.tmp / "kms-signed.efi"
        out.write_bytes(sb_sign.sign_pe(STUB.read_bytes(), ref, pem, 1767225600, aws=FAKE_AWS))
        run("sbverify", "--cert", cert, out)

    def test_certificate_of_another_key_is_refused(self):
        _, other = self.db("other")
        with self.assertRaises(sb_sign.SbSignError):
            sb_sign.sign_pe(STUB.read_bytes(), f"file:{self.key}", other.read_bytes(), 0)

    def test_signed_image_is_not_signed_again(self):
        signed = self.same_as_sbsign(STUB, f"file:{self.key}")
        with self.assertRaises(sb_sign.SbSignError):
            sb_sign.sign_pe(signed, f"file:{self.key}", self.cert.read_bytes(), 0)

    def test_signing_time_is_an_input(self):
        a = sb_sign.sign_pe(STUB.read_bytes(), f"file:{self.key}", self.cert.read_bytes(),
                            1767225600)
        b = sb_sign.sign_pe(STUB.read_bytes(), f"file:{self.key}", self.cert.read_bytes(),
                            1767225600)
        c = sb_sign.sign_pe(STUB.read_bytes(), f"file:{self.key}", self.cert.read_bytes(),
                            1767225601)
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)

    def test_not_a_pe(self):
        for data in (b"", b"MZ", b"\x7fELF" + bytes(200), b"MZ" + bytes(0x3A) + b"\xff\xff\x00\x00"):
            with self.assertRaises(sb_sign.SbSignError):
                sb_sign.sign_pe(data, f"file:{self.key}", self.cert.read_bytes(), 0)

    def test_cli_needs_a_time(self):
        env = {k: v for k, v in os.environ.items() if k != "SOURCE_DATE_EPOCH"}
        p = subprocess.run([sys.executable, "-I", str(HERE.parent / "sb_sign.py"), "--key",
                            f"file:{self.key}", "--cert", str(self.cert), str(STUB),
                            str(self.tmp / "o.efi")], env=env, capture_output=True, check=False)
        self.assertEqual(p.returncode, 2)
        env["SOURCE_DATE_EPOCH"] = "1767225600"
        p = subprocess.run([sys.executable, "-I", str(HERE.parent / "sb_sign.py"), "--key",
                            f"file:{self.key}", "--cert", str(self.cert), str(STUB),
                            str(self.tmp / "o.efi")], env=env, capture_output=True, check=False)
        self.assertEqual(p.returncode, 0, p.stderr)
        run("sbverify", "--cert", self.cert, self.tmp / "o.efi")


if __name__ == "__main__":
    unittest.main()
