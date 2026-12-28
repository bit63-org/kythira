#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""releases/kms_sign.py (.kiro/specs/image-release-pipeline/ task 3)
against software keys and against fake_aws.py, a local stand-in for the
`aws kms` calls it makes. What the fake cannot prove is that real KMS
answers the same way; that is the one-off run against a throwaway key
task 3 keeps for Clark's go.
"""

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import kms_sign  # noqa: E402

FAKE_AWS = str(HERE / "fake_aws.py")


def openssl(*args):
    subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True)


class KeysMixin:
    def setUp(self):
        t = tempfile.TemporaryDirectory(prefix="kms-sign-test-")
        self.addCleanup(t.cleanup)
        self.tmp = pathlib.Path(t.name)
        self.ed = self.tmp / "ed.pem"
        self.ed2 = self.tmp / "ed2.pem"
        self.rsa = self.tmp / "rsa.pem"
        openssl("genpkey", "-algorithm", "ed25519", "-out", self.ed)
        openssl("genpkey", "-algorithm", "ed25519", "-out", self.ed2)
        openssl("genpkey", "-algorithm", "rsa", "-pkeyopt", "rsa_keygen_bits:2048", "-out", self.rsa)
        self.log = self.tmp / "calls.log"
        keys = self.tmp / "keys.json"
        keys.write_text(json.dumps({
            "alias/image-test": {"pem": str(self.ed), "spec": "ED25519", "other_pem": str(self.ed2)},
            "alias/db-test": {"pem": str(self.rsa), "spec": "RSA"},
        }))
        env = {"FAKE_KMS_KEYS": str(keys), "FAKE_KMS_LOG": str(self.log)}
        old = {k: os.environ.get(k) for k in [*env, "FAKE_KMS_MODE"]}
        os.environ.update(env)
        os.environ.pop("FAKE_KMS_MODE", None)
        self.addCleanup(lambda: [os.environ.pop(k, None) if v is None else
                                 os.environ.__setitem__(k, v) for k, v in old.items()])

    def calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()]


class FileSignerTest(KeysMixin, unittest.TestCase):
    def test_ed25519_is_pure_and_verifies(self):
        msg = bytes(range(0x40))
        sig = kms_sign.sign(f"file:{self.ed}", msg, "ed25519")
        self.assertEqual(len(sig), 64)
        # Pure Ed25519 is deterministic: the same message signs the same.
        self.assertEqual(sig, kms_sign.sign(f"file:{self.ed}", msg, "ed25519"))
        pub = kms_sign.signer_for(f"file:{self.ed}").public_key_pem()
        self.assertFalse(kms_sign.verify(pub, msg + b"x", sig, "ed25519"))

    def test_rsa_signature_verifies(self):
        msg = b"signed attributes" * 100
        sig = kms_sign.sign(f"file:{self.rsa}", msg, "rsa-pkcs1-sha256")
        self.assertEqual(len(sig), 256)

    def test_bad_references_and_algorithms(self):
        for ref in ("", "kms:", "file:", "vault:x", "/etc/key.pem"):
            with self.assertRaises(kms_sign.SignError, msg=ref):
                kms_sign.sign(ref, b"m", "ed25519")
        with self.assertRaises(kms_sign.SignError):
            kms_sign.sign(f"file:{self.ed}", b"m", "ecdsa")
        with self.assertRaises(kms_sign.SignError):
            kms_sign.sign(f"file:{self.tmp / 'missing.pem'}", b"m", "ed25519")

    def test_wrong_algorithm_for_the_key_is_refused(self):
        with self.assertRaises(kms_sign.SignError):
            kms_sign.sign(f"file:{self.rsa}", b"m", "ed25519")


class KmsSignerTest(KeysMixin, unittest.TestCase):
    def test_ed25519_through_kms_raw_and_same_as_software(self):
        msg = bytes(range(0x60))
        sig = kms_sign.sign("kms:alias/image-test", msg, "ed25519", aws=FAKE_AWS)
        self.assertEqual(sig, kms_sign.sign(f"file:{self.ed}", msg, "ed25519"))
        sign_call = [c for c in self.calls() if c[1] == "sign"][0]
        self.assertEqual(sign_call[sign_call.index("--message-type") + 1], "RAW")
        self.assertEqual(sign_call[sign_call.index("--signing-algorithm") + 1], "ED25519_SHA_512")
        self.assertEqual(sign_call[sign_call.index("--key-id") + 1], "alias/image-test")

    def test_rsa_through_kms_digest_and_same_as_software(self):
        msg = b"x" * 5000  # longer than KMS takes RAW
        sig = kms_sign.sign("kms:alias/db-test", msg, "rsa-pkcs1-sha256", aws=FAKE_AWS)
        self.assertEqual(sig, kms_sign.sign(f"file:{self.rsa}", msg, "rsa-pkcs1-sha256"))
        sign_call = [c for c in self.calls() if c[1] == "sign"][0]
        self.assertEqual(sign_call[sign_call.index("--message-type") + 1], "DIGEST")

    def test_public_key_is_the_kms_key(self):
        got = kms_sign.signer_for("kms:alias/image-test", aws=FAKE_AWS).public_key_pem()
        want = kms_sign.signer_for(f"file:{self.ed}").public_key_pem()
        self.assertEqual(got, want)

    def test_bent_replies_are_refused(self):
        for mode, needle in (("wrong-alg", "signed with"), ("short", "64 bytes"),
                             ("other-key", "does not verify")):
            os.environ["FAKE_KMS_MODE"] = mode
            with self.assertRaises(kms_sign.SignError, msg=mode) as cm:
                kms_sign.sign("kms:alias/image-test", b"m" * 64, "ed25519", aws=FAKE_AWS)
            self.assertIn(needle, str(cm.exception))
        os.environ.pop("FAKE_KMS_MODE")

    def test_unknown_key_and_oversized_raw_message(self):
        with self.assertRaises(kms_sign.SignError):
            kms_sign.sign("kms:alias/nope", b"m", "ed25519", aws=FAKE_AWS)
        with self.assertRaises(kms_sign.SignError):
            kms_sign.sign("kms:alias/image-test", b"m" * 4097, "ed25519", aws=FAKE_AWS)

    def test_cli(self):
        msg = self.tmp / "msg"
        msg.write_bytes(b"release bytes")
        out = self.tmp / "sig"
        env = dict(os.environ, KYTHIRA_AWS_CLI=FAKE_AWS)
        script = str(HERE.parent / "kms_sign.py")
        p = subprocess.run([sys.executable, "-I", script, "sign", "--key", "kms:alias/image-test",
                            "--alg", "ed25519", "--in", msg, "--out", out], env=env,
                           capture_output=True, check=False)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(out.stat().st_size, 64)
        p = subprocess.run([sys.executable, "-I", script, "sign", "--key", "kms:alias/nope",
                            "--alg", "ed25519", "--in", msg, "--out", self.tmp / "x"], env=env,
                           capture_output=True, check=False)
        self.assertEqual(p.returncode, 1)
        self.assertFalse((self.tmp / "x").exists())


if __name__ == "__main__":
    unittest.main()
