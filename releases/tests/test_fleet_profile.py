#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""releases/fleet_profile.py (.kiro/specs/image-release-pipeline/
Requirement 5, task 2): the test fleet's profile resolves from a run's
own keys, and every refusal the design names is a refusal: unknown and
repeated keys, private keys, an image key set without the signing key,
a retired signing key, @run outside the test fleet, and test key IDs in
a production profile.
"""

import base64
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import fleet_profile as fp  # noqa: E402

TEST_CONF = HERE.parent / "fleets" / "test.conf"
KEY_A = "a1" * 32
KEY_B = "22" * 32


def cert_value():
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                        "ec_paramgen_curve:P-256", "-nodes", "-keyout", f"{tmp}/k",
                        "-out", f"{tmp}/c", "-days", "1", "-subj", "/CN=t"],
                       check=True, capture_output=True)
        return "pem-b64:" + base64.b64encode(pathlib.Path(f"{tmp}/c").read_bytes()).decode()


CERT = cert_value()


def lab(**over):
    """A production-style profile, with overrides (None drops the key)."""
    lines = {
        "fleet": "lab",
        "signing-key-id": "1",
        "image-keys": f"1:{KEY_A};2:{KEY_B}",
        "controller-keys": f"7:{KEY_A}",
        "khold-controller-keys": f"9:{KEY_B}",
        "db-cert": CERT,
        "storage-ca": CERT,
        "boot-ca": CERT,
        "boot-url": "https://boot.cell-1.az1.lab.example/",
        "channels": "dev=1 stable=3",
        "min-firmware": "12",
        "cardless-hosts": "off",
    }
    lines.update(over)
    return "\n".join(f"{k} {v}" for k, v in lines.items() if v is not None) + "\n"


class ProfileTest(unittest.TestCase):
    def refused(self, text, needle):
        with self.assertRaises(fp.ProfileError) as cm:
            fp.parse(text)
        self.assertIn(needle, str(cm.exception))

    def test_production_profile_parses(self):
        p = fp.parse(lab())
        self.assertEqual(p["fleet"], "lab")
        self.assertEqual(p["image-keys"], {1: KEY_A, 2: KEY_B})
        self.assertEqual(p["channels"], {"dev": 1, "stable": 3})
        self.assertEqual(p["min-firmware"], 12)
        self.assertFalse(p["cardless-hosts"])
        self.assertFalse(p["host-storage-vm"])
        r = fp.resolve(p)
        self.assertEqual(r["image-keys"], f"1:{KEY_A};2:{KEY_B}")
        self.assertEqual(len(r["digest"]), 64)
        # The digest is of the values: the same profile, the same digest.
        self.assertEqual(r["digest"], fp.resolve(fp.parse(lab()))["digest"])
        self.assertNotEqual(r["digest"], fp.resolve(fp.parse(lab(**{"min-firmware": "13"})))["digest"])

    def test_comments_and_blank_lines(self):
        fp.parse("# a comment\n\n" + lab().replace("\n", "  # trailing\n", 1))

    def test_unknown_repeated_and_missing_keys(self):
        self.refused(lab() + "image-key kms:alias/x\n", "unknown key")
        self.refused(lab() + "boot-url https://x/\n", "given twice")
        self.refused(lab(**{"boot-ca": None}), "boot-ca is required")

    def test_private_keys_are_refused_anywhere(self):
        pem = b"-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIA==\n-----END PRIVATE KEY-----\n"
        self.refused(lab(**{"db-cert": "pem-b64:" + base64.b64encode(pem).decode()}),
                     "private key")
        self.refused(lab() + "# -----BEGIN EC PRIVATE KEY-----\n", "private key")

    def test_certificates(self):
        self.refused(lab(**{"boot-ca": "-----BEGIN CERTIFICATE-----"}), "pem-b64")
        self.refused(lab(**{"boot-ca": "pem-b64:!!!"}), "pem-b64")
        two = base64.b64decode(CERT[8:]) * 2
        self.refused(lab(**{"boot-ca": "pem-b64:" + base64.b64encode(two).decode()}),
                     "exactly one PEM certificate")

    def test_key_lists(self):
        self.refused(lab(**{"image-keys": f"1:{KEY_A};1:{KEY_B}"}), "twice")
        self.refused(lab(**{"image-keys": f"0:{KEY_A}"}), "1 to 65535")
        self.refused(lab(**{"image-keys": f"1:{KEY_A[:-1]}"}), "64 lowercase hex")
        self.refused(lab(**{"image-keys": f"1:{KEY_A.upper()}"}), "64 lowercase hex")

    def test_image_keys_must_name_the_signing_key(self):
        self.refused(lab(**{"signing-key-id": "3"}), "does not name signing-key-id 3")

    def test_retired_signing_key_is_refused(self):
        fp.parse(lab(**{"retired-key-ids": "2"}))
        self.refused(lab(**{"retired-key-ids": "2 1"}), "signing key 1 is retired")

    def test_run_values_only_in_the_test_fleet(self):
        self.refused(lab(**{"db-cert": "@run"}), "@run only in the test fleet")

    def test_test_key_ids_refused_in_production(self):
        self.refused(lab(**{"controller-keys": f"65281:{KEY_A}"}), "test fleet's")
        self.refused(lab(**{"image-keys": f"1:{KEY_A};65282:{KEY_B}"}), "test fleet's")

    def test_values(self):
        self.refused(lab(fleet="Lab"), "fleet:")
        self.refused(lab(**{"boot-url": "http://boot/"}), "boot-url")
        self.refused(lab(**{"boot-url": "https://boot/$(x)"}), "boot-url")
        # The cell's boot name, not one boot node's address or name.
        for url in ("https://10.0.0.2/", "https://bn-1.cell-1.lab.example/",
                    "https://boot.lab/", "https://boot.1.2/", "https://boot.Cell.lab/"):
            self.refused(lab(**{"boot-url": url}), "the cell's boot name")
        self.assertEqual(fp.parse(lab(**{"boot-url": "https://boot.c-2.az1.lab:8471/x"}))
                         ["boot-url"], "https://boot.c-2.az1.lab:8471/x")
        self.refused(lab(channels="dev=0"), "channels")
        self.refused(lab(channels="dev=1 dev=2"), "channels")
        self.refused(lab(**{"min-firmware": "-1"}), "min-firmware")
        self.refused(lab(**{"cardless-hosts": "yes"}), "on or off")
        self.refused(lab() + "khold-vm-env PATH=/bin\n", "khold-vm-env")
        self.refused(lab() + "khold-vm-env KYTHIRA_KHOLD_VM_ADDR=1;reboot\n", "khold-vm-env")
        self.refused(lab() + "khold-vm-env KYTHIRA_KHOLD_VM_ADDR=1\n"
                     "khold-vm-env KYTHIRA_KHOLD_VM_ADDR=2\n", "twice")

    def test_test_fleet_resolves_from_run_keys(self):
        p = fp.parse(TEST_CONF.read_text())
        with self.assertRaises(fp.ProfileError):
            fp.resolve(p)
        with tempfile.TemporaryDirectory() as tmp:
            fp.make_run_keys(tmp)
            r = fp.resolve(p, tmp)
            self.assertEqual(r["signing-key-id"], 0xFF01)
            self.assertTrue(r["image-keys"].startswith("65281:"))
            self.assertTrue(r["db-cert"].startswith("-----BEGIN CERTIFICATE-----"))
            self.assertIn("KYTHIRA_KHOLD_VM_ADDR=20", r["khold-vm-env"])
            # The run's public keys are its keys: the image key's public half.
            der = subprocess.run(["openssl", "pkey", "-in", f"{tmp}/image.key", "-pubout",
                                  "-outform", "DER"], check=True, capture_output=True).stdout
            self.assertEqual(r["image-keys"], f"65281:{der[-32:].hex()}")
            # A second run's keys differ, so its digest does.
            with tempfile.TemporaryDirectory() as tmp2:
                fp.make_run_keys(tmp2)
                self.assertNotEqual(fp.resolve(p, tmp2)["digest"], r["digest"])

    def test_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            prof = pathlib.Path(tmp) / "lab.conf"
            prof.write_text(lab())
            out = pathlib.Path(tmp) / "r.json"
            script = str(HERE.parent / "fleet_profile.py")
            ok = subprocess.run([sys.executable, "-I", script, "resolve", str(prof), "--out",
                                 str(out)], capture_output=True, check=False)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertEqual(json.loads(out.read_text())["fleet"], "lab")
            prof.write_text(lab(fleet="BAD"))
            bad = subprocess.run([sys.executable, "-I", script, "check", str(prof)],
                                 capture_output=True, check=False)
            self.assertEqual(bad.returncode, 1)
            self.assertIn(b"line 1", bad.stderr)


if __name__ == "__main__":
    unittest.main()
