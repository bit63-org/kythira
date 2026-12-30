#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""releases/sign_release.py (.kiro/specs/image-release-pipeline/ task 7).

The refusals need nothing but Python. The end-to-end cases sign a small
build (systemd's EFI stub standing in for the UKIs, a newc archive
with the service marker for the service VM) with antikythera's real
ak-image-pack and ak-image-sign from KYTHIRA_AK_BIN, sbsign's checker
sbverify, and file keys, then publish it with publish.py; they are
skipped without KYTHIRA_AK_BIN.
"""

import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import publish  # noqa: E402
import sign_release  # noqa: E402

STUB = pathlib.Path("/usr/lib/systemd/boot/efi/linuxx64.efi.stub")
AK_BIN = os.environ.get("KYTHIRA_AK_BIN", "")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def openssl(*args):
    subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True)


def newc(entries):
    """A newc archive of (path, mode, data)."""
    out = b""
    for ino, (path, mode, data) in enumerate(entries + [("TRAILER!!!", 0, b"")], 1):
        name = path.encode() + b"\0"
        fields = [ino, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name), 0]
        hdr = b"070701" + b"".join(b"%08X" % f for f in fields)
        out += hdr + name
        out += b"\0" * ((-len(out)) % 4) + data
        out += b"\0" * ((-len(out)) % 4)
    return out


class Fixture(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(prefix="sign-release-test-")
        self.addCleanup(t.cleanup)
        self.tmp = pathlib.Path(t.name)
        self.build = self.tmp / "build"
        self.build.mkdir()
        self.profile = {"fleet": "test", "digest": "e" * 64, "signing-key-id": 65281,
                        "channels": {"dev": 1}, "min-firmware": 0, "db-cert": "",
                        "image-keys": "65281:" + "0" * 64}

    def write_build(self, images):
        m = {"format": 1, "fleet": "test", "epoch": 1767225600, "profile": "e" * 64,
             "images": images, "toolchain": {}}
        (self.build / "build-manifest.json").write_text(json.dumps(m))

    def args(self, **over):
        a = dict(build=str(self.build), number=1, channel="dev", image_key="", db_key="",
                 ak_bin=AK_BIN, out=str(self.tmp / "out"), kythira="1" * 40,
                 antikythera="2" * 40, approver="tester", run="local", epoch=None,
                 sbverify="sbverify", aws=None)
        a.update(over)
        return type("Args", (), a)


class RefusalTest(Fixture):
    def image(self, name, kind, file, **extra):
        return {"name": name, "kind": kind, "file": file, "sha256": "0" * 64,
                "pcr": {"pcr11": "1" * 64}, "service": None, **extra}

    def refused(self, pattern, profile=None, **over):
        with self.assertRaisesRegex(sign_release.SignReleaseError, pattern):
            sign_release.sign_release(self.args(**over), profile or self.profile, log=lambda m: 0)

    def test_the_build_must_be_the_profiles(self):
        self.write_build([self.image("discovery", "discovery", "d.efi")])
        self.refused("another profile", {**self.profile, "digest": "f" * 64})
        self.refused("fleet test, the profile for lab", {**self.profile, "fleet": "lab"})

    def test_only_discovery_and_wipe_share_a_file(self):
        self.write_build([self.image("kythira-host-khold", "kythira-host", "h.efi"),
                          self.image("kythira-host-s3", "kythira-host", "h.efi")])
        self.refused("only discovery and wipe may share a file")

    def test_kinds_signed_elsewhere_and_unknown_channels(self):
        self.write_build([self.image("hull", "hull", "hull.efi")])
        self.refused("kind hull is not signed here")
        self.write_build([self.image("discovery", "discovery", "d.efi")])
        self.refused("channel stable is not one of the fleet's", channel="stable")

    def test_a_retired_or_unknown_signing_key_is_refused(self):
        self.write_build([self.image("discovery", "discovery", "d.efi")])
        p = {**self.profile, "image-keys": "65281:" + "a" * 64}
        self.refused("65281 is retired", {**p, "retired-key-ids": [65281]})
        self.refused("not one of the profile's image keys", {**p, "signing-key-id": 65282})

    def test_the_output_must_be_empty(self):
        self.write_build([self.image("discovery", "discovery", "d.efi")])
        (self.tmp / "out").mkdir()
        (self.tmp / "out" / "left-over").write_text("x")
        self.refused("is not empty")

    def test_a_changed_file_is_refused(self):
        (self.build / "d.efi").write_bytes(b"not what was built")
        self.write_build([self.image("discovery", "discovery", "d.efi")])
        self.refused("is not the build's SHA-256", image_key="file:/dev/null")


@unittest.skipUnless(AK_BIN and STUB.is_file() and shutil.which("sbverify"),
                     "needs KYTHIRA_AK_BIN, systemd's EFI stub and sbverify")
class EndToEndTest(Fixture):
    def setUp(self):
        super().setUp()
        keys = self.tmp / "keys"
        keys.mkdir()
        self.image_key, self.db_key = keys / "image.key", keys / "db.key"
        openssl("genpkey", "-algorithm", "ed25519", "-out", self.image_key)
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", self.db_key,
                "-out", keys / "db.pem", "-subj", "/CN=test db", "-days", "1")
        der = subprocess.run(["openssl", "pkey", "-in", self.image_key, "-pubout", "-outform",
                              "DER"], capture_output=True, check=True).stdout
        self.public = {65281: der[-32:].hex()}
        self.profile.update({"image-keys": f"65281:{der[-32:].hex()}",
                             "db-cert": (keys / "db.pem").read_text()})
        disc = STUB.read_bytes()
        host = disc + b"\0" * 512  # another file, as the khold host UKI is
        root = newc([("etc", 0o40755, b""), ("etc/kythira", 0o40755, b""),
                     ("etc/kythira/service-vm", 0o100644, b"khold\n")])
        vm = b"\x7fELF" + b"\x11" * 4000 + root + b"\x22" * 3000
        ipxe = disc + b"\0" * 1024  # a PE of its own, as snponly.efi is
        files = {"discovery/discovery.efi": disc, "host/host.efi": host, "vm/service-vm.raw": vm,
                 "ipxe/snponly.efi": ipxe}
        for f, b in files.items():
            (self.build / f).parent.mkdir(parents=True, exist_ok=True)
            (self.build / f).write_bytes(b)
        self.write_build([
            {"name": "discovery", "kind": "discovery", "service": None,
             "file": "discovery/discovery.efi", "sha256": sha(disc), "pcr": {"pcr11": "1" * 64}},
            {"name": "wipe", "kind": "wipe", "service": None,
             "file": "discovery/discovery.efi", "sha256": sha(disc), "pcr": {"pcr11": "1" * 64}},
            {"name": "kythira-host-khold", "kind": "kythira-host", "service": None,
             "file": "host/host.efi", "sha256": sha(host), "pcr": {"pcr11": "2" * 64}},
            {"name": "service-vm-khold", "kind": "service-vm", "service": "khold",
             "file": "vm/service-vm.raw", "sha256": sha(vm), "pcr": {"pcr13-digest": "3" * 64}},
            {"name": "ipxe", "kind": "ipxe", "service": None,
             "file": "ipxe/snponly.efi", "sha256": sha(ipxe), "pcr": {}}])
        self.keys = {"image_key": f"file:{self.image_key}", "db_key": f"file:{self.db_key}"}

    def test_signs_in_order_and_publishes(self):
        entry = sign_release.sign_release(self.args(**self.keys), self.profile, log=lambda m: 0)
        self.assertEqual([e["kind"] for e in entry["images"]],
                         ["discovery", "wipe", "kythira-host", "service-vm"])
        disc, wipe, host, vm = entry["images"]
        # Discovery and wipe are one packed file; the UKIs are Secure Boot
        # signed (so their digest is no longer the build's), the VM is not.
        self.assertEqual(disc["digest"], wipe["digest"])
        self.assertNotEqual(disc["digest"], sha(STUB.read_bytes()))
        self.assertEqual(host["role"], "khold")
        # Two image-key signatures per packed image, one db-key signature
        # per UKI: what the audit expects from CloudTrail.
        # iPXE: one more db signature, and no pack, so no image-key ones.
        self.assertEqual(entry["signing"]["calls"], {"image": 6, "db": 3})
        self.assertEqual(vm["service"], "khold")
        out = self.tmp / "out"
        for e in (disc, host):
            cert = self.tmp / "db.pem"
            cert.write_text(self.profile["db-cert"])
            p = subprocess.run(["sbverify", "--cert", str(cert),
                                str(out / "images" / e["digest"] / "data")], capture_output=True)
            self.assertEqual(p.returncode, 0, p.stderr)
        # iPXE is Secure Boot signed and sits outside images/.
        (ipxe,) = entry["boot"]
        self.assertEqual(ipxe["kind"], "ipxe")
        signed_ipxe = out / "boot" / ipxe["digest"] / "snponly.efi"
        self.assertEqual(sha(signed_ipxe.read_bytes()), ipxe["digest"])
        self.assertNotEqual(ipxe["digest"], ipxe["unsigned_sha256"])
        p = subprocess.run(["sbverify", "--cert", str(cert), str(signed_ipxe)],
                           capture_output=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse((out / "images" / ipxe["digest"]).exists())
        # publish.py takes it as it is, signatures checked.
        store = self.tmp / "store"
        publish.verify_signatures(out, publish.load_release(out),
                                  str(pathlib.Path(AK_BIN) / "ak-image-sign"),
                                  self.profile["image-keys"])
        result = publish.publish(out, publish.DirStore(store), None, "images", "", lambda m: 0)
        self.assertEqual(result["number"], 1)

    def test_a_mislabelled_service_vm_is_refused_before_anything_is_written(self):
        m = json.loads((self.build / "build-manifest.json").read_text())
        m["images"][3]["service"] = "s3_storage"
        (self.build / "build-manifest.json").write_text(json.dumps(m))
        with self.assertRaisesRegex(sign_release.SignReleaseError, "another service"):
            sign_release.sign_release(self.args(**self.keys), self.profile, log=lambda m: 0)
        self.assertFalse((self.tmp / "out" / "release.json").exists())

    def test_another_image_key_than_the_profiles_is_refused(self):
        other = self.tmp / "other.key"
        openssl("genpkey", "-algorithm", "ed25519", "-out", other)
        with self.assertRaisesRegex(sign_release.SignReleaseError, "does not verify"):
            sign_release.sign_release(self.args(**{**self.keys, "image_key": f"file:{other}"}),
                                      self.profile, log=lambda m: 0)

    def test_an_image_key_rotates_across_two_releases(self):
        # Requirement 9.1: release 1 adds the new key 65282 to the fleet's
        # keys and is signed with the old one; release 2 is signed with the
        # new key; once 65281 is dropped (9.2), release 1 no longer checks.
        new_key = self.tmp / "keys" / "image2.key"
        openssl("genpkey", "-algorithm", "ed25519", "-out", new_key)
        der = subprocess.run(["openssl", "pkey", "-in", new_key, "-pubout", "-outform", "DER"],
                             capture_output=True, check=True).stdout
        both = f"65281:{self.public[65281]};65282:{der[-32:].hex()}"
        only_new = f"65282:{der[-32:].hex()}"
        tool = str(pathlib.Path(AK_BIN) / "ak-image-sign")
        r1 = sign_release.sign_release(
            self.args(**self.keys, out=str(self.tmp / "r1")),
            {**self.profile, "image-keys": both}, log=lambda m: 0)
        r2 = sign_release.sign_release(
            self.args(**{**self.keys, "image_key": f"file:{new_key}"}, number=2,
                      out=str(self.tmp / "r2")),
            {**self.profile, "image-keys": both, "signing-key-id": 65282}, log=lambda m: 0)
        self.assertEqual({e["key_id"] for e in r1["images"]}, {65281})
        self.assertEqual({e["key_id"] for e in r2["images"]}, {65282})
        publish.verify_signatures(self.tmp / "r2", publish.load_release(self.tmp / "r2"), tool,
                                  only_new)
        with self.assertRaisesRegex(publish.PublishError, "no image key"):
            publish.verify_signatures(self.tmp / "r1", publish.load_release(self.tmp / "r1"),
                                      tool, only_new)


if __name__ == "__main__":
    unittest.main()
