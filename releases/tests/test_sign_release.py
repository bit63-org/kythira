#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""releases/sign_release.py (.kiro/specs/image-release-pipeline/ task 7).

The refusals need nothing but Python. The end-to-end cases sign a small
build (systemd's EFI stub standing in for the UKIs, a newc archive
with the service marker for the service VM) with antikythera's real
ak-image-pack and ak-image-sign from KYTHIRA_AK_BIN, sbsign's checker
sbverify, and file keys, then publish it with publish.py; they are
skipped without KYTHIRA_AK_BIN. The antikythera cases add an antikythera
build (BUILD/ak) whose nested images a stand-in for release/assemble.sh
makes: each assembled file names the SHA-256 of every part it was given,
so the test can see which parts went in, signed or not.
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
                 sbverify="sbverify", aws=None, assemble="")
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

    def write_ak(self, images, **over):
        (self.build / "ak").mkdir(exist_ok=True)
        m = {"format": 1, "repository": "antikythera", "fleet": "test", "epoch": 1767225600,
             "profile": "e" * 64, "images": images, "toolchain": {}, **over}
        (self.build / "ak" / "build-manifest.json").write_text(json.dumps(m))

    def test_antikythera_build_must_match(self):
        self.write_build([self.image("discovery", "discovery", "d.efi")])
        hull = self.image("hull", "hull", "hull/hull.efi")
        self.write_ak([hull], profile="f" * 64)
        self.refused("antikythera's build was made from another profile")
        self.write_ak([hull], epoch=1)
        self.refused("antikythera's build has epoch 1")
        self.write_ak([hull], repository="kythira")
        self.refused("is not antikythera's")
        self.write_ak([self.image("hull", "card", "hull/hull.efi")])
        self.refused("antikythera's hull: kind card, not hull")
        self.write_ak([self.image("tenant", "hull", "t.efi")])
        self.refused("antikythera's tenant: not an image this stage signs")
        self.write_ak([hull, hull])
        self.refused("listed twice")

    def test_antikythera_assembled_images_need_their_parts(self):
        self.write_build([self.image("discovery", "discovery", "d.efi")])
        self.write_ak([self.image("card", "card", "assembled/card/card.img")])
        self.refused("antikythera's card: not marked assemble")
        self.write_ak([self.image("hull", "hull", "hull/hull.efi", assemble=True)])
        self.refused("antikythera's hull: marked assemble, but it is built")
        self.write_ak([self.image("card", "card", "assembled/card/card.img", assemble=True)])
        self.refused("card is listed without both its UKIs")
        self.write_ak([self.image("hull", "hull", "hull/hull.efi"),
                       self.image("installer", "installer", "assembled/installer/installer.efi",
                                  assemble=True)])
        self.refused("installer is listed without hull and the helm guest")
        self.write_ak([self.image("installer-r640", "installer", "assembled/x/installer.efi",
                                  assemble=True)])
        self.refused("assembled/x/installer.efi is not assembled/installer-r640/<file>")

    def test_installer_is_antikythera_only(self):
        self.write_build([self.image("installer", "installer", "i.efi")])
        self.refused("kind installer is not signed here")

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


FAKE_ASSEMBLE = r"""
import hashlib, json, pathlib, sys
STUB = pathlib.Path("/usr/lib/systemd/boot/efi/linuxx64.efi.stub")
args = sys.argv[1:]
build = out = signed = None
svms = []
while args:
    a = args.pop(0)
    if a == "--build": build = pathlib.Path(args.pop(0))
    elif a == "--out": out = pathlib.Path(args.pop(0))
    elif a == "--signed": signed = pathlib.Path(args.pop(0))
    elif a == "--service-vm": svms.append((args.pop(0), args.pop(0), args.pop(0)))
    else: sys.exit(f"fake assemble: {a}?")
def part(name, unsigned):
    if signed is not None and (signed / name).is_file():
        return (signed / name).read_bytes()
    return (build / unsigned).read_bytes()
def make(rel, parts, efi):
    names = {k: hashlib.sha256(v).hexdigest() for k, v in parts.items()}
    p = out / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    if efi:
        tail = json.dumps(names, sort_keys=True).encode()
        p.write_bytes(STUB.read_bytes() + tail + b"\0" * (-len(tail) % 512))
        (p.parent / "pcr11").write_text(hashlib.sha256(p.read_bytes()).hexdigest() + "\n")
    else:
        p.write_bytes(json.dumps(names, sort_keys=True).encode())
make("hull-storage/hull-storage.efi",
     {"storage-vm.raw.akhi.raw": part("storage-vm.raw.akhi.raw",
                                      "storage-vm/storage-vm.raw.akhi.raw")}, True)
inst = {"hull.efi": part("hull.efi", "hull/hull.efi"),
        "helm-guest.raw.akhi.raw": part("helm-guest.raw.akhi.raw",
                                        "helm-guest/helm-guest.raw.akhi.raw")}
for service, image, descriptor in svms:
    inst[f"service-vm-{service}.raw"] = pathlib.Path(image).read_bytes()
    inst[f"service-vm-{service}.raw.akhi.raw"] = pathlib.Path(descriptor).read_bytes()
# One installer per server model.
# The test's two are the same bytes, which publish as one object.
for model in ("installer", "installer-r640"):
    make(f"{model}/installer.efi", inst, True)
make("card/card.img", {"uki-a.efi": part("uki-a.efi", "card/uki-a.efi"),
                       "uki-b.efi": part("uki-b.efi", "card/uki-b.efi"),
                       "root.img": (build / "card/root.img").read_bytes()}, False)
"""


@unittest.skipUnless(AK_BIN and STUB.is_file() and shutil.which("sbverify"),
                     "needs KYTHIRA_AK_BIN, systemd's EFI stub and sbverify")
class AntikytheraTest(EndToEndTest):
    """antikythera's images, the nested ones made by a stand-in assemble."""

    def setUp(self):
        super().setUp()
        ak = self.build / "ak"
        stub = STUB.read_bytes()
        files = {"hull/hull.efi": stub + b"\1" * 512,
                 "helm-guest/helm-guest.raw": b"\x7fELF" + b"\x33" * 5000,
                 "helm-guest/helm-guest.raw.akhi.raw": b"unsigned descriptor h",
                 "storage-vm/storage-vm.raw": b"\x7fELF" + b"\x44" * 6000,
                 "storage-vm/storage-vm.raw.akhi.raw": b"unsigned descriptor s",
                 "card/uki-a.efi": stub + b"\2" * 512, "card/uki-b.efi": stub + b"\3" * 512,
                 "card/root.img": b"\x55" * 4096}
        for f, b in files.items():
            (ak / f).parent.mkdir(parents=True, exist_ok=True)
            (ak / f).write_bytes(b)
        self.fake = self.tmp / "fake_assemble.py"
        self.fake.write_text(FAKE_ASSEMBLE)
        self.assemble = f"{sys.executable} -I {self.fake}"
        # The build's assembled entries: the stand-in over the unsigned parts.
        subprocess.run([sys.executable, "-I", str(self.fake), "--build", str(ak), "--out",
                        str(ak / "assembled")], check=True)

        def img(name, kind, file, pcr, assemble=False):
            data = (ak / file).read_bytes()
            return {"name": name, "kind": kind, "service": None, "file": file,
                    "size": len(data), "sha256": sha(data), "pcr": pcr, "assemble": assemble}
        self.ak_images = [
            img("storage-vm", "storage-vm", "storage-vm/storage-vm.raw",
                {"pcr13-digest": sha(files["storage-vm/storage-vm.raw"])}),
            img("helm-guest", "helm-guest", "helm-guest/helm-guest.raw",
                {"pcr13-digest": sha(files["helm-guest/helm-guest.raw"])}),
            img("hull", "hull", "hull/hull.efi", {"pcr11": "4" * 64}),
            img("card-uki-a", "card-uki", "card/uki-a.efi", {"pcr11": "5" * 64}),
            img("card-uki-b", "card-uki", "card/uki-b.efi", {"pcr11": "6" * 64}),
            img("card-root", "card-root", "card/root.img", {}),
            img("hull-storage", "hull", "assembled/hull-storage/hull-storage.efi", {}, True),
            img("installer", "installer", "assembled/installer/installer.efi", {}, True),
            img("installer-r640", "installer", "assembled/installer-r640/installer.efi", {},
                True),
            img("card", "card", "assembled/card/card.img", {}, True)]
        self.write_ak_manifest()

    def write_ak_manifest(self):
        m = {"format": 1, "repository": "antikythera", "fleet": "test", "epoch": 1767225600,
             "profile": "e" * 64, "images": self.ak_images, "toolchain": {"cc": "gcc-14"},
             "assemble": ["card", "hull-storage", "installer"]}
        (self.build / "ak" / "build-manifest.json").write_text(json.dumps(m))

    def args(self, **over):
        return super().args(**{"assemble": self.assemble, **over})

    def sign(self, **over):
        return sign_release.sign_release(self.args(**{**self.keys, **over}), self.profile,
                                         log=lambda m: 0)

    def test_signs_in_order_and_publishes(self):
        entry = self.sign()
        out = self.tmp / "out"
        by_name = {e["name"]: e for e in entry["images"]}
        self.assertEqual([e["name"] for e in entry["images"]][4:],
                         ["storage-vm", "helm-guest", "hull", "hull-storage", "card"])
        self.assertEqual(by_name["hull"]["kind"], "hull")
        self.assertEqual(by_name["hull-storage"]["kind"], "hull")
        self.assertEqual(by_name["card"]["kind"], "card")
        # Six more UKIs Secure Boot signed (hull, two card UKIs,
        # hull-storage, two installers); five more packed images.
        self.assertEqual(entry["signing"]["calls"], {"image": 6 + 10, "db": 3 + 6})
        descriptor = {n: (out / "images" / by_name[n]["digest"] / "descriptor").read_bytes()
                      for n in ("storage-vm", "helm-guest")}
        hull_signed = (out / "images" / by_name["hull"]["digest"] / "data").read_bytes()
        self.assertNotEqual(sha(hull_signed), self.ak_images[2]["sha256"])

        def parts(data):
            return json.loads(data[len(STUB.read_bytes()):].split(b"\0", 1)[0])
        # hull-storage holds the storage VM's signed descriptor.
        hs = (out / "images" / by_name["hull-storage"]["digest"] / "data").read_bytes()
        self.assertEqual(parts(hs), {"storage-vm.raw.akhi.raw": sha(descriptor["storage-vm"])})
        # Its PCR 11 is the signed assembly's (assemble.sh's pcr11), not
        # the unsigned build's.
        unsigned = (self.build / "ak" / "assembled" / "hull-storage" / "pcr11").read_text()
        self.assertRegex(by_name["hull-storage"]["pcr11"], "^[0-9a-f]{64}$")
        self.assertNotEqual(by_name["hull-storage"]["pcr11"], unsigned.split()[0])
        # The installer: signed hull.efi, the signed descriptors, and
        # kythira's service VM with its signed descriptor; in boot/.
        (ipxe, inst, inst2) = entry["boot"]
        self.assertEqual((inst["kind"], inst["file"]), ("installer", "installer.efi"))
        self.assertEqual((inst2["kind"], inst2["name"]), ("installer", "installer-r640"))
        data = (out / "boot" / inst["digest"] / "installer.efi").read_bytes()
        svm = by_name["service-vm-khold"]
        self.assertEqual(parts(data), {
            "hull.efi": sha(hull_signed),
            "helm-guest.raw.akhi.raw": sha(descriptor["helm-guest"]),
            "service-vm-khold.raw": svm["digest"],
            "service-vm-khold.raw.akhi.raw": svm["descriptor_sha256"]})
        cert = self.tmp / "db.pem"
        cert.write_text(self.profile["db-cert"])
        for f in (out / "boot" / inst["digest"] / "installer.efi",
                  out / "images" / by_name["hull-storage"]["digest"] / "data",
                  out / "images" / by_name["hull"]["digest"] / "data"):
            p = subprocess.run(["sbverify", "--cert", str(cert), str(f)], capture_output=True)
            self.assertEqual(p.returncode, 0, p.stderr)
        # The card container holds the two Secure Boot signed UKIs.
        card = json.loads((out / "images" / by_name["card"]["digest"] / "data").read_bytes())
        for slot in ("a", "b"):
            self.assertNotEqual(card[f"uki-{slot}.efi"],
                                sha((self.build / "ak" / "card" / f"uki-{slot}.efi").read_bytes()))
        self.assertEqual(card["root.img"], sha(b"\x55" * 4096))
        self.assertEqual(entry["antikythera_toolchain"], {"cc": "gcc-14"})
        # publish.py takes it as it is, signatures checked.
        publish.verify_signatures(out, publish.load_release(out),
                                  str(pathlib.Path(AK_BIN) / "ak-image-sign"),
                                  self.profile["image-keys"])
        result = publish.publish(out, publish.DirStore(self.tmp / "store"), None, "images", "",
                                 lambda m: 0)
        self.assertEqual(result["number"], 1)
        self.assertTrue((self.tmp / "store" / "v1" / "boot" / inst["digest"] /
                         "installer.efi").is_file())

    def test_another_builder_is_refused(self):
        # The unsigned assembly here is not the build's: another builder.
        self.ak_images[9]["sha256"] = "0" * 64
        self.write_ak_manifest()
        with self.assertRaisesRegex(sign_release.SignReleaseError,
                                    "card: assembled again unsigned it is not the build's"):
            self.sign()

    def test_assemble_is_required_and_its_failure_reported(self):
        with self.assertRaisesRegex(sign_release.SignReleaseError, "--assemble is required"):
            self.sign(assemble="")
        with self.assertRaisesRegex(sign_release.SignReleaseError, "assemble.sh failed"):
            self.sign(assemble="false", out=str(self.tmp / "out2"))


if __name__ == "__main__":
    unittest.main()
