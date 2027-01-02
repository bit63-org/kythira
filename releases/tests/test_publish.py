#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""releases/publish.py (.kiro/specs/image-release-pipeline/ task 8)
against a directory store, the `aws s3api` stand-in in fake_aws.py and
a local stand-in for metal's admin API. What these cannot show is that
Kythira S3 and a real metal node answer the same way; the workflow's
publish job runs against both.
"""

import datetime
import hashlib
import http.server
import json
import os
import pathlib
import sys
import tempfile
import threading
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import publish  # noqa: E402

FAKE_AWS = str(HERE / "fake_aws.py")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def make_release(root, number=1, fleet="test"):
    """A release directory with three images: discovery (also wipe), a
    khold Kythira host image and an S3 service VM; and metal's iPXE
    binary, which is not packed."""
    root = pathlib.Path(root)
    images = []
    for i, (kind, extra) in enumerate([
            ("discovery", {"pcr11": "a" * 64}),
            ("kythira-host", {"role": "khold", "pcr11": "b" * 64}),
            ("service-vm", {"service": "s3_storage", "pcr13_digest": "c" * 64})]):
        data = f"image {i} of release {number}".encode() * 100
        digest = sha(data)
        d = root / "images" / digest
        d.mkdir(parents=True, exist_ok=True)
        objs = {"data": data, "manifest": b"manifest %d" % i,
                "descriptor": b"AKHI%d" % i, "release": b"AKHR%d %d" % (i, number)}
        for name, b in objs.items():
            (d / name).write_bytes(b)
        img = {"kind": kind, "digest": digest, "descriptor_sha256": sha(objs["descriptor"]),
               "release_sha256": sha(objs["release"]), "key_id": 65281, **extra}
        images.append(img)
        if kind == "discovery":
            images.append({**img, "kind": "wipe"})
    ipxe = f"signed snponly.efi of release {number}".encode() * 50
    (root / "boot" / sha(ipxe)).mkdir(parents=True, exist_ok=True)
    (root / "boot" / sha(ipxe) / "snponly.efi").write_bytes(ipxe)
    boot = [{"kind": "ipxe", "name": "ipxe", "digest": sha(ipxe), "file": "snponly.efi",
             "unsigned_sha256": "e" * 64}]
    entry = {"format": 1, "fleet": fleet, "number": number, "kythira": "1" * 40,
             "antikythera": "2" * 40, "profile": "d" * 64, "images": images, "boot": boot,
             "approver": "crawlins", "run": "https://example.invalid/runs/1"}
    (root / "release.json").write_text(json.dumps(entry))
    return entry


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(prefix="publish-test-")
        self.addCleanup(t.cleanup)
        self.tmp = pathlib.Path(t.name)
        self.rel = self.tmp / "rel"
        self.entry = make_release(self.rel)
        self.store_dir = self.tmp / "store"
        self.logged = []

    def log(self, m):
        self.logged.append(m)

    def run_publish(self, store=None, metal=None, rel=None):
        return publish.publish(rel or self.rel, store or publish.DirStore(self.store_dir), metal,
                               "images", "", self.log)


class DirStoreTest(Base):
    def test_writes_every_object_then_the_ledger(self):
        out = self.run_publish()
        for img in self.entry["images"]:
            for name in publish.OBJECTS:
                self.assertTrue((self.store_dir / "v1/images" / img["digest"] / name).is_file())
        ledger = json.loads((self.store_dir / "v1/releases/1").read_text())
        self.assertEqual(ledger, self.entry)
        # release is each image's last object, and the ledger comes last.
        wrote = [m.split("/", 1)[1] for m in self.logged if m.startswith("wrote")]
        self.assertTrue(wrote[-1].endswith("v1/releases/1"))
        per_image = [w for w in wrote if "/images/" in w]
        for i in range(0, len(per_image), 4):
            self.assertEqual([w.rsplit("/", 1)[1] for w in per_image[i:i + 4]],
                             list(publish.OBJECTS))
        self.assertEqual(out["number"], 1)
        self.assertEqual(len(out["releases"]), 4)
        disc = self.entry["images"][0]["digest"]
        ipxe = self.entry["boot"][0]["digest"]
        self.assertTrue((self.store_dir / "v1/boot" / ipxe / "snponly.efi").is_file())
        at = [i for i, w in enumerate(wrote) if w.endswith(f"boot/{ipxe}/snponly.efi")]
        self.assertEqual(len(at), 1)
        self.assertLess(at[0], len(wrote) - 1)
        self.assertEqual(out["metal_settings"], {
            "KYTHIRA_METAL_DISCOVERY_IMAGE": f"{disc} images/v1/images/{disc}/data",
            "KYTHIRA_METAL_WIPE_IMAGE": f"{disc} images/v1/images/{disc}/data",
            "KYTHIRA_METAL_IPXE_BINARY": f"{ipxe} images/v1/boot/{ipxe}/snponly.efi"})

    def test_a_rerun_keeps_everything(self):
        self.run_publish()
        self.logged.clear()
        self.run_publish()
        self.assertTrue(self.logged)
        self.assertTrue(all(m.startswith("kept") for m in self.logged), self.logged)

    def test_an_object_with_other_bytes_fails_before_the_ledger(self):
        img = self.entry["images"][1]
        taken = self.store_dir / "v1/images" / img["digest"] / "manifest"
        taken.parent.mkdir(parents=True)
        taken.write_bytes(b"something else")
        with self.assertRaisesRegex(publish.PublishError, "holds other bytes"):
            self.run_publish()
        self.assertFalse((self.store_dir / "v1/releases/1").exists())

    def test_the_number_comes_from_the_ledger(self):
        rel2 = self.tmp / "rel2"
        make_release(rel2, number=2)
        with self.assertRaisesRegex(publish.PublishError, "release 1 is not in the ledger"):
            self.run_publish(rel=rel2)
        self.run_publish()
        self.run_publish(rel=rel2)
        # An old number again, with other contents, or behind the ledger.
        rel1b = self.tmp / "rel1b"
        make_release(rel1b, number=1, fleet="test")
        entry = json.loads((rel1b / "release.json").read_text())
        entry["approver"] = "someone-else"
        (rel1b / "release.json").write_text(json.dumps(entry))
        with self.assertRaisesRegex(publish.PublishError, "already in the ledger"):
            self.run_publish(rel=rel1b)

    def test_a_number_behind_the_ledger_is_refused(self):
        (self.store_dir / "v1/releases").mkdir(parents=True)
        (self.store_dir / "v1/releases/2").write_text("{}")
        with self.assertRaisesRegex(publish.PublishError, "release 2 is already"):
            self.run_publish()


class ReleaseDirTest(Base):
    def edit(self, fn):
        entry = json.loads((self.rel / "release.json").read_text())
        fn(entry)
        (self.rel / "release.json").write_text(json.dumps(entry))

    def refused(self, pattern):
        with self.assertRaisesRegex(publish.PublishError, pattern):
            publish.load_release(self.rel)

    def test_data_must_be_its_digest(self):
        d = self.rel / "images" / self.entry["images"][1]["digest"]
        (d / "data").write_bytes(b"tampered")
        self.refused("data is not its digest")

    def test_signed_records_must_be_the_ones_named(self):
        d = self.rel / "images" / self.entry["images"][1]["digest"]
        (d / "release").write_bytes(b"another release")
        self.refused("release is not release_sha256")

    def test_every_object_is_there(self):
        (self.rel / "images" / self.entry["images"][3]["digest"] / "manifest").unlink()
        self.refused("manifest missing")

    def test_kinds_services_and_pcrs(self):
        self.edit(lambda e: e["images"][3].update(service="redis"))
        self.refused("service 'redis'")
        self.entry = make_release(self.rel)
        self.edit(lambda e: e["images"][2].update(role="vm_host"))
        self.refused("role is not khold or s3_storage")
        self.entry = make_release(self.rel)
        self.edit(lambda e: e["images"][0].pop("pcr11"))
        self.refused("discovery needs pcr11")
        self.entry = make_release(self.rel)
        self.edit(lambda e: e["images"][0].update(kind="floppy"))
        self.refused("unknown kind")
        self.entry = make_release(self.rel)
        self.edit(lambda e: e["images"].append(dict(e["images"][2])))
        self.refused("listed twice")
        self.entry = make_release(self.rel)
        self.edit(lambda e: e.update(number=0))
        self.refused("positive integer")
        # Wrong JSON types are refusals, not crashes.
        self.entry = make_release(self.rel)
        self.edit(lambda e: e["images"][0].update(digest=["a"], service=["x"]))
        self.refused("digest is not SHA-256 hex")
        self.entry = make_release(self.rel)
        self.edit(lambda e: e["images"][3].update(service={"x": 1}))
        self.refused("service")
        self.entry = make_release(self.rel)
        self.edit(lambda e: e["images"].append("discovery"))
        self.refused("not an object")

    def test_boot_binaries(self):
        ipxe = self.entry["boot"][0]["digest"]
        (self.rel / "boot" / ipxe / "snponly.efi").write_bytes(b"tampered")
        self.refused("boot/.*snponly.efi is not its digest")
        self.entry = make_release(self.rel)
        (self.rel / "boot" / self.entry["boot"][0]["digest"] / "snponly.efi").unlink()
        self.refused("snponly.efi missing")
        self.entry = make_release(self.rel)
        self.edit(lambda e: e["boot"][0].update(kind="grub"))
        self.refused("boot 0: unknown kind")
        self.entry = make_release(self.rel)
        self.edit(lambda e: e["boot"][0].update(file="../../release.json"))
        self.refused("ipxe is published as snponly.efi")
        self.entry = make_release(self.rel)
        self.edit(lambda e: e["boot"].append(dict(e["boot"][0])))
        self.refused("ipxe listed twice")
        self.entry = make_release(self.rel)
        self.edit(lambda e: e.update(boot={"ipxe": 1}))
        self.refused("boot is not a list")
        # A release made before boot binaries were published has none.
        self.entry = make_release(self.rel)
        self.edit(lambda e: e.pop("boot"))
        publish.load_release(self.rel)

    def test_antikythera_kinds(self):
        # antikythera's kvm installer is a boot binary metal has no
        # setting for yet: published, named in no metal setting.
        inst = b"signed installer.efi" * 40
        (self.rel / "boot" / sha(inst)).mkdir(parents=True)
        (self.rel / "boot" / sha(inst) / "installer.efi").write_bytes(inst)
        self.edit(lambda e: e["boot"].append(
            {"kind": "installer", "name": "installer", "digest": sha(inst),
             "file": "installer.efi", "unsigned_sha256": "f" * 64, "pcr11": "9" * 64}))
        out = self.run_publish()
        self.assertTrue((self.store_dir / "v1/boot" / sha(inst) / "installer.efi").is_file())
        self.assertEqual([k for k in out["metal_settings"] if "INSTALLER" in k], [])
        # One installer per server model, each by its name.
        self.edit(lambda e: e["boot"].append({**e["boot"][1], "name": "installer-r640"}))
        publish.load_release(self.rel)
        self.edit(lambda e: e["boot"].append(dict(e["boot"][1])))
        self.refused("installer listed twice")
        self.edit(lambda e: e["boot"][1].update(file="snponly.efi"))
        self.refused("installer is published as installer.efi")
        # A hull image, like the UKIs kythira builds, needs its PCR 11.
        self.entry = make_release(self.rel)
        self.edit(lambda e: e["images"][0].update(kind="hull", pcr11=None))
        self.refused("hull needs pcr11")


class S3StoreTest(Base):
    def setUp(self):
        super().setUp()
        self.s3 = self.tmp / "s3"
        self.calls = self.tmp / "aws.log"
        env = {"FAKE_S3_DIR": str(self.s3), "FAKE_AWS_LOG": str(self.calls)}
        old = {k: os.environ.get(k) for k in [*env, "FAKE_S3_FAIL_PUT", "FAKE_KMS_LOG"]}
        os.environ.update(env)
        os.environ.pop("FAKE_S3_FAIL_PUT", None)
        os.environ.pop("FAKE_KMS_LOG", None)
        self.addCleanup(lambda: [os.environ.pop(k, None) if v is None else
                                 os.environ.__setitem__(k, v) for k, v in old.items()])
        self.store = publish.S3Store("boot-store", "/cell-1/", "http://s3.test:9000",
                                     aws=FAKE_AWS)

    def test_publishes_through_the_cli_with_the_prefix_and_endpoint(self):
        publish.publish(self.rel, self.store, None, "boot-store", "cell-1", self.log)
        self.assertTrue((self.s3 / "boot-store/cell-1/v1/releases/1").is_file())
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
        self.assertTrue(all(c[c.index("--endpoint-url") + 1] == "http://s3.test:9000"
                            for c in calls))
        ledger_put = [c for c in calls if c[1] == "put-object" and
                      c[c.index("--key") + 1].endswith("v1/releases/1")]
        self.assertEqual(len(ledger_put), 1)
        self.assertEqual(ledger_put[0][ledger_put[0].index("--if-none-match") + 1], "*")

    def test_a_ca_bundle_reaches_every_call(self):
        # A fleet's store answers with its own CA's certificate (the lab's
        # Kythira S3), so every call must carry the bundle.
        store = publish.open_store("s3://boot-store/cell-1", "https://s3.test:9000",
                                   str(self.tmp / "store-ca.pem"))
        store.aws = FAKE_AWS
        publish.publish(self.rel, store, None, "boot-store", "cell-1", self.log)
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
        self.assertTrue(calls)
        self.assertTrue(all(c[c.index("--ca-bundle") + 1] == str(self.tmp / "store-ca.pem")
                            for c in calls))

    def test_no_ca_bundle_unless_given(self):
        publish.publish(self.rel, self.store, None, "boot-store", "cell-1", self.log)
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
        self.assertFalse(any("--ca-bundle" in c for c in calls))

    def test_a_failed_put_stops_and_a_rerun_finishes(self):
        img = self.entry["images"][1]
        os.environ["FAKE_S3_FAIL_PUT"] = f"cell-1/v1/images/{img['digest']}/descriptor"
        with self.assertRaisesRegex(publish.PublishError, "InternalError"):
            publish.publish(self.rel, self.store, None, "boot-store", "cell-1", self.log)
        self.assertFalse((self.s3 / "boot-store/cell-1/v1/releases/1").exists())
        os.environ.pop("FAKE_S3_FAIL_PUT")
        publish.publish(self.rel, self.store, None, "boot-store", "cell-1", self.log)
        self.assertTrue((self.s3 / "boot-store/cell-1/v1/releases/1").is_file())

    def test_a_race_for_the_ledger_entry_loses_cleanly(self):
        # Another run takes number 1 between this run's read and its put.
        real_put = self.store.put

        def put(key, data, if_none_match=False):
            if key == "v1/releases/1":
                other = self.s3 / "boot-store/cell-1/v1/releases/1"
                other.parent.mkdir(parents=True, exist_ok=True)
                other.write_text('{"other": true}')
            return real_put(key, data, if_none_match)
        self.store.put = put
        with self.assertRaisesRegex(publish.PublishError, "taken by another run"):
            publish.publish(self.rel, self.store, None, "boot-store", "cell-1", self.log)
        self.assertEqual((self.s3 / "boot-store/cell-1/v1/releases/1").read_text(),
                         '{"other": true}')


class FakeMetal(http.server.BaseHTTPRequestHandler):
    requests = []
    status = 200

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        FakeMetal.requests.append((dict(self.headers), body))
        out = json.dumps({"ImageId": len(FakeMetal.requests), "Existing": False}).encode()
        if FakeMetal.status != 200:
            out = b'{"__type":"ValidationException","message":"no"}'
        self.send_response(FakeMetal.status)
        self.send_header("Content-Type", "application/x-amz-json-1.1")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args):
        pass


class MetalTest(Base):
    CREDS = {"access_key_id": "AKIAPUBLISH", "secret_access_key": "publish-secret"}

    def setUp(self):
        super().setUp()
        FakeMetal.requests, FakeMetal.status = [], 200
        self.server = http.server.HTTPServer(("127.0.0.1", 0), FakeMetal)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def test_put_image_for_each_kythira_host_image_only(self):
        out = self.run_publish(metal=publish.Metal(self.url, "us-east-1", self.CREDS))
        self.assertEqual(len(FakeMetal.requests), 1)
        headers, body = FakeMetal.requests[0]
        self.assertEqual(headers["X-Amz-Target"], "KythiraMetal_20261127.PutImage")
        img = self.entry["images"][2]
        self.assertEqual(json.loads(body), {
            "Name": "test-1-khold", "Role": "khold", "Kind": "linux", "S3Bucket": "images",
            "S3Key": f"v1/images/{img['digest']}/data", "Digest": img["digest"],
            "Pcr11": "b" * 64})
        self.assertEqual(out["metal_images"], [{"name": "test-1-khold", "image_id": 1,
                                                "existing": False}])
        # The signature is the one SigV4 gives for what was sent.
        when = datetime.datetime.strptime(headers["X-Amz-Date"], "%Y%m%dT%H%M%SZ")
        again = publish.sigv4_headers(
            "POST", self.url + "/", {"Content-Type": headers["Content-Type"],
                                     "X-Amz-Target": headers["X-Amz-Target"]},
            body, "metal", "us-east-1", self.CREDS, when)
        self.assertEqual(headers["Authorization"], again["Authorization"])
        self.assertIn("SignedHeaders=content-type;host;x-amz-date;x-amz-target",
                      headers["Authorization"])

    def test_a_refusal_fails_after_the_ledger(self):
        FakeMetal.status = 400
        with self.assertRaisesRegex(publish.PublishError, "HTTP 400"):
            self.run_publish(metal=publish.Metal(self.url, "us-east-1", self.CREDS))
        # The release is published; a re-run only repeats PutImage.
        self.assertTrue((self.store_dir / "v1/releases/1").is_file())


class SigV4Test(unittest.TestCase):
    def test_aws_documented_example(self):
        # The IAM ListUsers example of AWS's Signature Version 4 guide.
        h = publish.sigv4_headers(
            "GET", "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
            {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"}, b"", "iam",
            "us-east-1", {"access_key_id": "AKIDEXAMPLE",
                          "secret_access_key": "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"},
            datetime.datetime(2015, 8, 30, 12, 36, 0))
        self.assertTrue(h["Authorization"].endswith(
            "Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"))


class CliTest(Base):
    def test_cli_writes_the_result(self):
        out = self.tmp / "result.json"
        rc = publish.main([str(self.rel), "--store", f"dir:{self.store_dir}", "--out", str(out)])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out.read_text())["number"], 1)

    def test_next_number_walks_the_ledger(self):
        store = publish.DirStore(self.store_dir)
        self.assertEqual(publish.next_number(store), 1)
        for n in range(1, 12):
            store.put(f"v1/releases/{n}", b"{}")
            self.assertEqual(publish.next_number(store), n + 1)

    def test_cli_next_number(self):
        import contextlib
        import io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(publish.main(["--next-number", "--store", f"dir:{self.store_dir}"]),
                             0)
        self.assertEqual(buf.getvalue(), "1\n")
        self.assertEqual(publish.main([str(self.rel), "--next-number", "--store",
                                       f"dir:{self.store_dir}"]), 1)
        self.assertEqual(publish.main(["--store", f"dir:{self.store_dir}"]), 1)

    def test_cli_refusals(self):
        self.assertEqual(publish.main([str(self.rel), "--store", "ftp://x"]), 1)
        self.assertEqual(publish.main([str(self.rel), "--store", f"dir:{self.store_dir}",
                                       "--image-keys", "1:" + "0" * 64]), 1)
        os.environ.pop("METAL_ACCESS_KEY_ID", None)
        self.assertEqual(publish.main([str(self.rel), "--store", f"dir:{self.store_dir}",
                                       "--metal", "http://127.0.0.1:1"]), 1)


if __name__ == "__main__":
    unittest.main()
