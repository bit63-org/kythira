#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""releases/boot_check.py (.kiro/specs/image-release-pipeline/ task 7b):
which images it boots and what it refuses as input. The boots
themselves need QEMU, OVMF and swtpm and run in the release workflow's
sign job, over a real signed release."""

import io
import json
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stderr

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import boot_check  # noqa: E402


def release(root, images, files=True):
    root = pathlib.Path(root)
    for img in images:
        if files:
            d = root / "images" / img["digest"]
            d.mkdir(parents=True, exist_ok=True)
            (d / "data").write_bytes(b"MZ" + img["digest"].encode())
    (root / "release.json").write_text(json.dumps({"images": images}))
    return root


UKI = {"name": "discovery", "digest": "a" * 64, "pcr11": "b" * 64}
VM = {"name": "service-vm-s3", "digest": "c" * 64}


class BootCheckTest(unittest.TestCase):
    def test_boots_only_the_ukis(self):
        with tempfile.TemporaryDirectory() as d:
            got = boot_check.ukis(release(d, [UKI, VM, {**UKI, "name": "wipe"}]))
            self.assertEqual([(n, p.name, pcr) for n, p, pcr in got],
                             [("discovery", "data", "b" * 64)])

    def test_refuses_a_release_without_ukis_or_files(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(boot_check.InputError, "no UKI"):
                boot_check.ukis(release(d, [VM]))
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(boot_check.InputError, "discovery: no"):
                boot_check.ukis(release(d, [UKI], files=False))
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(boot_check.InputError, "release.json"):
                boot_check.ukis(d)

    def test_bad_input_exits_2(self):
        with tempfile.TemporaryDirectory() as d, redirect_stderr(io.StringIO()):
            self.assertEqual(boot_check.main([d, "--db-cert", f"{d}/none.pem",
                                              "--log", f"{d}/log"]), 2)

    def test_the_provisioning_file_is_a_discovery_one(self):
        lines = boot_check.PROVISIONING.splitlines()
        self.assertEqual(lines[0], "kythira-metal-discovery 1")
        self.assertEqual(sorted(x.split(" ", 1)[0] for x in lines[1:]),
                         ["boot_node", "boot_url", "mac"])
        self.assertTrue(boot_check.PROVISIONING.endswith("\n"))


if __name__ == "__main__":
    unittest.main()
