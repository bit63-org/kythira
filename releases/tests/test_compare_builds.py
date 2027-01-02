#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""releases/compare_builds.py (.kiro/specs/image-release-pipeline/
task 6) over small fake builds."""

import hashlib
import io
import json
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import compare_builds  # noqa: E402


def make_build(root, files, toolchain="cc 13"):
    root = pathlib.Path(root)
    images = []
    for name, data in files.items():
        f = root / name / "image.efi"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(data)
        images.append({"name": name, "kind": "discovery", "service": None,
                       "file": f"{name}/image.efi", "size": len(data),
                       "sha256": hashlib.sha256(data).hexdigest(), "pcr": {"pcr11": "1" * 64}})
    m = {"format": 1, "fleet": "test", "epoch": 1, "profile": "p" * 64, "images": images,
         "toolchain": {"cc": toolchain}}
    (root / "build-manifest.json").write_text(json.dumps(m))
    return m


class CompareTest(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(prefix="compare-builds-test-")
        self.addCleanup(t.cleanup)
        self.a, self.b = pathlib.Path(t.name) / "a", pathlib.Path(t.name) / "b"
        self.out = pathlib.Path(t.name) / "diffs"

    def run_main(self, *extra):
        err, out = io.StringIO(), io.StringIO()
        with redirect_stderr(err), redirect_stdout(out):
            rc = compare_builds.main([str(self.a), str(self.b), *extra])
        return rc, out.getvalue() + err.getvalue()

    def test_identical_builds_match(self):
        make_build(self.a, {"discovery": b"x" * 100, "host": b"y" * 50})
        make_build(self.b, {"discovery": b"x" * 100, "host": b"y" * 50}, toolchain="cc 13 ")
        rc, text = self.run_main()
        self.assertEqual(rc, 0, text)
        self.assertIn("2 images match", text)
        self.assertIn("toolchain differs", text)  # a note, not a failure

    def test_a_differing_image_fails_and_is_named(self):
        make_build(self.a, {"discovery": b"x" * 100, "host": b"y" * 50})
        make_build(self.b, {"discovery": b"x" * 100, "host": b"z" * 50})
        rc, text = self.run_main("--diffoscope", str(self.out))
        self.assertEqual(rc, 1)
        self.assertIn("host: sha256 differ", text)
        self.assertNotIn("discovery:", text)
        self.assertTrue(self.out.is_dir())

    def test_a_manifest_that_lies_is_caught(self):
        make_build(self.a, {"discovery": b"x" * 100})
        make_build(self.b, {"discovery": b"x" * 100})
        (self.b / "discovery" / "image.efi").write_bytes(b"w" * 100)
        rc, text = self.run_main()
        self.assertEqual(rc, 1)
        self.assertIn("B's discovery/image.efi is not its manifest's SHA-256", text)

    def test_inputs_and_image_lists_must_agree(self):
        make_build(self.a, {"discovery": b"x"})
        m = make_build(self.b, {"discovery": b"x", "extra": b"e"})
        rc, text = self.run_main()
        self.assertEqual(rc, 1)
        self.assertIn("extra: only in B", text)
        m["epoch"] = 2
        (self.b / "build-manifest.json").write_text(json.dumps(m))
        rc, text = self.run_main()
        self.assertIn("epoch: 1 != 2", text)

    def test_antikythera_builds_are_compared_too(self):
        for d in (self.a, self.b):
            make_build(d, {"discovery": b"x" * 100})
        make_build(self.a / "ak", {"hull": b"h" * 100, "card": b"c" * 10})
        rc, text = self.run_main()
        self.assertEqual(rc, 1)
        self.assertIn("antikythera's build only in A", text)
        make_build(self.b / "ak", {"hull": b"h" * 100, "card": b"C" * 10})
        rc, text = self.run_main("--diffoscope", str(self.out))
        self.assertEqual(rc, 1)
        self.assertIn("ak/card: sha256 differ", text)
        self.assertNotIn("ak/hull:", text)
        make_build(self.b / "ak", {"hull": b"h" * 100, "card": b"c" * 10})
        rc, text = self.run_main()
        self.assertEqual(rc, 0, text)
        self.assertIn("3 images match", text)

    def test_bad_input_is_a_usage_error(self):
        make_build(self.a, {"discovery": b"x"})
        self.b.mkdir()
        (self.b / "build-manifest.json").write_text("{")
        self.assertEqual(self.run_main()[0], 2)
        make_build(self.b, {"discovery": b"x"})
        (self.b / "discovery" / "image.efi").unlink()
        self.assertEqual(self.run_main()[0], 2)


if __name__ == "__main__":
    unittest.main()
