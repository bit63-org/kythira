#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Offline tests of s3_differential.py's normaliser and comparison (task 22).

No network and no boto3: the replay against a layout runs in
s3-module.yml's clients job (run_replay.sh).
"""

import datetime
import io
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import s3_differential as d  # noqa: E402


class FakeError(Exception):
    def __init__(self, response):
        super().__init__("fake")
        self.response = response


class Body:
    def __init__(self, data):
        self.f = io.BytesIO(data)

    def read(self):
        return self.f.read()


class NormaliserTest(unittest.TestCase):
    def norm(self):
        n = d.Normaliser("https://127.0.0.1:9000", ("kythira-diff-1-abc-v", "kythira-diff-1-abc"))
        n.learn("kythira-diff-1-abc", "<prefix>")
        return n

    def test_opaque_ids_are_numbered_by_first_appearance(self):
        n = self.norm()
        a = n.value({"VersionId": "zzz", "UploadId": "u1"})
        b = n.value({"Versions": [{"VersionId": "yyy"}, {"VersionId": "zzz"}]})
        self.assertEqual(a, {"UploadId": "<upload-1>", "VersionId": "<version-1>"})
        self.assertEqual(b, {"Versions": [{"VersionId": "<version-2>"}, {"VersionId": "<version-1>"}]})
        # A request naming a known id records its placeholder.
        self.assertEqual(d.symbolic({"Bucket": "kythira-diff-1-abc", "VersionId": "yyy"}, n),
                         {"Bucket": "<prefix>", "VersionId": "<version-2>"})

    def test_null_version_stays(self):
        self.assertEqual(self.norm().value({"VersionId": "null"}), {"VersionId": "null"})

    def test_volatile_fields_become_placeholders(self):
        n = self.norm()
        got = n.value({"LastModified": datetime.datetime(2026, 1, 1),
                       "Owner": {"ID": "abc", "DisplayName": "me"},
                       "ResponseMetadata": {"RequestId": "r"},
                       "ETag": '"0123"', "ContentLength": 3})
        self.assertEqual(got, {"ContentLength": 3, "ETag": '"0123"', "LastModified": "<time>",
                               "Owner": {"DisplayName": "<owner-name>", "ID": "<owner>"}})

    def test_body_becomes_length_and_digest(self):
        got = self.norm().value({"Body": Body(b"abc")})
        self.assertEqual(got["Body"]["length"], 3)
        self.assertEqual(got["Body"]["sha256"][:8], "ba7816bf")

    def test_virtual_hosted_and_path_style_urls_agree(self):
        n = self.norm()
        aws = n.text("https://kythira-diff-1-abc-v.s3.amazonaws.com/mp/k")
        kythira = n.text("https://127.0.0.1:9000/kythira-diff-1-abc-v/mp/k")
        self.assertEqual(aws, "<endpoint>/<prefix>-v/mp/k")
        self.assertEqual(kythira, aws)

    def test_error_keeps_code_status_and_fields(self):
        e = FakeError({"Error": {"Code": "NoSuchKey", "Message": "gone kythira-diff-1-abc",
                                 "Key": "k", "RequestId": "r", "HostId": "h"},
                       "ResponseMetadata": {"HTTPStatusCode": 404}})
        self.assertEqual(self.norm().error(e), {"error": "NoSuchKey", "status": 404,
                                                "message": "gone <prefix>",
                                                "fields": {"Key": "k"}})

    def test_symbolic_summarises_large_bodies(self):
        n = self.norm()
        self.assertEqual(d.symbolic(b"hi", n), "b64:aGk=")
        big = d.symbolic(b"x" * 100, n)
        self.assertEqual(big["$bytes"], 100)

    def test_bodies_are_reproducible(self):
        import random

        a = d.body_bytes(random.Random(3), 200000)
        b = d.body_bytes(random.Random(3), 200000)
        self.assertEqual(a, b)
        self.assertEqual(len(a), 200000)


class CompareTest(unittest.TestCase):
    def steps(self, response, op="get_object", request=None):
        return [{"op": op, "request": request or {"Key": "k"}, "response": response}]

    def test_equal_runs_pass(self):
        s = self.steps({"ETag": '"1"'})
        self.assertEqual(d.compare(s, s), ([], []))

    def test_a_different_answer_fails(self):
        f, _ = d.compare(self.steps({"ETag": '"1"'}), self.steps({"ETag": '"2"'}))
        self.assertEqual(len(f), 1)
        self.assertIn("ETag", f[0])

    def test_messages_and_fields_are_notes_unless_strict(self):
        a = self.steps({"error": "X", "status": 400, "message": "a", "fields": {"Key": "k"}})
        b = self.steps({"error": "X", "status": 400, "message": "b"})
        f, n = d.compare(a, b)
        self.assertEqual((len(f), len(n)), (0, 2))
        f, n = d.compare(a, b, strict_messages=True)
        self.assertEqual(len(f), 2)

    def test_allowed_differences_are_notes(self):
        a = self.steps({"Contents": [{"Owner": {"DisplayName": "x"}}]}, op="list_objects")
        b = self.steps({"Contents": [{"Owner": {}}]}, op="list_objects")
        allow = [{"op": "list_objects", "path": "Contents[*].Owner.DisplayName", "why": "t"}]
        f, n = d.compare(a, b, allow)
        self.assertEqual((f, len(n)), ([], 1))

    def test_deleted_entries_compare_as_a_set(self):
        a = self.steps({"Deleted": [{"Key": "a"}, {"Key": "b"}]}, op="delete_objects")
        b = self.steps({"Deleted": [{"Key": "b"}, {"Key": "a"}]}, op="delete_objects")
        self.assertEqual(d.compare(a, b), ([], []))

    def test_diverging_requests_stop_the_comparison(self):
        a = self.steps({}, request={"Key": "a"}) + self.steps({"x": 1})
        b = self.steps({}, request={"Key": "b"}) + self.steps({"x": 2})
        f, _ = d.compare(a, b)
        self.assertEqual(len(f), 1)
        self.assertIn("requests diverge", f[0])

    def test_step_counts_must_match(self):
        s = self.steps({})
        f, _ = d.compare(s, s + s)
        self.assertIn("step counts differ", f[-1])


if __name__ == "__main__":
    unittest.main()
