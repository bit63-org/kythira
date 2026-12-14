#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Offline tests of the S3 AWS interop bundle's pure parts (interop.py):
the event record comparison, the s3-tests comparison, the cost estimate,
the s3-tests configuration, the tree digest and the notification
configuration's retry. Nothing here reaches AWS
or needs boto3."""

import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "tests", "conformance"))
import interop  # noqa: E402
import layout  # noqa: E402

RECORD = {
    "eventVersion": "2.1", "eventSource": "aws:s3", "eventName": "ObjectCreated:Put",
    "s3": {"bucket": {"name": "b", "arn": "arn:aws:s3:::b"},
           "object": {"key": "k", "size": 3, "eTag": "e", "sequencer": "0A"}},
    "responseElements": {"x-amz-request-id": "r"},
}


def junit(cases):
    xml = ['<?xml version="1.0"?><testsuites><testsuite>']
    for name, result in cases:
        inner = {"fail": "<failure/>", "error": "<error/>", "skip": "<skipped/>"}.get(result, "")
        xml.append(f'<testcase classname="s3tests" name="{name}">{inner}</testcase>')
    xml.append("</testsuite></testsuites>")
    f = tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False)
    f.write("".join(xml))
    f.close()
    return f.name


class RecordShape(unittest.TestCase):
    def test_key_paths_walk_dicts_and_lists(self):
        paths = interop.key_paths({"a": {"b": 1}, "l": [{"c": 2}, {"d": 3}]})
        self.assertEqual(paths, {"a", "a.b", "l", "l[].c", "l[].d"})

    def test_same_shape_differs_in_nothing(self):
        other = json.loads(json.dumps(RECORD))
        other["s3"]["object"]["key"] = "another"
        self.assertEqual(interop.compare_records(RECORD, other), ([], []))

    def test_missing_and_extra_fields(self):
        kythira = json.loads(json.dumps(RECORD))
        del kythira["s3"]["object"]["sequencer"]
        kythira["s3"]["object"]["versionId"] = "v"
        missing, extra = interop.compare_records(RECORD, kythira)
        self.assertEqual(missing, ["s3.object.sequencer"])
        self.assertEqual(extra, ["s3.object.versionId"])


class S3TestsComparison(unittest.TestCase):
    def test_results_skip_skipped_and_fail_on_error(self):
        path = junit([("t1", "pass"), ("t2", "fail"), ("t3", "skip"), ("t4", "error"),
                      ("t1", "pass")])
        self.assertEqual(interop.results_of(path), {"t1": "pass", "t2": "fail", "t4": "fail"})

    def test_a_setup_error_after_a_pass_fails_the_test(self):
        path = junit([("t1", "pass"), ("t1", "error")])
        self.assertEqual(interop.results_of(path), {"t1": "fail"})

    def test_groups(self):
        aws = {"a": "pass", "b": "pass", "c": "fail", "d": "fail", "only_aws": "pass"}
        kyt = {"a": "pass", "b": "fail", "c": "pass", "d": "fail", "only_k": "fail"}
        md = interop.compare_s3tests(aws, kyt)
        self.assertIn("| Ran on both | 4 |", md)
        self.assertIn("| Both pass | 1 |", md)
        self.assertIn("| S3 passes, Kythira fails | 1 |", md)
        self.assertIn("| Kythira passes, S3 fails | 1 |", md)
        self.assertIn("| Both fail | 1 |", md)
        self.assertIn("| Ran on S3 only | 1 |", md)
        self.assertIn("### S3 passes, Kythira fails\n\n- `b`", md)


class Cost(unittest.TestCase):
    def test_upper_bound_is_small(self):
        md, total = interop.cost_estimate(0, 7200, kms_keys=1)
        self.assertLess(total, 0.5)
        self.assertIn("KMS keys (1 for 2 h)", md)

    def test_partial_hours_round_up(self):
        _, one = interop.cost_estimate(0, 10, kms_keys=1)
        _, two = interop.cost_estimate(0, 3601, kms_keys=1)
        self.assertGreater(two, one)


class Config(unittest.TestCase):
    def test_s3tests_conf_names_both_users(self):
        with tempfile.TemporaryDirectory() as d:
            users = os.path.join(d, "users.json")
            with open(users, "w") as f:
                json.dump({w: {"user": f"p-{w}", "access_key": f"AK{w}", "secret_key": f"SK{w}",
                               "canonical_id": f"cid-{w}"} for w in ("main", "alt")}, f)
            out = os.path.join(d, "conf")
            interop.s3tests_conf(users, "kyt-s3i-42", out)
            text = open(out).read()
            self.assertEqual(oct(os.stat(out).st_mode & 0o777), "0o600")
        self.assertIn("host = s3.amazonaws.com", text)
        self.assertIn("bucket prefix = kyt-s3i-42-{random}-", text)
        self.assertIn("[s3 main]\ndisplay_name = cid-main", text)
        self.assertIn("access_key = AKalt", text)
        for section in ("[iam]", "[iam root]", "[iam alt root]", "[s3 tenant]"):
            self.assertIn(section, text)

    def test_tree_digest_is_relative(self):
        with tempfile.TemporaryDirectory() as d:
            interop.make_tree(d)
            digest = interop.tree_digest(d)
        self.assertIn(os.path.join("big", "nine-mib.bin"), digest)
        self.assertIn(os.path.join("names", "with blank.txt"), digest)
        self.assertEqual(len(digest), 7)

    def test_layout_extra_env(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("# outbound\nKYTHIRA_S3_REGION=us-east-1\n\nKYTHIRA_S3_X=a=b\n")
        os.environ["KYTHIRA_LAYOUT_ENV_FILE"] = f.name
        try:
            self.assertEqual(layout.extra_env(),
                             {"KYTHIRA_S3_REGION": "us-east-1", "KYTHIRA_S3_X": "a=b"})
        finally:
            del os.environ["KYTHIRA_LAYOUT_ENV_FILE"]
        self.assertEqual(layout.extra_env(), {})


class FakeClientError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.response = {"Error": {"Code": code, "Message": message}}


class FakeS3:
    def __init__(self, errors):
        self.errors, self.calls = list(errors), 0

    def put_bucket_notification_configuration(self, **kwargs):
        self.calls += 1
        if self.errors:
            raise self.errors.pop(0)


class FakeSqs:
    def get_queue_attributes(self, **kwargs):
        return {"Attributes": {"Policy": "{}"}}


STATE = {"queue_arn": "arn:aws:sqs:us-east-1:1:q", "queue_url": "https://q"}
UNVALIDATED = "Unable to validate the following destination configurations"


class NotificationConfig(unittest.TestCase):
    def test_retries_until_the_queue_policy_spreads(self):
        s3 = FakeS3([FakeClientError("InvalidArgument", UNVALIDATED)] * 2)
        interop.put_notification_config(s3, "b", STATE, FakeSqs(), seconds=10, step=0)
        self.assertEqual(s3.calls, 3)

    def test_other_errors_are_not_retried(self):
        s3 = FakeS3([FakeClientError("AccessDenied", "no")])
        with self.assertRaises(FakeClientError):
            interop.put_notification_config(s3, "b", STATE, FakeSqs(), seconds=10, step=0)
        self.assertEqual(s3.calls, 1)

    def test_gives_up_naming_the_policy(self):
        s3 = FakeS3([FakeClientError("InvalidArgument", UNVALIDATED)] * 100)
        with self.assertRaisesRegex(RuntimeError, "the queue's policy is '{}'"):
            interop.put_notification_config(s3, "b", STATE, FakeSqs(), seconds=0, step=0)


if __name__ == "__main__":
    unittest.main()
