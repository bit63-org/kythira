#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Offline tests of sns_differential.py's normaliser and comparison (no
boto3, no network): the ctest sns_differential_tool."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import sns_differential as d  # noqa: E402

TOPIC = "arn:aws:sns:us-east-1:123456789012:kythira-diff-1-abc-std"
SUB = TOPIC + ":0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"


class FakeError(Exception):
    def __init__(self, code, status, message):
        super().__init__(message)
        self.response = {"Error": {"Code": code, "Message": message},
                         "ResponseMetadata": {"HTTPStatusCode": status}}


def learnt():
    n = d.Normaliser()
    n.learn("kythira-diff-1-abc", "<prefix>")
    n.learn_arn(TOPIC)
    return n


class NormaliserTest(unittest.TestCase):
    def test_account_region_and_prefix_are_replaced(self):
        self.assertEqual(learnt().text(TOPIC), "arn:aws:sns:<region>:<account>:<prefix>-std")

    def test_subscriptions_are_numbered_in_the_order_seen(self):
        n = learnt()
        other = TOPIC + ":11111111-2222-3333-4444-555555555555"
        self.assertEqual(n.text(other), "arn:aws:sns:<region>:<account>:<prefix>-std:<sub-0>")
        self.assertEqual(n.text(SUB), "arn:aws:sns:<region>:<account>:<prefix>-std:<sub-1>")
        self.assertEqual(n.text("see " + other), "see arn:aws:sns:<region>:<account>:<prefix>-std:<sub-0>")

    def test_run_specific_fields_become_placeholders(self):
        got = learnt().value({"MessageId": "m-1", "SequenceNumber": "10000000000000003000",
                              "ResponseMetadata": {"RequestId": "r"}})
        self.assertEqual(got, {"MessageId": "<message-id>", "SequenceNumber": "<sequence>"})

    def test_counts_and_principal_do_not_compare(self):
        got = learnt().value({"Attributes": {"SubscriptionsConfirmed": "3",
                                             "SubscriptionPrincipal": "arn:aws:iam::1:user/x",
                                             "DisplayName": "d"}})
        self.assertEqual(got, {"Attributes": {"SubscriptionsConfirmed": "<count>",
                                              "SubscriptionPrincipal": "<principal>",
                                              "DisplayName": "d"}})

    def test_policies_compare_as_documents(self):
        n = learnt()
        a = n.value({"Policy": '{"b": 1, "a": "%s"}' % TOPIC})
        b = n.value({"Policy": '{ "a" : "%s",\n "b" : 1 }' % TOPIC})
        self.assertEqual(a, b)
        self.assertEqual(a["Policy"]["a"], "arn:aws:sns:<region>:<account>:<prefix>-std")
        self.assertEqual(n.value({"FilterPolicy": "{not json"}), {"FilterPolicy": "{not json"})

    def test_errors_keep_code_status_and_normalised_message(self):
        err = learnt().error(FakeError("NotFound", 404, "Topic does not exist: " + TOPIC))
        self.assertEqual(err, {"error": "NotFound", "status": 404,
                               "message": "Topic does not exist: arn:aws:sns:<region>:<account>:<prefix>-std"})


class CompareTest(unittest.TestCase):
    def step(self, response, op="publish", request=None):
        return {"op": op, "request": request or {"TopicArn": "t"}, "response": response}

    def test_equal_runs_pass(self):
        s = [self.step({"MessageId": "<message-id>"})]
        self.assertEqual(d.compare(s, s), ([], []))

    def test_messages_are_notes_unless_strict(self):
        a = [self.step({"error": "InvalidParameter", "status": 400, "message": "one"})]
        b = [self.step({"error": "InvalidParameter", "status": 400, "message": "two"})]
        failures, notes = d.compare(a, b)
        self.assertEqual(failures, [])
        self.assertEqual(len(notes), 1)
        failures, _ = d.compare(a, b, strict_messages=True)
        self.assertEqual(len(failures), 1)

    def test_a_different_code_fails(self):
        a = [self.step({"error": "InvalidParameter", "status": 400, "message": ""})]
        b = [self.step({"error": "NotFound", "status": 404, "message": ""})]
        failures, _ = d.compare(a, b)
        self.assertEqual(len(failures), 2)

    def test_a_call_iam_refused_the_recorder_is_not_compared(self):
        refused = {"error": "AuthorizationError", "status": 403,
                   "message": "User: x is not authorized to perform: SNS:CreateTopic on "
                              "resource: y because no identity-based policy allows it"}
        a = [self.step(refused, "create_topic")]
        b = [self.step({"error": "InvalidParameter", "status": 400, "message": ""}, "create_topic")]
        failures, notes = d.compare(a, b)
        self.assertEqual(failures, [])
        self.assertEqual(len(notes), 1)
        # A refusal SNS itself makes (a topic policy) still compares.
        a = [self.step({"error": "AuthorizationError", "status": 403, "message": "denied"},
                       "create_topic")]
        failures, _ = d.compare(a, b)
        self.assertEqual(len(failures), 2)

    def test_batch_entries_compare_as_sets(self):
        a = [self.step({"Successful": [{"Id": "e1"}, {"Id": "e0"}]}, "publish_batch")]
        b = [self.step({"Successful": [{"Id": "e0"}, {"Id": "e1"}]}, "publish_batch")]
        self.assertEqual(d.compare(a, b), ([], []))

    def test_diverging_requests_stop_the_comparison(self):
        a = [self.step({}, request={"Message": "a"}), self.step({"x": 1})]
        b = [self.step({}, request={"Message": "b"}), self.step({"x": 2})]
        failures, _ = d.compare(a, b)
        self.assertEqual(len(failures), 1)
        self.assertIn("requests diverge", failures[0])

    def test_allowed_paths_are_notes(self):
        a = [self.step({"Attributes": {"EffectiveDeliveryPolicy": 1}}, "get_topic_attributes")]
        b = [self.step({"Attributes": {"EffectiveDeliveryPolicy": 2}}, "get_topic_attributes")]
        allow = [{"op": "get_topic_attributes", "path": "Attributes.EffectiveDeliveryPolicy",
                  "why": "test"}]
        failures, notes = d.compare(a, b, allow)
        self.assertEqual(failures, [])
        self.assertTrue(notes[0].startswith("allowed "))


if __name__ == "__main__":
    unittest.main()
