#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""releases/audit_signs.py (.kiro/specs/image-release-pipeline/ task 9)
against fake_aws.py's stand-in for `aws cloudtrail lookup-events`."""

import io
import json
import os
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import audit_signs  # noqa: E402

IMAGE = "arn:aws:kms:us-east-1:111122223333:key/image-0001"
DB = "arn:aws:kms:us-east-1:111122223333:key/db-0001"
OTHER = "arn:aws:kms:us-east-1:111122223333:key/someone-elses"


def event(when, arn):
    detail = {"eventTime": when, "eventName": "Sign", "resources": [{"ARN": arn}]}
    return {"EventName": "Sign", "EventTime": when, "EventSource": "kms.amazonaws.com",
            "Resources": [{"ResourceType": "AWS::KMS::Key", "ResourceName": arn}],
            "CloudTrailEvent": json.dumps(detail)}


class AuditTest(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(prefix="audit-signs-test-")
        self.addCleanup(t.cleanup)
        self.tmp = pathlib.Path(t.name)
        self.ledger = self.tmp / "ledger"
        self.ledger.mkdir()
        self.trail = self.tmp / "trail.json"
        old = {k: os.environ.get(k) for k in ("FAKE_CLOUDTRAIL", "KYTHIRA_AWS_CLI",
                                              "FAKE_KMS_LOG", "FAKE_AWS_LOG")}
        os.environ["FAKE_CLOUDTRAIL"] = str(self.trail)
        os.environ["KYTHIRA_AWS_CLI"] = str(HERE / "fake_aws.py")
        os.environ.pop("FAKE_KMS_LOG", None)
        os.environ.pop("FAKE_AWS_LOG", None)
        self.addCleanup(lambda: [os.environ.pop(k, None) if v is None else
                                 os.environ.__setitem__(k, v) for k, v in old.items()])
        # Release 1 signed 4 descriptor/release records and 1 UKI.
        self.release(1, "2026-12-22T10:00:00Z", "2026-12-22T10:05:00Z", image=4, db=1)
        self.events = [event("2026-12-22T10:01:00Z", DB)] + [
            event(f"2026-12-22T10:0{m}:30Z", IMAGE) for m in (1, 2, 3, 4)]

    def release(self, n, start, end, image, db):
        (self.ledger / str(n)).write_text(json.dumps({
            "number": n, "signing": {"started": start, "finished": end,
                                     "calls": {"image": image, "db": db}}}))

    def run_audit(self, *extra):
        self.trail.write_text(json.dumps(self.events))
        err, out = io.StringIO(), io.StringIO()
        with redirect_stderr(err), redirect_stdout(out):
            rc = audit_signs.main(["--ledger", str(self.ledger), "--key", f"image={IMAGE}",
                                   "--key", f"db={DB}", "--since", "2026-12-21T00:00:00Z",
                                   "--until", "2026-12-28T00:00:00Z", *extra])
        return rc, out.getvalue() + err.getvalue()

    def test_every_signature_accounted_for(self):
        self.events.append(event("2026-12-23T09:00:00Z", OTHER))  # not this fleet's key
        rc, text = self.run_audit()
        self.assertEqual(rc, 0, text)
        self.assertIn("accounted for", text)

    def test_a_signature_outside_every_window_fails(self):
        self.events.append(event("2026-12-24T03:00:00Z", IMAGE))
        rc, text = self.run_audit()
        self.assertEqual(rc, 1)
        self.assertIn("2026-12-24T03:00:00Z: a image key signature no release", text)

    def test_a_window_with_too_many_or_too_few_fails(self):
        self.events.append(event("2026-12-22T10:04:50Z", IMAGE))
        rc, text = self.run_audit()
        self.assertEqual(rc, 1)
        self.assertIn("release 1: 5 image key signatures in its window, 4 recorded", text)
        self.events = self.events[:-2]
        rc, text = self.run_audit()
        self.assertIn("release 1: 3 image key signatures", text)

    def test_a_recorded_exception_accounts_for_its_signatures(self):
        self.events.append(event("2026-12-25T12:00:10Z", DB))
        extra = self.tmp / "extra.json"
        extra.write_text(json.dumps([{"what": "db certificate made through KMS", "key": "db",
                                      "from": "2026-12-25T12:00:00Z",
                                      "to": "2026-12-25T12:01:00Z", "count": 1}]))
        rc, text = self.run_audit("--extra", str(extra))
        self.assertEqual(rc, 0, text)

    def test_paging_is_followed(self):
        # Five events, two per page: all five must be seen.
        rc, _ = self.run_audit()
        self.assertEqual(rc, 0)
        self.events = self.events[:4]
        rc, text = self.run_audit()
        self.assertEqual(rc, 1)

    def test_bad_inputs(self):
        self.assertEqual(audit_signs.main(["--ledger", str(self.ledger), "--key", "image=x",
                                           "--since", "2026-12-21T00:00:00Z"]), 2)
        (self.ledger / "2").write_text(json.dumps({"number": 2}))
        rc, text = self.run_audit()
        self.assertEqual(rc, 2)
        self.assertIn("records no signing window", text)


if __name__ == "__main__":
    unittest.main()
