#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Compares the same clients' runs against real AWS and against Kythira
(layers_on_aws.sh, .kiro/specs/dynamodb-independent-layers/ task 10).

Reads <client>.upstream.jsonl from both directories, the DynamoDB and
Streams exchanges the recording stub passed on, and for each client:

  * fails unless both sides saw the same outcomes: the same operations
    answered 200, and the same refusals by operation and error type. How
    often each happened is not compared, since waiters and retries poll
    as long as the service takes. Refusals that only timing produces are
    left out: DescribeTable's ResourceNotFoundException (a waiter that
    asked before a create or after a delete finished), CreateTable's
    ResourceInUseException (an SDK resending a create that landed), and
    the refusals AWS gives while it applies tags asynchronously
    (TagResource and UntagResource LimitExceededException, DeleteTable
    ResourceInUseException), which the clients retry;
  * lists, without failing, the response members one side sent for an
    operation and the other never did, since AWS adds members (for
    example WarmThroughput) that a client may ignore.

Writes DIR_B/compare.md and prints it.

Usage: compare_runs.py AWS_DIR KYTHIRA_DIR CLIENT...
"""

import json
import os
import sys

TIMING_ONLY = {
    ("DescribeTable", "ResourceNotFoundException"),
    ("CreateTable", "ResourceInUseException"),
    ("TagResource", "LimitExceededException"),
    ("UntagResource", "LimitExceededException"),
    ("DeleteTable", "ResourceInUseException"),
}


def short_type(response):
    return str(response.get("__type", "")).rpartition("#")[2]


def load(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def outcomes(records):
    out = set()
    members = {}
    for r in records:
        op, status, resp = r["operation"], r["status"], r["response"]
        if status == 200:
            out.add((op, "200"))
            if isinstance(resp, dict):
                members.setdefault(op, set()).update(resp)
        elif (op, short_type(resp)) not in TIMING_ONLY:
            out.add((op, "%d %s" % (status, short_type(resp))))
    return out, members


def main(argv):
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    aws_dir, ours_dir, clients = argv[0], argv[1], argv[2:]
    lines = ["# Clients on AWS and on Kythira", ""]
    failed = False
    for client in clients:
        try:
            aws, aws_members = outcomes(load(os.path.join(aws_dir, client + ".upstream.jsonl")))
            ours, our_members = outcomes(load(os.path.join(ours_dir, client + ".upstream.jsonl")))
        except OSError as e:
            lines.append("- %s: FAIL, %s" % (client, e))
            failed = True
            continue
        only_aws, only_ours = sorted(aws - ours), sorted(ours - aws)
        if only_aws or only_ours:
            failed = True
            lines.append("- %s: FAIL, different outcomes" % client)
            for op, what in only_aws:
                lines.append("  - only AWS: %s %s" % (op, what))
            for op, what in only_ours:
                lines.append("  - only Kythira: %s %s" % (op, what))
        else:
            lines.append("- %s: the same %d outcomes" % (client, len(aws)))
        for op in sorted(set(aws_members) & set(our_members)):
            a, o = aws_members[op] - our_members[op], our_members[op] - aws_members[op]
            if a:
                lines.append("  - %s: members only AWS sent: %s" % (op, ", ".join(sorted(a))))
            if o:
                lines.append("  - %s: members only Kythira sent: %s" % (op, ", ".join(sorted(o))))
    text = "\n".join(lines) + "\n"
    with open(os.path.join(ours_dir, "compare.md"), "w", encoding="utf-8") as f:
        f.write(text)
    print(text)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
