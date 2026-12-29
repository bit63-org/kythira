#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""The weekly signing audit (.kiro/specs/image-release-pipeline/
Requirement 8.4, task 9): every signature a fleet's keys made must be
one the release ledger accounts for.

    audit_signs.py --ledger DIR --key image=ARN --key db=ARN
                   --since 2026-12-21T00:00:00Z [--until ...]
                   [--extra FILE] [--region R] [--slack SECONDS]

It lists CloudTrail's `Sign` events in the window through the `aws`
CLI (`cloudtrail lookup-events`, paged; KYTHIRA_AWS_CLI overrides the
binary), keeps those whose resource is one of the fleet's keys, and
matches each to a release whose sign stage ran then: the ledger entry's
`signing` block holds the stage's start and end and how many signatures
each key made. It fails when

  - a Sign event falls in no release's sign window (a signature nobody
    approved: the signal to revoke the key, Requirement 9), or
  - a release's window holds another number of signatures per key than
    its entry records.

Signing outside a release that was approved anyway (the db certificate
made through KMS, the provisioning proof, a sign run that failed before
publishing) is listed in --extra, a JSON file of
{"what", "key", "from", "to", "count"} records kept beside the ledger,
so each is a reviewed exception rather than a gap.

DIR holds the ledger's entries as files (the job copies v1/releases/
from the fleet's store with a read-only credential). The job's role may
only read CloudTrail and the store; it holds no key and no write right.
"""

import argparse
import datetime
import json
import os
import pathlib
import subprocess
import sys

UTC = datetime.timezone.utc


class AuditError(Exception):
    pass


def parse_time(text):
    try:
        t = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except (TypeError, ValueError) as e:
        raise AuditError(f"{text!r} is not an ISO 8601 time") from e
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def iso(t):
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def sign_events(since, until, region=None, aws=None):
    """Every CloudTrail Sign event in [since, until), as (time, key ARNs)."""
    aws = aws or os.environ.get("KYTHIRA_AWS_CLI", "aws")
    out, token = [], None
    while True:
        argv = [aws, "cloudtrail", "lookup-events", "--lookup-attributes",
                "AttributeKey=EventName,AttributeValue=Sign",
                "--start-time", iso(since), "--end-time", iso(until), "--output", "json"]
        if region:
            argv += ["--region", region]
        if token:
            argv += ["--next-token", token]
        try:
            p = subprocess.run(argv, capture_output=True, check=False)
        except FileNotFoundError as e:
            raise AuditError(f"{aws} not found") from e
        if p.returncode != 0:
            raise AuditError(f"cloudtrail lookup-events: "
                             f"{p.stderr.decode(errors='replace').strip()}")
        page = json.loads(p.stdout)
        for e in page.get("Events", []):
            if e.get("EventSource", "kms.amazonaws.com") != "kms.amazonaws.com":
                continue
            arns = {r.get("ResourceName", "") for r in e.get("Resources", [])}
            detail = e.get("CloudTrailEvent")
            if detail:
                d = json.loads(detail)
                arns |= {r.get("ARN", "") for r in d.get("resources", [])}
                when = d.get("eventTime") or e.get("EventTime")
            else:
                when = e.get("EventTime")
            if isinstance(when, (int, float)):
                t = datetime.datetime.fromtimestamp(when, UTC)
            else:
                t = parse_time(str(when))
            out.append((t, {a for a in arns if a}))
        token = page.get("NextToken")
        if not token:
            return out


def load_windows(ledger_dir, extra_path, slack):
    """(label, key role, start, end, expected count) for every release
    and every recorded exception."""
    windows = []
    for f in sorted(pathlib.Path(ledger_dir).iterdir()):
        if not f.is_file():
            continue
        try:
            entry = json.loads(f.read_text())
        except ValueError as e:
            raise AuditError(f"ledger {f.name}: {e}") from e
        s = entry.get("signing")
        if not s:
            raise AuditError(f"ledger {f.name}: release {entry.get('number')} records no "
                             "signing window")
        start = parse_time(s["started"]) - slack
        end = parse_time(s["finished"]) + slack
        for role, n in s.get("calls", {}).items():
            windows.append((f"release {entry.get('number')}", role, start, end, n))
    if extra_path:
        for i, x in enumerate(json.loads(pathlib.Path(extra_path).read_text())):
            try:
                windows.append((f"exception {i} ({x['what']})", x["key"],
                                parse_time(x["from"]) - slack, parse_time(x["to"]) + slack,
                                int(x["count"])))
            except (KeyError, ValueError, TypeError) as e:
                raise AuditError(f"--extra record {i}: {e}") from e
    return windows


def audit(events, keys, windows):
    """Problems found: an empty list means every signature is accounted for."""
    by_arn = {arn: role for role, arn in keys.items()}
    seen = {i: 0 for i in range(len(windows))}
    problems = []
    for t, arns in sorted(events, key=lambda e: e[0]):
        roles = {by_arn[a] for a in arns if a in by_arn}
        if not roles:
            continue  # another key's signature: not this fleet's
        for role in sorted(roles):
            hits = [i for i, w in enumerate(windows) if w[1] == role and w[2] <= t <= w[3]]
            if not hits:
                problems.append(f"{iso(t)}: a {role} key signature no release or exception "
                                "accounts for")
                continue
            seen[hits[0]] += 1
    for i, (label, role, _, _, n) in enumerate(windows):
        if seen[i] != n:
            problems.append(f"{label}: {seen[i]} {role} key signatures in its window, "
                            f"{n} recorded")
    return problems


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--ledger", required=True, help="a directory of the ledger's entries")
    ap.add_argument("--key", action="append", required=True, metavar="ROLE=ARN",
                    help="a fleet key: image=ARN, db=ARN")
    ap.add_argument("--since", required=True)
    ap.add_argument("--until", help="default: now")
    ap.add_argument("--extra", help="approved signing outside releases (JSON)")
    ap.add_argument("--region")
    ap.add_argument("--slack", type=int, default=300,
                    help="seconds either side of a window (CloudTrail's clock)")
    a = ap.parse_args(argv)
    try:
        keys = {}
        for k in a.key:
            role, _, arn = k.partition("=")
            if role not in ("image", "db") or not arn.startswith("arn:"):
                raise AuditError(f"--key {k}: ROLE=ARN with ROLE image or db")
            keys[role] = arn
        since = parse_time(a.since)
        until = parse_time(a.until) if a.until else datetime.datetime.now(UTC)
        windows = load_windows(a.ledger, a.extra, datetime.timedelta(seconds=a.slack))
        # Only windows that overlap the audit's own count.
        windows = [w for w in windows if w[3] >= since and w[2] <= until]
        problems = audit(sign_events(since, until, a.region), keys, windows)
    except AuditError as e:
        print(f"audit-signs: {e}", file=sys.stderr)
        return 2
    for p in problems:
        print(f"audit-signs: {p}", file=sys.stderr)
    if problems:
        return 1
    print(f"audit-signs: every signature from {iso(since)} to {iso(until)} is accounted for")
    return 0


if __name__ == "__main__":
    sys.exit(main())
