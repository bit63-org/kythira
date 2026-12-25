#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Render and lint the AWS CI role's bundle policies.

render: merge the policies/<bundle>.json fragments named by --bundles into
        the one inline policy document provision-oidc-role.sh puts on the
        CI role, and print it.
--check: lint every fragment in policies/ and render all the inline ones
        together, without AWS access. Run by CI on every change.
--managed BUNDLE: print one MANAGED_BUNDLES bundle as its own policy
        document, for the customer-managed policy provision-oidc-role.sh
        attaches to the CI role beside the inline one.
--list-managed LIST: print which of the comma-separated bundles are
        managed.
--detect-bundles FILE: print the bundles a live inline policy document
        (as `aws iam get-role-policy` returns it) already carries, judged by
        the Sids only that bundle contributes. update-ci-role-policy.sh uses
        it so that re-applying the policy keeps exactly the bundles the role
        has, instead of revoking whichever one the operator forgot to list.

Merging drops a statement whose Sid an earlier bundle already contributed,
provided the two are identical. The EC2 bundles share their tagging
statements (Ec2TagOnCreate, Ec2TagExistingNonInstanceResources) so that each
bundle stays self-contained for provision-developer-user.sh, which attaches
one managed policy per bundle. IAM rejects duplicate Sids in one document,
and the role's inline policy has 10,240 characters to share between every
bundle, so the copies must collapse to one. Two different statements under
one Sid is an error: one of them would be silently lost.

Merging also drops, from an unconditioned `Resource: "*"` Allow statement,
every action an earlier such statement already grants (most bundles list
ec2:DescribeInstances and friends). The union of Allow statements is what
IAM evaluates, so this changes no permission; it only stops the same action
string being paid for once per bundle out of the shared 10,240 characters.
A statement keeps its first action if all of them were duplicates, so its
Sid survives for --detect-bundles.

The lint enforces the rule the README's "Instance actions are tag-scoped"
section explains: no statement may let CI stop, start, terminate, reboot or
retag an EC2 instance without a condition. An unconditioned ec2:CreateTags
on instances defeats every tag condition in every bundle, because CI could
tag someone else's instance into scope and then terminate it. The same
holds for ACM Private CA: acm-pca:TagCertificateAuthority must carry an
aws:ResourceTag condition (README, "The `acm-pca` bundle").
"""

import argparse
import fnmatch
import json
import pathlib
import sys

POLICY_DIR = pathlib.Path(__file__).resolve().parent / "policies"

# IAM's limits, in characters excluding whitespace (IAM does not count it).
ROLE_INLINE_LIMIT = 10240
# provision-developer-user.sh measures the rendered document as-is, so its
# check counts whitespace; mirror that rather than the looser IAM rule.
MANAGED_POLICY_LIMIT = 6144
# Bundles that live in a customer-managed policy of their own on the CI role
# (named <role>-<bundle>) instead of in the shared inline one. The inline
# policy's 10,240 characters ran out in December 2026 at ten bundles; a
# managed policy has 6,144 of its own and a role may carry ten. Only
# dispatch-only real-cloud bundles go here: they are the newest, and none of
# them shares a statement with another bundle, so splitting them out costs
# no duplicate grants. --bundles leaves them out of the inline document and
# --detect-bundles never sees them (it reads the inline policy only).
MANAGED_BUNDLES = frozenset({"dynamodb-layers", "sns-interop"})

# Actions that change an existing instance's state or its tags. Tags matter
# as much as state: every instance condition in policies/ is a tag condition.
INSTANCE_MUTATING_ACTIONS = (
    "ec2:CreateTags",
    "ec2:DeleteTags",
    "ec2:ModifyInstanceAttribute",
    "ec2:ModifyInstanceMetadataOptions",
    "ec2:RebootInstances",
    "ec2:StartInstances",
    "ec2:StopInstances",
    "ec2:TerminateInstances",
)

# ACM Private CA's retagging actions. The acm-pca bundle scopes every per-CA
# action on the kythira:suite tag, so a grant that could add that tag to a CA
# not already carrying it would let CI pull any CA in the account, a
# production one included, into scope.
ACM_PCA_TAGGING_ACTIONS = (
    "acm-pca:TagCertificateAuthority",
    "acm-pca:UntagCertificateAuthority",
)

# Long enough to stand in for any real account id or bucket name when
# measuring the rendered size (S3 names are at most 63 characters).
SAMPLE_ACCOUNT_ID = "123456789012"
SAMPLE_BUCKET = "b" * 63


def as_list(value):
    return value if isinstance(value, list) else [value]


def load_bundle(name, account_id, bucket):
    path = POLICY_DIR / f"{name}.json"
    if not path.is_file():
        valid = " ".join(sorted(p.stem for p in POLICY_DIR.glob("*.json")))
        raise SystemExit(f"ERROR: unknown bundle '{name}' (no {path}); valid bundles: {valid}")
    text = path.read_text().replace("{{ACCOUNT_ID}}", account_id).replace("{{BUCKET}}", bucket)
    return json.loads(text)


def merge(bundles, account_id, bucket):
    by_sid = {}
    statements = []
    for name in bundles:
        for stmt in load_bundle(name, account_id, bucket):
            sid = stmt.get("Sid")
            if sid in by_sid:
                if by_sid[sid][1] != stmt:
                    raise SystemExit(
                        f"ERROR: Sid '{sid}' differs between bundles '{by_sid[sid][0]}' and "
                        f"'{name}'. Shared statements must be identical; rename one otherwise.")
                continue
            if sid:
                by_sid[sid] = (name, stmt)
            statements.append(stmt)
    statements = drop_granted_actions(statements)
    statements.append({"Sid": "StsGetCallerIdentity", "Effect": "Allow",
                       "Action": "sts:GetCallerIdentity", "Resource": "*"})
    return {"Version": "2012-10-17", "Statement": statements}


def is_blanket_allow(stmt):
    """An Allow on every resource with no condition: its actions hold everywhere."""
    return (stmt.get("Effect") == "Allow" and as_list(stmt.get("Resource")) == ["*"]
            and "Action" in stmt and not ({"Condition", "NotResource", "NotAction"} & stmt.keys()))


def drop_granted_actions(statements):
    granted = []
    out = []
    for stmt in statements:
        if not is_blanket_allow(stmt):
            out.append(stmt)
            continue
        actions = as_list(stmt["Action"])
        # IAM action names are case-insensitive and may carry wildcards.
        fresh = [a for a in actions
                 if not any(fnmatch.fnmatchcase(a.lower(), g) for g in granted)]
        granted.extend(a.lower() for a in actions)
        if fresh == actions:
            out.append(stmt)
            continue
        kept = fresh or actions[:1]
        out.append({**stmt, "Action": kept if isinstance(stmt["Action"], list) else kept[0]})
    return out


def compact_len(doc):
    return len(json.dumps(doc, separators=(",", ":")))


def reaches_instances(stmt):
    if "NotResource" in stmt:
        return not any(fnmatch.fnmatchcase("instance/*", r.split(":", 5)[-1])
                       for r in as_list(stmt["NotResource"]) if r.startswith("arn:aws:ec2:"))
    for res in as_list(stmt.get("Resource", [])):
        if res == "*" or (res.startswith("arn:aws:ec2:")
                          and fnmatch.fnmatchcase("instance/x", res.split(":", 5)[-1])):
            return True
    return False


def lint_bundle(name):
    errors = []
    stmts = load_bundle(name, SAMPLE_ACCOUNT_ID, SAMPLE_BUCKET)
    sids = [s.get("Sid") for s in stmts]
    for sid in {s for s in sids if sids.count(s) > 1}:
        errors.append(f"{name}: Sid '{sid}' appears more than once")
    for stmt in stmts:
        if stmt.get("Effect") != "Allow" or "Condition" in stmt or not reaches_instances(stmt):
            continue
        granted = [a for a in INSTANCE_MUTATING_ACTIONS
                   if any(fnmatch.fnmatchcase(a, pat) for pat in as_list(stmt.get("Action", [])))]
        if granted:
            errors.append(
                f"{name}: statement '{stmt.get('Sid')}' grants {', '.join(granted)} on instances "
                f"with no condition. Scope it with an aws:ResourceTag condition (see README).")
    for stmt in stmts:
        if stmt.get("Effect") != "Allow":
            continue
        granted = [a for a in ACM_PCA_TAGGING_ACTIONS
                   if any(fnmatch.fnmatchcase(a, pat) for pat in as_list(stmt.get("Action", [])))]
        keys = [k for cond in stmt.get("Condition", {}).values() for k in cond]
        if granted and not any(k.startswith("aws:ResourceTag/") for k in keys):
            errors.append(
                f"{name}: statement '{stmt.get('Sid')}' grants {', '.join(granted)} without an "
                f"aws:ResourceTag condition, so CI could tag any CA into scope (see README).")
    size = len(json.dumps({"Version": "2012-10-17", "Statement": stmts}))
    if size > MANAGED_POLICY_LIMIT:
        errors.append(f"{name}: renders to {size} characters, over the {MANAGED_POLICY_LIMIT}-"
                      f"character managed policy limit provision-developer-user.sh needs")
    return errors


def own_sids():
    """Map each bundle to the Sids no other bundle contributes."""
    sids = {p.stem: {s.get("Sid") for s in load_bundle(p.stem, SAMPLE_ACCOUNT_ID, SAMPLE_BUCKET)}
            for p in POLICY_DIR.glob("*.json")}
    return {b: own - set().union(*(v for k, v in sids.items() if k != b)) - {None}
            for b, own in sids.items()}


def detect_bundles(policy_path):
    doc = json.loads(pathlib.Path(policy_path).read_text())
    # get-role-policy wraps the document; accept the bare document as well.
    doc = doc.get("PolicyDocument", doc)
    present = {s.get("Sid") for s in as_list(doc.get("Statement", []))}
    return sorted(b for b, own in own_sids().items() if own & present)


def check():
    every = sorted(p.stem for p in POLICY_DIR.glob("*.json"))
    errors = [e for b in every for e in lint_bundle(b)]
    errors += [f"{b}: listed in MANAGED_BUNDLES but there is no policies/{b}.json"
               for b in sorted(MANAGED_BUNDLES - set(every))]
    bundles = [b for b in every if b not in MANAGED_BUNDLES]
    # --detect-bundles can only see a bundle that has a Sid of its own.
    errors += [f"{b}: every Sid is shared with another bundle, so --detect-bundles cannot "
               f"tell whether a role carries it; give one statement a bundle-specific Sid"
               for b, own in sorted(own_sids().items()) if not own]
    try:
        size = compact_len(merge(bundles, SAMPLE_ACCOUNT_ID, SAMPLE_BUCKET))
    except SystemExit as exc:
        errors.append(str(exc))
    else:
        print(f"all {len(bundles)} inline bundles merged: {size} of {ROLE_INLINE_LIMIT} "
              f"characters; managed on their own: {', '.join(sorted(MANAGED_BUNDLES)) or 'none'}")
        if size > ROLE_INLINE_LIMIT:
            errors.append(f"every bundle together renders to {size} characters, over the role "
                          f"inline policy limit of {ROLE_INLINE_LIMIT}")
    for e in errors:
        print(f"::error::{e}", file=sys.stderr)
    return 1 if errors else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="lint every bundle and exit")
    parser.add_argument("--bundles", help="comma-separated bundle names")
    parser.add_argument("--account-id", default=SAMPLE_ACCOUNT_ID)
    parser.add_argument("--bucket", default="")
    parser.add_argument("--detect-bundles", metavar="FILE",
                        help="print the bundles the policy document in FILE carries")
    parser.add_argument("--managed", metavar="BUNDLE",
                        help="print one managed bundle as its own policy document")
    parser.add_argument("--list-managed", metavar="LIST",
                        help="print which of the comma-separated bundles are managed")
    args = parser.parse_args()
    if args.check:
        return check()
    if args.list_managed is not None:
        print(",".join(b for b in args.list_managed.split(",") if b in MANAGED_BUNDLES))
        return 0
    if args.managed:
        if args.managed not in MANAGED_BUNDLES:
            raise SystemExit(f"ERROR: '{args.managed}' is an inline bundle, not a managed one")
        doc = merge([args.managed], args.account_id, args.bucket)
        if len(json.dumps(doc)) > MANAGED_POLICY_LIMIT:
            raise SystemExit(f"ERROR: '{args.managed}' renders over the "
                             f"{MANAGED_POLICY_LIMIT}-character managed policy limit")
        print(json.dumps(doc))
        return 0
    if args.detect_bundles:
        print(",".join(detect_bundles(args.detect_bundles)))
        return 0
    if not args.bundles:
        parser.error("--bundles is required unless --check is given")
    doc = merge([b for b in args.bundles.split(",") if b and b not in MANAGED_BUNDLES],
                args.account_id, args.bucket)
    size = compact_len(doc)
    if size > ROLE_INLINE_LIMIT:
        raise SystemExit(f"ERROR: the merged policy is {size} characters, over IAM's "
                         f"{ROLE_INLINE_LIMIT}-character role inline policy limit")
    print(json.dumps(doc))
    return 0


if __name__ == "__main__":
    sys.exit(main())
