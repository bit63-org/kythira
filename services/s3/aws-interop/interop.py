#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""The S3 AWS interop bundle's steps (.kiro/specs/s3-compatible-storage/
task 22, Requirement 17.5), run by run.sh against Amazon S3 and a Kythira
layout side by side.

usage: interop.py setup    --prefix P --tag T --out state.json
       interop.py users    --prefix P --boundary ARN --out users.json
       interop.py s3tests-conf --users users.json --prefix P --out s3tests.conf
       interop.py checks   --state state.json --kythira URL --ca CA
                           --keys ACCESS:SECRET --out DIR
       interop.py compare-s3tests AWS.xml KYTHIRA.xml --out report.md
       interop.py cleanup  --prefix P --tag T --out leftovers.txt
       interop.py cost     --started S --ended E --kms-keys N --out cost.md

Every resource is named after the run (`P` is `kyt-s3i-<run id>`) or, for
the KMS key, tagged with it, and the role may touch nothing else
(scripts/ci-cloud-credentials/aws/s3-interop/policy.json). `cleanup`
deletes whatever carries the run's name, so it works from any state a
failed run left, and lists in `leftovers.txt` what it could not delete.

The checks compare Kythira with S3 on what clients see:

  sync           `aws s3 sync` up and down against both, a second sync that
                 must copy nothing, and one object with metadata, a content
                 type and a SHA-256 checksum read back with HEAD from both;
  replication    a Kythira bucket replicating to a real S3 bucket: each
                 version reaches S3 with its bytes, metadata, content type
                 and tags, and Kythira says COMPLETED;
  sse-kms        SSE-KMS with a real AWS KMS key, by header and by bucket
                 default, single and multipart: Kythira answers what S3
                 answers and reads its own objects back;
  notifications  a real SQS queue gets a test event and the created and
                 removed events from both, and Kythira's records carry
                 every field S3's do.

The pure parts (the record comparison, the s3-tests comparison, the cost
estimate) have offline tests in test_interop.py.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

REGION = "us-east-1"
TAG_KEY = "kythira:s3-interop"
EVENTS = ["s3:ObjectCreated:*", "s3:ObjectRemoved:*"]

# ---- pure helpers (tested offline) ----------------------------------------


def key_paths(value, prefix=""):
    """Every key path in a JSON value: `a.b`, lists as `a[]`."""
    out = set()
    if isinstance(value, dict):
        for k, v in value.items():
            p = f"{prefix}.{k}" if prefix else k
            out.add(p)
            out |= key_paths(v, p)
    elif isinstance(value, list):
        for v in value:
            out |= key_paths(v, prefix + "[]")
    return out


def compare_records(aws, kythira):
    """S3's event record against Kythira's: (missing, extra) key paths.

    Missing paths (S3 sends them, Kythira does not) are failures; extra
    ones are notes. Values differ by nature (times, ids, regions, the
    bucket), so only the shape is compared here; the caller checks the
    values that must agree."""
    a, k = key_paths(aws), key_paths(kythira)
    return sorted(a - k), sorted(k - a)


def results_of(path):
    """{test: "pass"|"fail"} from a JUnit XML file, skipped tests left out."""
    out = {}
    for tc in ET.parse(path).iter("testcase"):
        if tc.find("skipped") is not None:
            continue
        failed = tc.find("failure") is not None or tc.find("error") is not None
        name = tc.get("name")
        if failed or out.get(name) == "fail":
            out[name] = "fail"
        else:
            out[name] = "pass"
    return out


def compare_s3tests(aws, kythira):
    """Markdown comparing two s3-tests runs, by test.

    The interesting row is "S3 passes, Kythira fails": behaviour S3 has and
    Kythira lacks. "Kythira passes, S3 fails" usually means a test that
    needs something the account refuses (public access is blocked, ACLs are
    off) or a second account the bundle does not have."""
    both = sorted(set(aws) & set(kythira))
    groups = {
        "S3 passes, Kythira fails": [t for t in both if aws[t] == "pass" and kythira[t] == "fail"],
        "Kythira passes, S3 fails": [t for t in both if aws[t] == "fail" and kythira[t] == "pass"],
        "Both fail": [t for t in both if aws[t] == "fail" and kythira[t] == "fail"],
    }
    passed = sum(1 for t in both if aws[t] == "pass" and kythira[t] == "pass")
    lines = ["## s3-tests: Amazon S3 against Kythira (co-located)", "",
             "| | Tests |", "|---|---|", f"| Ran on both | {len(both)} |",
             f"| Both pass | {passed} |"]
    lines += [f"| {g} | {len(ts)} |" for g, ts in groups.items()]
    only_aws = sorted(set(aws) - set(kythira))
    only_k = sorted(set(kythira) - set(aws))
    lines += [f"| Ran on S3 only | {len(only_aws)} |", f"| Ran on Kythira only | {len(only_k)} |"]
    for g, ts in groups.items():
        if ts:
            lines += ["", f"### {g}", ""] + [f"- `{t}`" for t in ts]
    return "\n".join(lines) + "\n"


# Prices in us-east-1 (December 2026): S3 Standard requests, KMS keys and
# requests, SQS requests. Storage is minutes of a few hundred MiB: nothing.
PRICES = {
    "s3_put_per_1000": 0.005,
    "s3_get_per_1000": 0.0004,
    "kms_key_month": 1.0,
    "kms_requests_per_10000": 0.03,
    "sqs_requests_per_million": 0.40,
}


def cost_estimate(started, ended, kms_keys, s3_writes=40000, s3_reads=40000, kms_requests=2000,
                  sqs_requests=2000):
    """An upper bound for one run, as Markdown. The request counts default to
    generous ceilings (s3-tests makes most of them); KMS keys bill by the
    hour until they are scheduled for deletion."""
    hours = max(1, (ended - started + 3599) // 3600)
    rows = [
        ("S3 write requests (ceiling)", s3_writes / 1000 * PRICES["s3_put_per_1000"]),
        ("S3 read requests (ceiling)", s3_reads / 1000 * PRICES["s3_get_per_1000"]),
        (f"KMS keys ({kms_keys} for {hours} h)", kms_keys * hours * PRICES["kms_key_month"] / 730),
        ("KMS requests (ceiling)", kms_requests / 10000 * PRICES["kms_requests_per_10000"]),
        ("SQS requests (ceiling)", sqs_requests / 1e6 * PRICES["sqs_requests_per_million"]),
    ]
    total = sum(c for _, c in rows)
    out = ["## Estimated cost (upper bound)", "", "| Item | USD |", "|---|---|"]
    out += [f"| {n} | {c:.4f} |" for n, c in rows]
    out += [f"| **Total** | **{total:.4f}** |", "",
            f"Run time {ended - started} s. Data out is the downloads to the runner, a few "
            "hundred MiB at most (under $0.03)."]
    return "\n".join(out) + "\n", total


def tree_digest(root):
    """{relative path: sha256} for every file under root."""
    out = {}
    for d, _, files in os.walk(root):
        for f in files:
            p = os.path.join(d, f)
            with open(p, "rb") as fh:
                out[os.path.relpath(p, root)] = hashlib.sha256(fh.read()).hexdigest()
    return out


# ---- AWS and Kythira clients ----------------------------------------------


def boto():
    import boto3  # noqa: F401 - imported here so the offline tests need no boto3
    return boto3


def aws_client(service):
    return boto().client(service, region_name=REGION)


def kythira_client(endpoint, ca, keys):
    from botocore.config import Config

    access, secret = keys.split(":", 1)
    return boto().client("s3", endpoint_url=endpoint, region_name=REGION, verify=ca,
                         aws_access_key_id=access, aws_secret_access_key=secret,
                         aws_session_token=None,
                         config=Config(s3={"addressing_style": "path"},
                                       retries={"max_attempts": 5, "mode": "standard"}))


def make_bucket(s3, name, versioned=False):
    s3.create_bucket(Bucket=name)
    if versioned:
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})


def empty_and_delete(s3, name):
    """Every version and delete marker, every upload, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            items = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                     for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if items:
                s3.delete_objects(Bucket=name, Delete={"Objects": items, "Quiet": True})
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=name):
            for u in page.get("Uploads", []):
                s3.abort_multipart_upload(Bucket=name, Key=u["Key"], UploadId=u["UploadId"])
        s3.delete_bucket(Bucket=name)
    except s3.exceptions.NoSuchBucket:
        pass


# ---- setup, users, cleanup ------------------------------------------------


def setup(prefix, tag, out):
    """The KMS key and the SQS queue the checks use. Buckets are made by
    the checks themselves, so cleanup's prefix sweep covers them."""
    sts = aws_client("sts")
    account = sts.get_caller_identity()["Account"]
    kms = aws_client("kms")
    key = kms.create_key(Description=f"{prefix}: Kythira S3 interop (deleted after the run)",
                         Tags=[{"TagKey": TAG_KEY, "TagValue": tag}])["KeyMetadata"]["Arn"]
    sqs = aws_client("sqs")
    queue = f"{prefix}-events"
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": f"arn:aws:sqs:{REGION}:{account}:{queue}",
            "Condition": {"ArnLike": {"aws:SourceArn": f"arn:aws:s3:::{prefix}-*"},
                          "StringEquals": {"aws:SourceAccount": account}},
        }],
    }
    url = sqs.create_queue(QueueName=queue, tags={TAG_KEY: tag},
                           Attributes={"Policy": json.dumps(policy),
                                       "MessageRetentionPeriod": "3600"})["QueueUrl"]
    # The policy is what lets S3 send; say so now if the queue lacks it.
    got = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["Policy"])
    if "Policy" not in got.get("Attributes", {}):
        sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    state = {"account": account, "prefix": prefix, "tag": tag, "kms_key": key,
             "queue_url": url, "queue_arn": f"arn:aws:sqs:{REGION}:{account}:{queue}"}
    with open(out, "w") as f:
        json.dump(state, f, indent=1)
    print(json.dumps({"kms_key": key, "queue": url}))


def users(prefix, boundary, out):
    """Two IAM users with access keys for s3-tests (which signs with a key
    pair and no session token), limited to the run's buckets and held by
    the permissions boundary the role must attach."""
    iam = aws_client("iam")
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:*",
             "Resource": ["arn:aws:s3:::kyt-s3i-*", "arn:aws:s3:::kyt-s3i-*/*"]},
            {"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"},
        ],
    }
    made = {}
    for who in ("main", "alt"):
        name = f"{prefix}-{who}"
        iam.create_user(UserName=name, PermissionsBoundary=boundary)
        iam.put_user_policy(UserName=name, PolicyName=f"{name}-s3",
                            PolicyDocument=json.dumps(policy))
        k = iam.create_access_key(UserName=name)["AccessKey"]
        made[who] = {"user": name, "access_key": k["AccessKeyId"],
                     "secret_key": k["SecretAccessKey"]}
    # New keys take a few seconds to be accepted everywhere.
    for who, u in made.items():
        s3 = boto().client("s3", region_name=REGION, aws_access_key_id=u["access_key"],
                           aws_secret_access_key=u["secret_key"], aws_session_token=None)
        for attempt in range(60):
            try:
                u["canonical_id"] = s3.list_buckets(MaxBuckets=1)["Owner"]["ID"]
                break
            except Exception:  # noqa: BLE001 - not accepted yet
                if attempt == 59:
                    raise
                time.sleep(2)
    with open(out, "w") as f:
        json.dump(made, f)
    os.chmod(out, 0o600)
    print("users ready: " + ", ".join(u["user"] for u in made.values()))


def s3tests_conf(users_file, prefix, out):
    with open(users_file) as f:
        u = json.load(f)
    m, a = u["main"], u["alt"]
    conf = f"""[DEFAULT]
host = s3.amazonaws.com
port = 443
is_secure = True
ssl_verify = True

[fixtures]
bucket prefix = {prefix}-{{random}}-
iam name prefix = {prefix}-
iam path prefix = /{prefix}/

[s3 main]
display_name = {m['canonical_id']}
user_id = {m['canonical_id']}
email = main@kythira.test
api_name = {REGION}
access_key = {m['access_key']}
secret_key = {m['secret_key']}

[s3 alt]
display_name = {a['canonical_id']}
user_id = {a['canonical_id']}
email = alt@kythira.test
access_key = {a['access_key']}
secret_key = {a['secret_key']}

[s3 tenant]
display_name = {a['canonical_id']}
user_id = {a['canonical_id']}
email = tenant@kythira.test
access_key = {a['access_key']}
secret_key = {a['secret_key']}
tenant = testx

[iam]
email = main@kythira.test
user_id = {m['canonical_id']}
display_name = {m['canonical_id']}
access_key = {m['access_key']}
secret_key = {m['secret_key']}

[iam root]
access_key = {m['access_key']}
secret_key = {m['secret_key']}
account_id = {m['canonical_id']}
user_id = {m['canonical_id']}
email = main@kythira.test

[iam alt root]
access_key = {a['access_key']}
secret_key = {a['secret_key']}
account_id = {a['canonical_id']}
user_id = {a['canonical_id']}
email = alt@kythira.test
"""
    with open(out, "w") as f:
        f.write(conf)
    os.chmod(out, 0o600)


def cleanup(prefix, tag, out):
    """Deletes everything named after or tagged with the run; lists what is
    left. A KMS key scheduled for deletion counts as gone."""
    left = []
    s3 = aws_client("s3")
    for b in s3.list_buckets().get("Buckets", []):
        if b["Name"].startswith(prefix + "-"):
            try:
                empty_and_delete(s3, b["Name"])
            except Exception as e:  # noqa: BLE001 - listed below
                print(f"bucket {b['Name']}: {e}")
    left += [f"bucket {b['Name']}" for b in s3.list_buckets().get("Buckets", [])
             if b["Name"].startswith(prefix + "-")]

    sqs = aws_client("sqs")
    for url in sqs.list_queues(QueueNamePrefix=prefix).get("QueueUrls", []):
        try:
            sqs.delete_queue(QueueUrl=url)
        except Exception as e:  # noqa: BLE001 - listed
            left.append(f"queue {url}: {e}")

    iam = aws_client("iam")
    for who in ("main", "alt"):
        name = f"{prefix}-{who}"
        try:
            for k in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]:
                iam.delete_access_key(UserName=name, AccessKeyId=k["AccessKeyId"])
            for p in iam.list_user_policies(UserName=name)["PolicyNames"]:
                iam.delete_user_policy(UserName=name, PolicyName=p)
            iam.delete_user(UserName=name)
        except iam.exceptions.NoSuchEntityException:
            continue
        except Exception as e:  # noqa: BLE001 - listed
            left.append(f"iam user {name}: {e}")

    kms = aws_client("kms")
    for page in kms.get_paginator("list_keys").paginate():
        for k in page["Keys"]:
            try:
                tags = kms.list_resource_tags(KeyId=k["KeyId"]).get("Tags", [])
            except Exception:  # noqa: BLE001 - not ours to read
                continue
            if {"TagKey": TAG_KEY, "TagValue": tag} not in tags:
                continue
            state = kms.describe_key(KeyId=k["KeyId"])["KeyMetadata"]["KeyState"]
            if state != "PendingDeletion":
                try:
                    kms.schedule_key_deletion(KeyId=k["KeyId"], PendingWindowInDays=7)
                except Exception as e:  # noqa: BLE001 - listed
                    left.append(f"kms key {k['KeyArn']}: {e}")
    with open(out, "w") as f:
        f.write("".join(x + "\n" for x in left))
    print(f"cleanup: {len(left)} left")
    return 1 if left else 0


# ---- the checks -----------------------------------------------------------


class Check:
    def __init__(self, name):
        self.name, self.failures, self.notes = name, [], []

    def expect(self, cond, what):
        if not cond:
            self.failures.append(what)
        return cond

    def as_dict(self):
        return {"name": self.name, "ok": not self.failures, "failures": self.failures,
                "notes": self.notes}


def aws_cli(args, env):
    r = subprocess.run(["aws"] + args, env=env, capture_output=True, text=True, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"aws {' '.join(args[:3])}: {r.stderr.strip()[-500:]}")
    return r.stdout


def make_tree(root):
    """Files the sync check moves: empty, small, one past the CLI's 8 MiB
    multipart threshold, nested, names with blanks and non-ASCII."""
    sizes = {"empty.bin": 0, "one.txt": 1, "a/b/c.json": 1024, "a/one-mib.bin": 1 << 20,
             "big/nine-mib.bin": 9 << 20, "names/with blank.txt": 17,
             "names/näme-ünïcode.txt": 33}
    for rel, n in sizes.items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(os.urandom(n))


def check_sync(state, k_env, a_env, k_s3, a_s3, ca, kythira):
    c = Check("sync")
    prefix = state["prefix"]
    with tempfile.TemporaryDirectory() as tmp:
        src = os.path.join(tmp, "src")
        make_tree(src)
        want = tree_digest(src)
        heads = {}
        for side, env, s3, extra in (("s3", a_env, a_s3, []),
                                     ("kythira", k_env, k_s3,
                                      ["--endpoint-url", kythira, "--ca-bundle", ca])):
            bucket = f"{prefix}-sync-{side}"
            make_bucket(s3, bucket)
            aws_cli(["s3", "sync", src, f"s3://{bucket}/tree/", "--only-show-errors"] + extra,
                    env)
            down = os.path.join(tmp, f"down-{side}")
            aws_cli(["s3", "sync", f"s3://{bucket}/tree/", down, "--only-show-errors"] + extra,
                    env)
            got = tree_digest(down)
            c.expect(got == want, f"{side}: the tree came back different "
                     f"(missing {sorted(set(want) - set(got))}, "
                     f"changed {sorted(k for k in want if k in got and got[k] != want[k])})")
            again = aws_cli(["s3", "sync", src, f"s3://{bucket}/tree/", "--dryrun"] + extra, env)
            c.expect(not again.strip(), f"{side}: a second sync up would copy: {again.strip()}")
            again = aws_cli(["s3", "sync", f"s3://{bucket}/tree/", down, "--dryrun"] + extra, env)
            c.expect(not again.strip(), f"{side}: a second sync down would copy: {again.strip()}")
            one = os.path.join(src, "a/one-mib.bin")
            aws_cli(["s3", "cp", one, f"s3://{bucket}/meta.bin", "--only-show-errors",
                     "--metadata", "colour=blue,shape=round", "--content-type",
                     "application/x-kythira-test", "--checksum-algorithm", "SHA256"] + extra, env)
            heads[side] = s3.head_object(Bucket=bucket, Key="meta.bin", ChecksumMode="ENABLED")
            big = s3.head_object(Bucket=bucket, Key="tree/big/nine-mib.bin",
                                 ChecksumMode="ENABLED")
            heads[side + "-big"] = big
        for field in ("ContentLength", "ContentType", "Metadata", "ETag", "ChecksumSHA256"):
            c.expect(heads["s3"].get(field) == heads["kythira"].get(field),
                     f"HEAD {field}: S3 {heads['s3'].get(field)!r}, "
                     f"Kythira {heads['kythira'].get(field)!r}")
        for field in ("ContentLength", "ETag"):
            c.expect(heads["s3-big"].get(field) == heads["kythira-big"].get(field),
                     f"multipart HEAD {field}: S3 {heads['s3-big'].get(field)!r}, "
                     f"Kythira {heads['kythira-big'].get(field)!r}")
        sums = sorted(f for f in heads["s3-big"] if f.startswith("Checksum") and
                      f != "ChecksumType")
        for field in sums:
            c.expect(heads["s3-big"].get(field) == heads["kythira-big"].get(field),
                     f"multipart HEAD {field}: S3 {heads['s3-big'].get(field)!r}, "
                     f"Kythira {heads['kythira-big'].get(field)!r}")
        c.notes.append("checksums S3 returned for the CLI's multipart upload: " +
                       (", ".join(sums) or "none"))
    return c


def wait_for(fn, seconds, step=2):
    deadline = time.time() + seconds
    while True:
        v = fn()
        if v or time.time() > deadline:
            return v
        time.sleep(step)


def check_replication(state, k_s3, a_s3):
    c = Check("replication")
    prefix = state["prefix"]
    src, dst = f"{prefix}-repl-src", f"{prefix}-repl-dst"
    make_bucket(a_s3, dst, versioned=True)
    make_bucket(k_s3, src, versioned=True)
    k_s3.put_bucket_replication(Bucket=src, ReplicationConfiguration={
        "Role": f"arn:aws:iam::{state['account']}:role/{prefix}-replication",
        "Rules": [{"ID": "to-s3", "Priority": 1, "Status": "Enabled", "Filter": {},
                   "DeleteMarkerReplication": {"Status": "Disabled"},
                   "Destination": {"Bucket": f"arn:aws:s3:::{dst}"}}]})
    objects = {"small.txt": os.urandom(100), "dir/six-mib.bin": os.urandom(6 << 20)}
    for key, body in objects.items():
        k_s3.put_object(Bucket=src, Key=key, Body=body, ContentType="application/x-repl",
                        Metadata={"origin": "kythira"}, Tagging="team=storage&kind=interop")
    def final_status(key):
        status = k_s3.head_object(Bucket=src, Key=key).get("ReplicationStatus")
        return status if status in ("COMPLETED", "FAILED") else None

    for key, body in objects.items():
        status = wait_for(lambda key=key: final_status(key), 240)
        if not c.expect(status == "COMPLETED", f"{key}: Kythira's replication status {status!r}"):
            continue
        got = a_s3.get_object(Bucket=dst, Key=key)
        data = got["Body"].read()
        c.expect(hashlib.sha256(data).digest() == hashlib.sha256(body).digest(),
                 f"{key}: S3's copy has other bytes ({len(data)} of {len(body)})")
        c.expect(got.get("ContentType") == "application/x-repl",
                 f"{key}: S3's content type {got.get('ContentType')!r}")
        c.expect(got.get("Metadata") == {"origin": "kythira"},
                 f"{key}: S3's metadata {got.get('Metadata')!r}")
        tags = {t["Key"]: t["Value"] for t in a_s3.get_object_tagging(Bucket=dst, Key=key)["TagSet"]}
        c.expect(tags == {"team": "storage", "kind": "interop"}, f"{key}: S3's tags {tags!r}")
    return c


def check_sse_kms(state, k_s3, a_s3):
    c = Check("sse-kms")
    prefix, key = state["prefix"], state["kms_key"]
    answers = {}
    for side, s3 in (("s3", a_s3), ("kythira", k_s3)):
        b = f"{prefix}-kms-{side}"
        make_bucket(s3, b)
        body = os.urandom(4096)
        put = s3.put_object(Bucket=b, Key="by-header", Body=body, ServerSideEncryption="aws:kms",
                            SSEKMSKeyId=key)
        got = s3.get_object(Bucket=b, Key="by-header")
        c.expect(got["Body"].read() == body, f"{side}: by-header read back other bytes")
        s3.put_bucket_encryption(Bucket=b, ServerSideEncryptionConfiguration={"Rules": [{
            "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms",
                                                   "KMSMasterKeyID": key}}]})
        s3.put_object(Bucket=b, Key="by-default", Body=body)
        head_default = s3.head_object(Bucket=b, Key="by-default")
        up = s3.create_multipart_upload(Bucket=b, Key="multipart", ServerSideEncryption="aws:kms",
                                        SSEKMSKeyId=key)
        parts, data = [], b""
        for n in (1, 2):
            chunk = os.urandom(5 << 20 if n == 1 else 1000)
            data += chunk
            p = s3.upload_part(Bucket=b, Key="multipart", UploadId=up["UploadId"], PartNumber=n,
                               Body=chunk)
            parts.append({"PartNumber": n, "ETag": p["ETag"]})
        s3.complete_multipart_upload(Bucket=b, Key="multipart", UploadId=up["UploadId"],
                                     MultipartUpload={"Parts": parts})
        got = s3.get_object(Bucket=b, Key="multipart")
        c.expect(got["Body"].read() == data, f"{side}: multipart read back other bytes")
        answers[side] = {
            "put": {f: put.get(f) for f in ("ServerSideEncryption", "SSEKMSKeyId")},
            "default": {f: head_default.get(f) for f in ("ServerSideEncryption", "SSEKMSKeyId")},
            "multipart": {f: got.get(f) for f in ("ServerSideEncryption", "SSEKMSKeyId")},
        }
    c.expect(answers["s3"] == answers["kythira"],
             f"answers differ: S3 {answers['s3']}, Kythira {answers['kythira']}")
    c.expect(answers["kythira"]["put"]["SSEKMSKeyId"] == key,
             f"Kythira names key {answers['kythira']['put']['SSEKMSKeyId']!r}, not {key}")
    return c


def unable_to_validate(e):
    """S3's answer when its test message to a destination is refused."""
    err = getattr(e, "response", {}).get("Error", {})
    return err.get("Code") == "InvalidArgument" and "Unable to validate" in err.get("Message", "")


def put_notification_config(s3, bucket, state, sqs, seconds=120, step=5):
    """PutBucketNotificationConfiguration to the run's queue. S3 sends the
    queue a test message first and refuses the configuration when that
    is refused, which it is until the queue policy letting S3 send has
    spread through SQS (up to a minute after the queue is made). Retried
    for that long; past it the error names the policy the queue has."""
    deadline = time.time() + seconds
    while True:
        try:
            s3.put_bucket_notification_configuration(
                Bucket=bucket, NotificationConfiguration={"QueueConfigurations": [{
                    "Id": "interop", "QueueArn": state["queue_arn"], "Events": EVENTS}]})
            return
        except Exception as e:  # noqa: BLE001 - only one refusal is retried
            if not unable_to_validate(e):
                raise
            if time.time() > deadline:
                policy = sqs.get_queue_attributes(QueueUrl=state["queue_url"],
                                                  AttributeNames=["Policy"])
                raise RuntimeError(f"{bucket}: {e}; the queue's policy is "
                                   f"{policy.get('Attributes', {}).get('Policy')!r}") from e
            time.sleep(step)


def check_notifications(state, k_s3, a_s3):
    c = Check("notifications")
    prefix = state["prefix"]
    sqs = aws_client("sqs")
    buckets = {"s3": f"{prefix}-ntf-s3", "kythira": f"{prefix}-ntf-kythira"}
    for side, s3 in (("s3", a_s3), ("kythira", k_s3)):
        make_bucket(s3, buckets[side])
        put_notification_config(s3, buckets[side], state, sqs)
        s3.put_object(Bucket=buckets[side], Key="dir/event key.txt", Body=b"hello events")
        s3.delete_object(Bucket=buckets[side], Key="dir/event key.txt")
    by_side = {"s3": {}, "kythira": {}}

    def receive():
        msgs = sqs.receive_message(QueueUrl=state["queue_url"], MaxNumberOfMessages=10,
                                   WaitTimeSeconds=10).get("Messages", [])
        for m in msgs:
            sqs.delete_message(QueueUrl=state["queue_url"], ReceiptHandle=m["ReceiptHandle"])
            body = json.loads(m["Body"])
            if body.get("Event") == "s3:TestEvent":
                side = next((s for s, b in buckets.items() if b == body.get("Bucket")), None)
                if side:
                    by_side[side]["s3:TestEvent"] = body
                continue
            for r in body.get("Records", []):
                side = next((s for s, b in buckets.items()
                             if b == r.get("s3", {}).get("bucket", {}).get("name")), None)
                if side:
                    by_side[side][r.get("eventName")] = r
        return all(len(v) >= 3 for v in by_side.values())

    wait_for(receive, 180, step=0)
    for side in by_side:
        c.expect(set(by_side[side]) >= {"s3:TestEvent", "ObjectCreated:Put",
                                        "ObjectRemoved:Delete"},
                 f"{side}: events seen {sorted(by_side[side])}")
    for name in ("s3:TestEvent", "ObjectCreated:Put", "ObjectRemoved:Delete"):
        a, k = by_side["s3"].get(name), by_side["kythira"].get(name)
        if a is None or k is None:
            continue
        missing, extra = compare_records(a, k)
        c.expect(not missing, f"{name}: fields S3 sends and Kythira does not: {missing}")
        if extra:
            c.notes.append(f"{name}: fields only Kythira sends: {extra}")
        if name != "s3:TestEvent":
            for path in (("s3", "object", "key"), ("eventSource",), ("eventVersion",)):
                av, kv = a, k
                for p in path:
                    av, kv = (av or {}).get(p), (kv or {}).get(p)
                c.expect(av == kv, f"{name} {'.'.join(path)}: S3 {av!r}, Kythira {kv!r}")
    put_k = by_side["kythira"].get("ObjectCreated:Put", {}).get("s3", {}).get("object", {})
    put_a = by_side["s3"].get("ObjectCreated:Put", {}).get("s3", {}).get("object", {})
    c.expect(put_k.get("size") == put_a.get("size") and put_k.get("eTag") == put_a.get("eTag"),
             f"ObjectCreated:Put size/eTag: S3 {put_a.get('size')}/{put_a.get('eTag')}, "
             f"Kythira {put_k.get('size')}/{put_k.get('eTag')}")
    return c


def checks(state_file, kythira, ca, keys, out):
    with open(state_file) as f:
        state = json.load(f)
    os.makedirs(out, exist_ok=True)
    k_s3 = kythira_client(kythira, ca, keys)
    a_s3 = aws_client("s3")
    access, secret = keys.split(":", 1)
    base = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")}
    a_env = {**os.environ, "AWS_DEFAULT_REGION": REGION}
    k_env = {**base, "AWS_ACCESS_KEY_ID": access, "AWS_SECRET_ACCESS_KEY": secret,
             "AWS_DEFAULT_REGION": REGION, "AWS_CONFIG_FILE": "/dev/null",
             "AWS_SHARED_CREDENTIALS_FILE": "/dev/null", "AWS_EC2_METADATA_DISABLED": "true"}
    results = []
    for name, fn in (("sync", lambda: check_sync(state, k_env, a_env, k_s3, a_s3, ca, kythira)),
                     ("replication", lambda: check_replication(state, k_s3, a_s3)),
                     ("sse-kms", lambda: check_sse_kms(state, k_s3, a_s3)),
                     ("notifications", lambda: check_notifications(state, k_s3, a_s3))):
        print(f"check {name}", flush=True)
        try:
            results.append(fn().as_dict())
        except Exception as e:  # noqa: BLE001 - one check's error must not hide the others
            results.append({"name": name, "ok": False, "failures": [f"error: {e!r}"],
                            "notes": []})
        print(json.dumps(results[-1], indent=1), flush=True)
    with open(os.path.join(out, "checks.json"), "w") as f:
        json.dump(results, f, indent=1)
    md = ["## Checks against Amazon S3", "", "| Check | Result |", "|---|---|"]
    md += [f"| {r['name']} | {'pass' if r['ok'] else 'FAIL'} |" for r in results]
    for r in results:
        if r["failures"] or r["notes"]:
            md += ["", f"### {r['name']}", ""]
            md += [f"- FAIL: {x}" for x in r["failures"]] + [f"- note: {x}" for x in r["notes"]]
    with open(os.path.join(out, "checks.md"), "w") as f:
        f.write("\n".join(md) + "\n")
    return 0 if all(r["ok"] for r in results) else 1


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("setup")
    s.add_argument("--prefix", required=True)
    s.add_argument("--tag", required=True)
    s.add_argument("--out", required=True)
    u = sub.add_parser("users")
    u.add_argument("--prefix", required=True)
    u.add_argument("--boundary", required=True)
    u.add_argument("--out", required=True)
    t = sub.add_parser("s3tests-conf")
    t.add_argument("--users", required=True)
    t.add_argument("--prefix", required=True)
    t.add_argument("--out", required=True)
    k = sub.add_parser("checks")
    k.add_argument("--state", required=True)
    k.add_argument("--kythira", required=True)
    k.add_argument("--ca", required=True)
    k.add_argument("--keys", required=True)
    k.add_argument("--out", required=True)
    m = sub.add_parser("compare-s3tests")
    m.add_argument("aws")
    m.add_argument("kythira")
    m.add_argument("--out", required=True)
    c = sub.add_parser("cleanup")
    c.add_argument("--prefix", required=True)
    c.add_argument("--tag", required=True)
    c.add_argument("--out", required=True)
    o = sub.add_parser("cost")
    o.add_argument("--started", type=int, required=True)
    o.add_argument("--ended", type=int, required=True)
    o.add_argument("--kms-keys", type=int, default=1)
    o.add_argument("--out", required=True)
    a = p.parse_args(argv)
    if a.cmd == "setup":
        return setup(a.prefix, a.tag, a.out) or 0
    if a.cmd == "users":
        return users(a.prefix, a.boundary, a.out) or 0
    if a.cmd == "s3tests-conf":
        return s3tests_conf(a.users, a.prefix, a.out) or 0
    if a.cmd == "checks":
        return checks(a.state, a.kythira, a.ca, a.keys, a.out)
    if a.cmd == "compare-s3tests":
        with open(a.out, "w") as f:
            f.write(compare_s3tests(results_of(a.aws), results_of(a.kythira)))
        return 0
    if a.cmd == "cleanup":
        return cleanup(a.prefix, a.tag, a.out)
    md, _ = cost_estimate(a.started, a.ended, a.kms_keys)
    with open(a.out, "w") as f:
        f.write(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
