#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Differential test of Kythira's S3 API against recordings of Amazon S3.

.kiro/specs/s3-compatible-storage/ task 22 (Requirement 17.5), the CI
part: a seeded, reproducible operation mix is run once against real S3 and
its normalised answers are written to a recording; the same mix is
replayed against Kythira in CI and compared step by step. Same shape as
the SQS and Kinesis differentials (services/sqs/doc/differential.md).

    s3_differential.py run --real-aws --seed N --steps M --out FILE
    s3_differential.py run --endpoint URL --seed N --steps M --out FILE
    s3_differential.py compare --endpoint URL --recording FILE|DIR [--allow FILE]
    s3_differential.py self-check --endpoints URL,URL --seed N --steps M

The mix only asks questions with one right answer. Most of S3's answers
are a pure function of the requests: an object's ETag (the MD5 of a
single PUT, the MD5 of the part MD5s with -N for a multipart upload),
its checksums, length, metadata, a listing's keys and order, and every
error's code and status. The rest becomes a placeholder:

- times, request ids, owners and display names become <time>, <owner>...;
- version ids, upload ids and continuation tokens are opaque, so each
  distinct value becomes <version-N>, <upload-N> or <token-N> numbered by
  first appearance. Two runs that hand out the same ids in the same
  places compare equal, and a request that names one (a GET of an older
  version, a listing's next page) is recorded with the placeholder;
- the run's bucket prefix becomes <prefix> and the endpoint <endpoint>,
  with a virtual-hosted URL rewritten path-style, so a recording made
  against s3.amazonaws.com compares with a path-style Kythira endpoint;
- an object body becomes its length and SHA-256.

An error compares as its code and HTTP status. Its message, and the extra
fields S3 puts in some error bodies (Key, BucketName, ArgumentName...),
are notes, and fail only with --strict-messages.

A comparison stops at the first step whose request differs. Each run makes
its own buckets (kythira-diff-<seed>-<hex>...) and empties and deletes
them at the end, even after a failure.

--real-aws talks to S3 with the ambient credentials (AWS_PROFILE etc.) in
us-east-1. A run is a few hundred requests and a few tens of MiB uploaded
and deleted within minutes (well under a cent), but it touches a real
account, so it needs Clark's go each time.
"""

import argparse
import base64
import datetime
import hashlib
import json
import os
import random
import re
import sys
import time
import urllib.parse

TOOL_VERSION = 1
BUCKET_PREFIX = "kythira-diff"
MIB = 1024 * 1024

# Fields whose value differs between any two runs.
PLACEHOLDERS = {
    "LastModified": "<time>",
    "Date": "<time>",
    "Initiated": "<time>",
    "CreationDate": "<time>",
    "Expires": "<time>",
    "ExpiresString": "<time>",
    "RequestId": "<request-id>",
    "HostId": "<host-id>",
    "ID": "<owner>",
    "DisplayName": "<owner-name>",
}
# Opaque ids, numbered by first appearance: (field, placeholder stem).
NUMBERED = {
    "VersionId": "version",
    "NextVersionIdMarker": "version",
    "VersionIdMarker": "version",
    "UploadId": "upload",
    "NextUploadIdMarker": "upload",
    "UploadIdMarker": "upload",
    "NextContinuationToken": "token",
    "ContinuationToken": "token",
}
# Not compared at all: boto3's own bookkeeping.
DROPPED = {"ResponseMetadata"}


# ---- normalising ---------------------------------------------------------


class Normaliser:
    """Turns one run's raw answers into comparable values."""

    def __init__(self, endpoint=None, buckets=()):
        self.replace = []  # (text, placeholder), longest first
        self.numbers = {}  # stem -> count
        self.endpoint = endpoint
        self.buckets = tuple(buckets)

    def learn(self, text, placeholder):
        if text and all(t != text for t, _ in self.replace):
            self.replace.append((text, placeholder))
            self.replace.sort(key=lambda p: -len(p[0]))

    def number(self, text, stem):
        """The placeholder of an opaque id, new ones numbered in order."""
        for t, p in self.replace:
            if t == text:
                return p
        self.numbers[stem] = self.numbers.get(stem, 0) + 1
        p = "<%s-%d>" % (stem, self.numbers[stem])
        self.learn(text, p)
        return p

    def url(self, s):
        """An absolute URL as <endpoint>/path, virtual-hosted made path-style."""
        u = urllib.parse.urlsplit(s)
        path = u.path or "/"
        host = u.hostname or ""
        for b in sorted(self.buckets, key=len, reverse=True):
            if host.startswith(b + "."):
                path = "/" + b + path
                break
        return "<endpoint>" + path

    def text(self, s):
        if re.match(r"^https?://", s):
            s = self.url(s)
        for t, p in self.replace:
            s = s.replace(t, p)
        return s

    def value(self, v, key=None):
        if isinstance(v, dict):
            return {k: self.value(x, k) for k, x in sorted(v.items()) if k not in DROPPED}
        if isinstance(v, list):
            return [self.value(x) for x in v]
        if v is None:
            return None
        if key in NUMBERED and isinstance(v, str) and v:
            if v == "null":  # the version of an object put while unversioned
                return v
            return self.number(v, NUMBERED[key])
        if key in PLACEHOLDERS:
            return PLACEHOLDERS[key]
        if key == "Body" and hasattr(v, "read"):
            data = v.read()
            return {"length": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        if isinstance(v, (bytes, bytearray)):
            return "b64:" + base64.b64encode(bytes(v)).decode()
        if isinstance(v, (datetime.datetime, datetime.date)):
            return "<time>"
        if isinstance(v, str):
            return self.text(v)
        return v

    def error(self, e):
        r = e.response
        err = dict(r.get("Error", {}))
        out = {
            "error": err.pop("Code", "?"),
            "status": r.get("ResponseMetadata", {}).get("HTTPStatusCode"),
            "message": self.text(err.pop("Message", "") or ""),
        }
        for k in ("RequestId", "HostId"):
            err.pop(k, None)
        if err:
            out["fields"] = self.value(err)
        return out


def body_bytes(rng, n):
    """`n` reproducible bytes; large bodies repeat a seeded 64 KiB block."""
    if n <= 65536:
        return rng.randbytes(n)
    block = rng.randbytes(65536)
    return (block * (n // 65536 + 1))[:n]


# ---- the operation mix ---------------------------------------------------

KEYS = ["a.txt", "dir/b.bin", "dir/sub/c", "dir/d e+f", "ünï/cødé", "z", "dir/sub/z.json",
        "%25weird?&=key", "x/" * 5 + "deep"]
SIZES = [0, 1, 17, 1000, 65537, 300001]
CONTENT_TYPES = [None, "text/plain", "application/json", "application/x-kythira; v=1"]


class Mix:
    """Runs the seeded mix against one client, recording normalised steps."""

    def __init__(self, client, seed, steps, prefix, endpoint=None):
        self.c = client
        self.rng = random.Random(seed)
        self.n_steps = steps
        self.prefix = prefix
        self.bucket = prefix
        self.vbucket = prefix + "-v"
        self.norm = Normaliser(endpoint, (self.vbucket, self.bucket))
        self.norm.learn(prefix, "<prefix>")
        if endpoint:
            self.norm.learn(endpoint.rstrip("/"), "<endpoint>")
        self.steps = []
        self.etags = {}  # (bucket, key) -> last ETag Kythira or S3 answered
        self.made = []

    # -- plumbing

    def call(self, op, **req):
        """One request; returns (raw response or None, normalised answer)."""
        try:
            raw = getattr(self.c, op)(**req)
            return raw, self.norm.value(raw)
        except Exception as e:  # botocore ClientError, without importing it
            if not hasattr(e, "response"):
                raise
            return None, self.norm.error(e)

    def step(self, op, **req):
        # Recorded before it is sent: a request names only ids earlier
        # answers handed out, which the normaliser already numbered.
        rec = symbolic(req, self.norm)
        raw, ans = self.call(op, **req)
        self.steps.append({"op": op, "request": rec, "response": ans})
        return raw

    def key(self):
        return self.rng.choice(KEYS)

    # -- moves

    def m_put_get(self):
        b, k = self.bucket, self.key()
        n = self.rng.choice(SIZES)
        req = {"Bucket": b, "Key": k, "Body": body_bytes(self.rng, n)}
        ct = self.rng.choice(CONTENT_TYPES)
        if ct:
            req["ContentType"] = ct
        if self.rng.random() < 0.4:
            req["Metadata"] = {"colour": self.rng.choice(["blue", "Green", "x y"]),
                               "n": str(self.rng.randrange(100))}
        if self.rng.random() < 0.2:
            req["CacheControl"] = "max-age=60"
            req["ContentDisposition"] = 'attachment; filename="f.bin"'
        if self.rng.random() < 0.2:
            req["Tagging"] = "t1=v1&t2=v%202"
        algo = self.rng.choice([None, None, "SHA256", "CRC32", "SHA1"])
        if algo:
            req["ChecksumAlgorithm"] = algo
        raw = self.step("put_object", **req)
        if raw:
            self.etags[(b, k)] = raw.get("ETag")
        self.step("head_object", Bucket=b, Key=k)
        self.step("get_object", Bucket=b, Key=k)
        rng_ = self.rng.choice(["bytes=0-9", "bytes=-5", "bytes=5-", "bytes=%d-" % (n + 10),
                                "bytes=3-2"])
        self.step("get_object", Bucket=b, Key=k, Range=rng_)
        etag = self.etags.get((b, k))
        if etag:
            self.step("get_object", Bucket=b, Key=k, IfMatch=etag)
            self.step("get_object", Bucket=b, Key=k, IfNoneMatch=etag)
            self.step("get_object", Bucket=b, Key=k, IfMatch='"0123456789abcdef0123456789abcdef"')
            self.step("head_object", Bucket=b, Key=k,
                      IfUnmodifiedSince=datetime.datetime(2001, 1, 1, tzinfo=datetime.timezone.utc))
        if self.rng.random() < 0.3:
            self.step("put_object", Bucket=b, Key=k, Body=b"again", IfNoneMatch="*")

    def m_copy(self):
        b, src, dst = self.bucket, self.key(), self.key()
        req = {"Bucket": b, "Key": dst, "CopySource": {"Bucket": b, "Key": src}}
        if self.rng.random() < 0.5:
            req["MetadataDirective"] = "REPLACE"
            req["Metadata"] = {"copied": "yes"}
            req["ContentType"] = "text/copied"
        if src == dst and "MetadataDirective" not in req:
            req["MetadataDirective"] = "REPLACE"  # else InvalidRequest, asked below
        raw = self.step("copy_object", **req)
        if raw:
            self.etags[(b, dst)] = raw.get("CopyObjectResult", {}).get("ETag")
        self.step("head_object", Bucket=b, Key=dst)
        if self.rng.random() < 0.3:
            self.step("copy_object", Bucket=b, Key=src, CopySource={"Bucket": b, "Key": src})
        if self.rng.random() < 0.3:
            self.step("copy_object", Bucket=b, Key=dst,
                      CopySource={"Bucket": b, "Key": "never-written"})

    def m_list(self):
        b = self.bucket
        kind = self.rng.choice(["v2", "v2", "v1"])
        req = {"Bucket": b}
        if self.rng.random() < 0.5:
            req["Prefix"] = self.rng.choice(["dir/", "dir/sub", "x/", "ü", "nothing"])
        if self.rng.random() < 0.5:
            req["Delimiter"] = "/"
        req["MaxKeys"] = self.rng.choice([1, 2, 3, 1000])
        if kind == "v1":
            for _ in range(20):
                raw = self.step("list_objects", **req)
                if not raw or not raw.get("IsTruncated"):
                    break
                last = raw.get("NextMarker") or (raw.get("Contents") or [{}])[-1].get("Key")
                if not last:
                    break
                req["Marker"] = last
            return
        if self.rng.random() < 0.3:
            req["StartAfter"] = "dir/"
        if self.rng.random() < 0.3:
            req["FetchOwner"] = True
        for _ in range(20):
            raw = self.step("list_objects_v2", **req)
            if not raw or not raw.get("IsTruncated"):
                break
            req["ContinuationToken"] = raw["NextContinuationToken"]

    def m_delete(self):
        b = self.bucket
        self.step("delete_object", Bucket=b, Key=self.key())
        if self.rng.random() < 0.5:
            keys = sorted({self.key() for _ in range(3)} | {"never-written"})
            self.step("delete_objects", Bucket=b,
                      Delete={"Objects": [{"Key": k} for k in keys],
                              "Quiet": self.rng.random() < 0.3})

    def m_multipart(self):
        b, k = self.bucket, "mp/" + self.key()
        # Every draw before the first request, so a failed step does not
        # shift the rest of the mix.
        p1 = body_bytes(self.rng, 5 * MIB)
        p2 = body_bytes(self.rng, self.rng.choice([1, 1000, 70000]))
        ending = self.rng.choice(["complete", "complete", "bad-etag", "too-small", "abort"])
        raw = self.step("create_multipart_upload", Bucket=b, Key=k, ContentType="video/kythira",
                        Metadata={"part": "y"})
        if not raw:
            return
        uid = raw["UploadId"]
        r1 = self.step("upload_part", Bucket=b, Key=k, UploadId=uid, PartNumber=1, Body=p1)
        r2 = self.step("upload_part", Bucket=b, Key=k, UploadId=uid, PartNumber=2, Body=p2)
        self.step("list_parts", Bucket=b, Key=k, UploadId=uid)
        self.step("list_multipart_uploads", Bucket=b, Prefix="mp/")
        parts = [{"PartNumber": 1, "ETag": r1 and r1["ETag"]},
                 {"PartNumber": 2, "ETag": r2 and r2["ETag"]}]
        if ending == "bad-etag":
            parts[1]["ETag"] = '"0123456789abcdef0123456789abcdef"'
            self.step("complete_multipart_upload", Bucket=b, Key=k, UploadId=uid,
                      MultipartUpload={"Parts": parts})
            ending = "abort"
        elif ending == "too-small":
            # Part 2 is small; uploaded again as part 1 it makes the first
            # of two parts under 5 MiB.
            r3 = self.step("upload_part", Bucket=b, Key=k, UploadId=uid, PartNumber=3, Body=p1)
            self.step("upload_part", Bucket=b, Key=k, UploadId=uid, PartNumber=1, Body=p2)
            small = [{"PartNumber": 1, "ETag": r2 and r2["ETag"]},
                     {"PartNumber": 3, "ETag": r3 and r3["ETag"]}]
            self.step("complete_multipart_upload", Bucket=b, Key=k, UploadId=uid,
                      MultipartUpload={"Parts": small})
            ending = "abort"
        if ending == "complete":
            self.step("complete_multipart_upload", Bucket=b, Key=k, UploadId=uid,
                      MultipartUpload={"Parts": parts})
            self.step("head_object", Bucket=b, Key=k)
            self.step("head_object", Bucket=b, Key=k, PartNumber=1)
            self.step("get_object", Bucket=b, Key=k, Range="bytes=%d-%d" % (5 * MIB - 3, 5 * MIB + 3))
            self.step("list_parts", Bucket=b, Key=k, UploadId=uid)
        else:
            self.step("abort_multipart_upload", Bucket=b, Key=k, UploadId=uid)
            self.step("list_parts", Bucket=b, Key=k, UploadId=uid)
            self.step("upload_part", Bucket=b, Key=k, UploadId=uid, PartNumber=1, Body=b"late")

    def m_versions(self):
        b, k = self.vbucket, self.rng.choice(KEYS[:4])
        body1, body2 = body_bytes(self.rng, 10), body_bytes(self.rng, 20)
        delete, undelete, drop_first = (self.rng.random() < 0.6, self.rng.random() < 0.5,
                                        self.rng.random() < 0.3)
        r1 = self.step("put_object", Bucket=b, Key=k, Body=body1)
        self.step("put_object", Bucket=b, Key=k, Body=body2)
        self.step("list_object_versions", Bucket=b, Prefix=k)
        if r1 and r1.get("VersionId"):
            self.step("get_object", Bucket=b, Key=k, VersionId=r1["VersionId"])
        if delete:
            d = self.step("delete_object", Bucket=b, Key=k)
            self.step("get_object", Bucket=b, Key=k)
            self.step("head_object", Bucket=b, Key=k)
            self.step("list_object_versions", Bucket=b, Prefix=k)
            if d and d.get("VersionId") and undelete:
                self.step("delete_object", Bucket=b, Key=k, VersionId=d["VersionId"])
                self.step("head_object", Bucket=b, Key=k)
        if r1 and r1.get("VersionId") and drop_first:
            self.step("delete_object", Bucket=b, Key=k, VersionId=r1["VersionId"])
            self.step("list_object_versions", Bucket=b, Prefix=k)

    def m_tags(self):
        b, k = self.bucket, self.key()
        tags = [{"Key": "k%d" % i, "Value": self.rng.choice(["v", "spaced value", ""])}
                for i in range(self.rng.randrange(1, 4))]
        self.step("put_object_tagging", Bucket=b, Key=k, Tagging={"TagSet": tags})
        self.step("get_object_tagging", Bucket=b, Key=k)
        if self.rng.random() < 0.5:
            self.step("delete_object_tagging", Bucket=b, Key=k)
            self.step("get_object_tagging", Bucket=b, Key=k)
        if self.rng.random() < 0.4:
            self.step("put_bucket_tagging", Bucket=b, Tagging={"TagSet": tags})
            self.step("get_bucket_tagging", Bucket=b)
            self.step("delete_bucket_tagging", Bucket=b)
            self.step("get_bucket_tagging", Bucket=b)

    def m_errors(self):
        b = self.bucket
        which = self.rng.choice(["nobucket", "nokey", "headnokey", "notempty", "baddigest",
                                 "badname", "badversion", "badupload", "mine"])
        if which == "nobucket":
            self.step("get_object", Bucket=self.prefix + "-none", Key="k")
        elif which == "nokey":
            self.step("get_object", Bucket=b, Key="never-written")
        elif which == "headnokey":
            self.step("head_object", Bucket=b, Key="never-written")
        elif which == "notempty":
            self.step("put_object", Bucket=b, Key="keep", Body=b"keep")
            self.step("delete_bucket", Bucket=b)
        elif which == "baddigest":
            self.step("put_object", Bucket=b, Key="digest", Body=b"payload",
                      ContentMD5=base64.b64encode(hashlib.md5(b"other").digest()).decode())
        elif which == "badname":
            self.step("create_bucket", Bucket="Upper-" + self.prefix)
        elif which == "badversion":
            self.step("get_object", Bucket=self.vbucket, Key="a.txt", VersionId="not-a-version")
        elif which == "badupload":
            self.step("list_parts", Bucket=b, Key="k", UploadId="not-an-upload")
        else:
            self.step("create_bucket", Bucket=b)

    def m_bucket(self):
        b = self.rng.choice([self.bucket, self.vbucket])
        self.step("head_bucket", Bucket=b)
        self.step("get_bucket_versioning", Bucket=b)
        self.step("get_bucket_location", Bucket=b)

    # -- the run

    def setup(self):
        self.step("create_bucket", Bucket=self.bucket)
        self.made.append(self.bucket)
        self.step("create_bucket", Bucket=self.vbucket)
        self.made.append(self.vbucket)
        self.step("put_bucket_versioning", Bucket=self.vbucket,
                  VersioningConfiguration={"Status": "Enabled"})
        self.step("get_bucket_versioning", Bucket=self.vbucket)

    def teardown(self):
        """Empties and deletes the buckets; not recorded, errors ignored."""
        for b in self.made:
            try:
                for page in self.c.get_paginator("list_multipart_uploads").paginate(Bucket=b):
                    for u in page.get("Uploads", []):
                        self.c.abort_multipart_upload(Bucket=b, Key=u["Key"], UploadId=u["UploadId"])
                for page in self.c.get_paginator("list_object_versions").paginate(Bucket=b):
                    gone = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
                    if gone:
                        self.c.delete_objects(Bucket=b, Delete={"Objects": gone, "Quiet": True})
                self.c.delete_bucket(Bucket=b)
            except Exception as e:  # noqa: BLE001 - best effort; report
                print("teardown %s: %s" % (b, e), file=sys.stderr)

    def run(self):
        moves = ([self.m_put_get] * 6 + [self.m_copy] * 2 + [self.m_list] * 3 + [self.m_delete] * 2
                 + [self.m_multipart] * 2 + [self.m_versions] * 2 + [self.m_tags]
                 + [self.m_errors] * 2 + [self.m_bucket])
        try:
            self.setup()
            while len(self.steps) < self.n_steps:
                self.rng.choice(moves)()
        finally:
            self.teardown()
        return self.steps


def symbolic(req, n):
    """A request as recorded: ids as placeholders, bodies summarised."""
    if isinstance(req, dict):
        return {k: symbolic(v, n) if k not in NUMBERED else n.text(v)
                for k, v in sorted(req.items())}
    if isinstance(req, list):
        return [symbolic(v, n) for v in req]
    if isinstance(req, (bytes, bytearray)):
        if len(req) <= 32:
            return "b64:" + base64.b64encode(bytes(req)).decode()
        return {"$bytes": len(req), "sha256": hashlib.sha256(req).hexdigest()}
    if isinstance(req, datetime.datetime):
        return req.isoformat()
    if isinstance(req, str):
        return n.text(req)
    return req


# ---- comparing -----------------------------------------------------------


# Lists whose entries S3 leaves in no promised order, compared sorted.
UNORDERED = {"Deleted": "Key", "Errors": "Key"}


def by_field(xs, field):
    if isinstance(xs, list) and all(isinstance(x, dict) for x in xs):
        return sorted(xs, key=lambda x: (str(x.get(field)), json.dumps(x, sort_keys=True)))
    return xs


def diff(a, b, path=""):
    """Paths where `a` (the recording) and `b` differ."""
    if isinstance(a, dict) and isinstance(b, dict):
        a = {k: by_field(v, UNORDERED[k]) if k in UNORDERED else v for k, v in a.items()}
        b = {k: by_field(v, UNORDERED[k]) if k in UNORDERED else v for k, v in b.items()}
        out = []
        for k in sorted(set(a) | set(b)):
            p = path + "." + k if path else k
            if k not in a:
                out.append((p, "<absent>", b[k]))
            elif k not in b:
                out.append((p, a[k], "<absent>"))
            else:
                out += diff(a[k], b[k], p)
        return out
    if isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            return [(path + ".length", len(a), len(b))]
        out = []
        for i, (x, y) in enumerate(zip(a, b)):
            out += diff(x, y, "%s[%d]" % (path, i))
        return out
    return [] if a == b else [(path, a, b)]


def allowed_path(path, pattern):
    """`pattern` matches `path` with [n] indexes written as [*]."""
    return re.sub(r"\[\d+\]", "[*]", path) == pattern


def is_note(path):
    return path == "message" or path == "fields" or path.startswith("fields.")


def compare(recorded, got, allow=(), strict_messages=False):
    """(failures, notes) comparing two step lists."""
    failures, notes = [], []
    for i, (a, b) in enumerate(zip(recorded, got)):
        where = "step %d %s" % (i, a["op"])
        if a["op"] != b["op"] or a["request"] != b["request"]:
            failures.append("%s: requests diverge (recorded %s, got %s %s); stopping" % (
                where, json.dumps(a["request"])[:200], b["op"], json.dumps(b["request"])[:200]))
            return failures, notes
        for path, x, y in diff(a["response"], b["response"]):
            line = "%s: %s recorded %s, got %s" % (where, path, json.dumps(x)[:160],
                                                  json.dumps(y)[:160])
            if any(x_["op"] in (a["op"], "*") and allowed_path(path, x_["path"]) for x_ in allow):
                notes.append("allowed " + line)
            elif is_note(path) and not strict_messages:
                notes.append(line)
            else:
                failures.append(line)
    if len(recorded) != len(got):
        failures.append("step counts differ: recorded %d, got %d" % (len(recorded), len(got)))
    return failures, notes


# ---- the command line ----------------------------------------------------


def make_client(endpoint, region):
    import boto3
    from botocore.config import Config

    cfg = Config(retries={"max_attempts": 1}, connect_timeout=5, read_timeout=60,
                 s3={"addressing_style": "path" if endpoint else "virtual"})
    if endpoint:
        # The layout's CA (REQUESTS_CA_BUNDLE / AWS_CA_BUNDLE) when set.
        verify = os.environ.get("AWS_CA_BUNDLE") or None
        return boto3.client("s3", endpoint_url=endpoint, region_name=region, config=cfg,
                            verify=verify)
    return boto3.client("s3", region_name=region, config=cfg)


def run_mix(endpoint, region, seed, steps, bucket_prefix=BUCKET_PREFIX):
    prefix = "%s-%d-%s" % (bucket_prefix, seed, os.urandom(3).hex())
    client = make_client(endpoint, region)
    return Mix(client, seed, steps, prefix, endpoint or client.meta.endpoint_url).run()


def recordings(path):
    """`path` itself, or every aws-seed-*.json in the directory `path`."""
    if not os.path.isdir(path):
        return [path]
    found = sorted(os.path.join(path, f) for f in os.listdir(path)
                   if f.startswith("aws-seed-") and f.endswith(".json"))
    if not found:
        raise SystemExit("no aws-seed-*.json recordings in " + path)
    return found


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--endpoint")
    r.add_argument("--real-aws", action="store_true")
    r.add_argument("--region", default="us-east-1")
    r.add_argument("--seed", type=int, required=True)
    r.add_argument("--steps", type=int, default=200)
    r.add_argument("--out", required=True)
    # The AWS interop bundle's role may only touch kyt-s3i-* buckets; the
    # prefix is normalised to <prefix>, so recordings do not depend on it.
    r.add_argument("--bucket-prefix", default=BUCKET_PREFIX)
    c = sub.add_parser("compare")
    c.add_argument("--endpoint", required=True)
    c.add_argument("--region", default="us-east-1")
    c.add_argument("--recording", required=True)
    c.add_argument("--allow")
    c.add_argument("--strict-messages", action="store_true")
    s = sub.add_parser("self-check")
    s.add_argument("--endpoints", required=True)
    s.add_argument("--region", default="us-east-1")
    s.add_argument("--seed", type=int, default=7)
    s.add_argument("--steps", type=int, default=150)
    a = p.parse_args(argv)

    if a.cmd == "run":
        if bool(a.endpoint) == a.real_aws:
            p.error("give exactly one of --endpoint or --real-aws")
        if a.real_aws and a.region != "us-east-1":
            p.error("recordings are made in us-east-1 (no LocationConstraint in the mix)")
        steps = run_mix(a.endpoint, a.region, a.seed, a.steps, a.bucket_prefix)
        import botocore

        rec = {"version": TOOL_VERSION, "seed": a.seed, "steps_requested": a.steps,
               "target": "aws" if a.real_aws else "endpoint", "region": a.region,
               "botocore": botocore.__version__, "recorded_at": int(time.time()), "steps": steps}
        with open(a.out, "w") as f:
            json.dump(rec, f, indent=1, sort_keys=True, ensure_ascii=False)
            f.write("\n")
        print(json.dumps({"steps": len(steps), "out": a.out}))
        return 0
    if a.cmd == "compare":
        allow = []
        if a.allow:
            with open(a.allow) as f:
                allow = json.load(f)
        failures, notes = [], []
        for path in recordings(a.recording):
            with open(path) as f:
                rec = json.load(f)
            got = run_mix(a.endpoint, a.region, rec["seed"], rec["steps_requested"])
            fs, ns = compare(rec["steps"], got, allow, a.strict_messages)
            name = os.path.basename(path)
            failures += ["%s %s" % (name, x) for x in fs]
            notes += ["%s %s" % (name, x) for x in ns]
    else:
        e1, e2 = a.endpoints.split(",")[:2]
        first = run_mix(e1, a.region, a.seed, a.steps)
        second = run_mix(e2, a.region, a.seed, a.steps)
        failures, notes = compare(first, second, (), True)
    for n in notes:
        print("note: " + n)
    for f in failures:
        print("FAIL: " + f, file=sys.stderr)
    print(json.dumps({"failures": len(failures), "notes": len(notes)}))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
