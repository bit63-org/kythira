#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""A stand-in for `aws kms sign` and `aws kms get-public-key`, for testing
releases/kms_sign.py without an AWS account.

It answers in the CLI's JSON with software keys: FAKE_KMS_KEYS names a
JSON file mapping key IDs to {"pem": PATH, "spec": "ED25519"|"RSA"}.
Each call is appended to FAKE_KMS_LOG (one JSON argv per line) so tests
can check what was asked. FAKE_KMS_MODE bends the reply: "wrong-alg"
reports another SigningAlgorithm, "short" truncates the signature,
"other-key" signs with another key than the public key it reports.

`aws s3api get-object` / `put-object` are faked too, over the directory
FAKE_S3_DIR (one subdirectory per bucket), with put-object's
--if-none-match * refused as S3 refuses it (PreconditionFailed) when the
key exists. FAKE_S3_FAIL_PUT=KEY makes the put of that key fail.

`aws cloudtrail lookup-events` answers from FAKE_CLOUDTRAIL, a JSON list
of events in the CLI's shape, two per page with NextToken, filtered by
--start-time / --end-time.

Real KMS semantics kept: ED25519_SHA_512 with MessageType RAW is pure
Ed25519 over the message; RSASSA_PKCS1_V1_5_SHA_256 with MessageType
DIGEST signs a 32-byte SHA-256 digest; any other pairing is refused.
"""

import base64
import json
import os
import subprocess
import sys
import tempfile


def fail(msg):
    print(f"An error occurred (ValidationException): {msg}", file=sys.stderr)
    sys.exit(254)


def opt(argv, name):
    if name not in argv:
        return None
    return argv[argv.index(name) + 1]


def s3api(argv):
    root = os.environ["FAKE_S3_DIR"]
    bucket, key = opt(argv, "--bucket"), opt(argv, "--key")
    if not bucket or not key or ".." in key.split("/"):
        fail("--bucket and --key")
    path = os.path.join(root, bucket, key)
    if argv[1] == "get-object":
        if not os.path.isfile(path):
            print("An error occurred (NoSuchKey) when calling the GetObject operation: "
                  "The specified key does not exist.", file=sys.stderr)
            sys.exit(254)
        # The outfile is the one positional argument; every option takes a value.
        rest, outfile = argv[2:], None
        while rest:
            if rest[0].startswith("--"):
                rest = rest[2:]
            else:
                outfile, rest = rest[0], rest[1:]
        with open(path, "rb") as f, open(outfile, "wb") as out:
            out.write(f.read())
        print(json.dumps({"ContentLength": os.path.getsize(path)}))
        return
    if argv[1] != "put-object":
        fail(f"s3api {argv[1]} is not faked")
    if os.environ.get("FAKE_S3_FAIL_PUT") == key:
        print("An error occurred (InternalError) when calling the PutObject operation",
              file=sys.stderr)
        sys.exit(254)
    if opt(argv, "--if-none-match") == "*" and os.path.exists(path):
        print("An error occurred (PreconditionFailed) when calling the PutObject operation: "
              "At least one of the pre-conditions you specified did not hold", file=sys.stderr)
        sys.exit(254)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(opt(argv, "--body"), "rb") as f, open(path, "wb") as out:
        out.write(f.read())
    print(json.dumps({"ETag": '"x"'}))


def cloudtrail(argv):
    import datetime

    def t(text):
        return datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
    with open(os.environ["FAKE_CLOUDTRAIL"]) as f:
        events = json.load(f)
    lo, hi = t(opt(argv, "--start-time")), t(opt(argv, "--end-time"))
    events = [e for e in events if lo <= t(e["EventTime"]) < hi]
    start = int(opt(argv, "--next-token") or 0)
    page = {"Events": events[start:start + 2]}
    if start + 2 < len(events):
        page["NextToken"] = str(start + 2)
    print(json.dumps(page))


def main(argv):
    log_path = os.environ.get("FAKE_KMS_LOG") or os.environ.get("FAKE_AWS_LOG")
    if log_path:
        with open(log_path, "a") as log:
            log.write(json.dumps(argv) + "\n")
    if argv[:2] == ["cloudtrail", "lookup-events"]:
        cloudtrail(argv)
        return
    if argv[:1] == ["s3api"] and len(argv) > 1:
        s3api(argv)
        return
    if argv[:1] != ["kms"] or len(argv) < 2:
        fail("only kms, s3api and cloudtrail lookup-events are faked")
    with open(os.environ["FAKE_KMS_KEYS"]) as f:
        keys = json.load(f)
    key_id = opt(argv, "--key-id")
    if key_id not in keys:
        print("An error occurred (NotFoundException): key not found", file=sys.stderr)
        sys.exit(254)
    key = keys[key_id]
    mode = os.environ.get("FAKE_KMS_MODE", "")
    if argv[1] == "get-public-key":
        der = subprocess.run(["openssl", "pkey", "-in", key["pem"], "-pubout", "-outform", "DER"],
                             capture_output=True, check=True).stdout
        print(json.dumps({"KeyId": key_id, "PublicKey": base64.b64encode(der).decode()}))
        return
    if argv[1] != "sign":
        fail(f"kms {argv[1]} is not faked")
    msg_ref = opt(argv, "--message")
    if not msg_ref or not msg_ref.startswith("fileb://"):
        fail("--message fileb://PATH")
    with open(msg_ref[len("fileb://"):], "rb") as f:
        msg = f.read()
    alg, mtype = opt(argv, "--signing-algorithm"), opt(argv, "--message-type")
    pem = key.get("other_pem", key["pem"]) if mode == "other-key" else key["pem"]
    with tempfile.TemporaryDirectory() as tmp:
        m = os.path.join(tmp, "m")
        with open(m, "wb") as f:
            f.write(msg)
        if key["spec"] == "ED25519" and alg == "ED25519_SHA_512" and mtype == "RAW":
            argv2 = ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", pem, "-in", m]
        elif key["spec"] == "RSA" and alg == "RSASSA_PKCS1_V1_5_SHA_256" and mtype == "DIGEST":
            if len(msg) != 32:
                fail("a DIGEST message is the 32-byte digest")
            argv2 = ["openssl", "pkeyutl", "-sign", "-inkey", pem, "-in", m,
                     "-pkeyopt", "digest:sha256"]
        else:
            fail(f"{alg} with {mtype} is not valid for a {key['spec']} key")
        sig = subprocess.run(argv2, capture_output=True, check=True).stdout
    if mode == "short":
        sig = sig[:-1]
    print(json.dumps({"KeyId": key_id, "Signature": base64.b64encode(sig).decode(),
                      "SigningAlgorithm": "ECDSA_SHA_256" if mode == "wrong-alg" else alg}))


if __name__ == "__main__":
    main(sys.argv[1:])
