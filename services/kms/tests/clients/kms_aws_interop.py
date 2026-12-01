#!/usr/bin/env python3
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
"""A Kythira KMS key and a real AWS KMS key in one AWS Encryption SDK keyring.

.kiro/specs/kms-independent-layers/ task 7, Requirement 11.4: a message
encrypted under a multi-keyring of a Kythira key and an AWS key decrypts
through either key alone, with either one generating the data key, and a
message under one key alone does not decrypt through the other.

The Kythira side is --endpoint (a gateway, with --ca for its certificate),
signed with KYTHIRA_KMS_ACCESS_KEY_ID and KYTHIRA_KMS_SECRET_ACCESS_KEY. The
AWS side is --aws-key, reached with the default credential chain (the
workflow's OIDC role), so the Kythira credentials never go to AWS and the
AWS ones never go to Kythira. --aws-endpoint and --aws-ca point the "AWS"
side somewhere else, for a dry run against a second Kythira key.

Spends money (a handful of AWS KMS requests) unless --aws-endpoint is
given; only the dispatch-only workflow job runs it against AWS. It prints
the AWS requests it made, so the run can report its cost.

Exit status 0 when every check passed; each failed check is printed.
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
import traceback

# A refused decrypt below is expected; the SDK logs its traceback.
logging.getLogger("aws_encryption_sdk").setLevel(logging.CRITICAL)

PRICE_PER_REQUEST_USD = 0.03 / 10_000  # AWS KMS, symmetric requests


def session(region: str, endpoint: str | None, ca: str | None, creds: tuple[str, str] | None):
    """A botocore session of its own: settings here never leak into the other side's."""
    import tempfile

    import botocore.session

    s = botocore.session.Session()
    # Nothing from the runner's files reaches a session unless set here. An
    # endpoint goes in a config file of the session's own, botocore's
    # per-service endpoint setting (the Encryption SDK makes the clients,
    # so endpoint_url cannot be passed to them).
    config = os.devnull
    if endpoint:
        f = tempfile.NamedTemporaryFile("w", suffix=".ini", delete=False)  # noqa: SIM115
        f.write(f"[default]\nservices = kythira\n\n[services kythira]\nkms =\n"
                f"  endpoint_url = {endpoint}\n")
        f.close()
        config = f.name
    s.set_config_variable("config_file", config)
    s.set_config_variable("credentials_file", os.devnull)
    s.set_config_variable("region", region)
    s.set_config_variable("ignore_configured_endpoint_urls", not endpoint)
    if ca:
        s.set_config_variable("ca_bundle", ca)
    if creds:
        s.set_credentials(*creds)
    return s


def region_of(arn: str) -> str:
    parts = arn.split(":")
    if len(parts) < 6 or parts[0] != "arn" or parts[2] != "kms":
        raise SystemExit(f"--aws-key must be a KMS key ARN, got {arn!r}")
    return parts[3]


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--endpoint", required=True, help="https URL of a Kythira KMS gateway")
    p.add_argument("--ca", required=True, help="CA bundle for the gateway's certificate")
    p.add_argument("--aws-key", required=True, help="ARN of the AWS KMS key")
    p.add_argument("--aws-endpoint", default=None, help="not AWS: an endpoint for a dry run")
    p.add_argument("--aws-ca", default=None, help="CA bundle for --aws-endpoint")
    p.add_argument("--aws-access-key-id", default=None, help="with --aws-endpoint: its key id")
    p.add_argument("--aws-secret-access-key", default=None, help="with --aws-endpoint: its secret")
    args = p.parse_args()

    # botocore puts an AWS_ENDPOINT_URL[_KMS] variable ahead of a session's
    # config file, so a runner's own (CI points AWS_ENDPOINT_URL at its
    # compiler cache bucket) would send both sides there. Neither side
    # takes its endpoint from the environment.
    for name in ("AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_KMS"):
        os.environ.pop(name, None)

    import aws_encryption_sdk
    from aws_encryption_sdk import CommitmentPolicy, StrictAwsKmsMasterKeyProvider

    akid = os.environ.get("KYTHIRA_KMS_ACCESS_KEY_ID", "")
    secret = os.environ.get("KYTHIRA_KMS_SECRET_ACCESS_KEY", "")
    if not akid or not secret:
        print("KYTHIRA_KMS_ACCESS_KEY_ID and KYTHIRA_KMS_SECRET_ACCESS_KEY must be set", file=sys.stderr)
        return 2
    kythira = session("us-east-1", args.endpoint, args.ca, (akid, secret))
    aws_creds = None
    if args.aws_endpoint and args.aws_access_key_id:
        aws_creds = (args.aws_access_key_id, args.aws_secret_access_key or "")
    aws = session(region_of(args.aws_key), args.aws_endpoint, args.aws_ca, aws_creds)
    aws_requests = 0

    def count(**_: object) -> None:
        nonlocal aws_requests
        aws_requests += 1

    aws.register("before-call.kms", count)

    passed = 0
    failed: list[str] = []

    def that(name: str, ok: bool, detail: str = "") -> None:
        nonlocal passed
        if ok:
            passed += 1
        else:
            failed.append(f"{name}: {detail}" if detail else name)
            print(f"FAIL {name} {detail}", flush=True)

    def only(key: str, s) -> StrictAwsKmsMasterKeyProvider:
        return StrictAwsKmsMasterKeyProvider(key_ids=[key], botocore_session=s)

    def both(first: tuple[str, object], second: tuple[str, object]) -> StrictAwsKmsMasterKeyProvider:
        # The first provider's key generates the data key; the second wraps it.
        multi = only(*first)
        multi.add_master_key_provider(only(*second))
        return multi

    def refused(client, message: bytes, provider) -> bool:
        try:
            client.decrypt(source=message, key_provider=provider)
        except Exception:  # noqa: BLE001 - the SDK's own error types vary by version
            return True
        return False

    try:
        k = kythira.create_client("kms").create_key(Description="aws interop")["KeyMetadata"]["Arn"]
        a = args.aws_key
        client = aws_encryption_sdk.EncryptionSDKClient(
            commitment_policy=CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT)
        context = {"purpose": "kms-layers-interop"}
        for name, first, second in (
            ("Kythira generates", (k, kythira), (a, aws)),
            ("AWS generates", (a, aws), (k, kythira)),
        ):
            text = f"{name}: one message, two KMSs".encode()
            message, header = client.encrypt(source=text, key_provider=both(first, second),
                                             encryption_context=context)
            that(f"{name}: a data key per KMS", len(header.encrypted_data_keys) == 2,
                 str(len(header.encrypted_data_keys)))
            for side, key, s in (("Kythira", k, kythira), ("AWS", a, aws)):
                try:
                    clear, dheader = client.decrypt(source=message, key_provider=only(key, s))
                    that(f"{name}: decrypts through {side} alone", clear == text, repr(clear))
                    that(f"{name}: {side} keeps the context",
                         dheader.encryption_context.get("purpose") == "kms-layers-interop")
                except Exception:  # noqa: BLE001
                    that(f"{name}: decrypts through {side} alone", False, traceback.format_exc())
        # A message under one KMS alone stays closed to the other.
        under_k, _ = client.encrypt(source=b"kythira only", key_provider=only(k, kythira))
        that("a Kythira-only message is refused by AWS", refused(client, under_k, only(a, aws)))
        under_a, _ = client.encrypt(source=b"aws only", key_provider=only(a, aws))
        that("an AWS-only message is refused by Kythira", refused(client, under_a, only(k, kythira)))
    except Exception:  # noqa: BLE001 - a crash is one failure
        failed.append(f"crashed\n{traceback.format_exc()}")
        print(f"FAIL crashed\n{traceback.format_exc()}", flush=True)

    side = "AWS KMS" if not args.aws_endpoint else "the dry-run endpoint"
    print(f"{side} requests: {aws_requests} (about ${aws_requests * PRICE_PER_REQUEST_USD:.6f})",
          flush=True)
    print(f"{passed} checks passed, {len(failed)} failed", flush=True)
    for f in failed:
        print(f"  {f}")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
