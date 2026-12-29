#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Creates one fleet's image signing keys in AWS KMS and the role the
# release workflow's sign job assumes to use them
# (.kiro/specs/image-release-pipeline/ Requirements 3.1-3.3 and 3.6,
# task 3; design "Signing keys", option A).
#
# Per fleet:
#   alias/kythira-images-<fleet>-image  ECC_NIST_EDWARDS25519, SIGN_VERIFY:
#                                       signs HostImage descriptors and
#                                       HostRelease records (Ed25519)
#   alias/kythira-images-<fleet>-db     RSA_2048, SIGN_VERIFY: the Secure
#                                       Boot db key UKIs are signed with
#   kythira-image-release-<fleet>       IAM role trusted only by the OIDC
#                                       subject of the image-release-<fleet>
#                                       environment (main only, Clark the
#                                       required reviewer), allowed kms:Sign
#                                       and kms:GetPublicKey on those two
#                                       keys and nothing else
#   kythira-image-audit-<fleet>         IAM role trusted only by the
#                                       image-audit-<fleet> environment's
#                                       subject, allowed
#                                       cloudtrail:LookupEvents alone (the
#                                       weekly audit, task 9b)
#
# Neither key can be exported, and each key's own policy gives kms:Sign to
# that role alone: the account's administrators can manage, disable and
# schedule deletion of the keys, but not sign with them, so a leaked admin
# credential cannot mint an image either. CloudTrail records every Sign
# call, which the weekly audit job (task 9) matches against the ledger.
#
# --proof creates instead one throwaway Ed25519 key, for task 3's one-off
# check that a KMS signature verifies with antikythera's check, and
# prints the commands for that check and for scheduling the key's
# deletion afterwards.
#
# DRY RUN BY DEFAULT: without --apply this only prints the calls it would
# make. Creating keys, aliases or roles needs Clark's go.
#
# Usage:
#   scripts/ci-cloud-credentials/aws/provision-image-release-keys.sh \
#       --fleet NAME [--github-org ORG --github-repo REPO]
#       [--subject-prefix PREFIX] [--region REGION] [--apply]
#   scripts/ci-cloud-credentials/aws/provision-image-release-keys.sh \
#       --proof [--region REGION] [--apply]
set -euo pipefail

FLEET=""
PROOF=0
APPLY=0
GITHUB_ORG="bit63-org"
GITHUB_REPO="kythira"
SUBJECT_PREFIX=""
REGION="${AWS_REGION:-us-east-1}"
OIDC_PROVIDER_URL="token.actions.githubusercontent.com"
OIDC_AUDIENCE="sts.amazonaws.com"
SESSION_DURATION=3600

usage() {
    awk '/^# Creates one fleet/{p=1} p&&/^#/{sub(/^# ?/,""); print; next} p{exit}' \
        "${BASH_SOURCE[0]}"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --fleet) FLEET="$2"; shift 2 ;;
        --proof) PROOF=1; shift ;;
        --github-org) GITHUB_ORG="$2"; shift 2 ;;
        --github-repo) GITHUB_REPO="$2"; shift 2 ;;
        --subject-prefix) SUBJECT_PREFIX="$2"; shift 2 ;;
        --region) REGION="$2"; shift 2 ;;
        --apply) APPLY=1; shift ;;
        -h | --help) usage; exit 0 ;;
        *) echo "ERROR: unknown argument: $1" >&2; usage >&2; exit 1 ;;
    esac
done

if [[ "${PROOF}" -eq 1 ]]; then
    [[ -z "${FLEET}" ]] || { echo "ERROR: --proof makes a throwaway key; it takes no --fleet" >&2; exit 1; }
else
    # A fleet name goes into key aliases, a role name and an environment
    # name; the test fleet's keys are per run and never live in KMS.
    [[ "${FLEET}" =~ ^[a-z][a-z0-9-]{0,30}$ ]] ||
        { echo "ERROR: --fleet NAME: lowercase letters, digits and '-', 1 to 31" >&2; exit 1; }
    [[ "${FLEET}" != test ]] ||
        { echo "ERROR: the test fleet's keys are made per run in the sign job, not in KMS" >&2; exit 1; }
fi

run() {
    if [[ "${APPLY}" -eq 1 ]]; then
        "$@"
    else
        printf '[dry-run]'
        printf ' %q' "$@"
        printf '\n'
    fi
}

echo "[step] Local AWS credentials"
if ! ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text 2>/dev/null); then
    if [[ "${APPLY}" -eq 1 ]]; then
        echo "ERROR: 'aws sts get-caller-identity' failed; configure admin credentials locally" >&2
        exit 1
    fi
    ACCOUNT_ID="123456789012"
    echo "  no credentials; dry run with placeholder account ${ACCOUNT_ID}"
fi
echo "  account ${ACCOUNT_ID}, region ${REGION}"

# The key policy: administrators manage the key but cannot sign with it;
# only SIGNER (a role ARN, or empty for the proof key, signed by the
# operator running the proof) may sign and read the public key.
key_policy() {
    local signer="$1"
    python3 - "${ACCOUNT_ID}" "${signer}" <<'EOF'
import json, sys
account, signer = sys.argv[1], sys.argv[2]
admin = [
    "kms:Create*", "kms:Describe*", "kms:Enable*", "kms:List*", "kms:Put*",
    "kms:Update*", "kms:Revoke*", "kms:Disable*", "kms:Get*", "kms:Delete*",
    "kms:TagResource", "kms:UntagResource", "kms:ScheduleKeyDeletion",
    "kms:CancelKeyDeletion",
]
statements = [{
    "Sid": "AdministerButNotSign",
    "Effect": "Allow",
    "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
    "Action": admin,
    "Resource": "*",
}]
principal = signer or f"arn:aws:iam::{account}:root"
statements.append({
    "Sid": "SignOnlyFromTheReleaseRole" if signer else "ProofSignByTheOperator",
    "Effect": "Allow",
    "Principal": {"AWS": principal},
    "Action": ["kms:Sign", "kms:GetPublicKey"],
    "Resource": "*",
})
print(json.dumps({"Version": "2012-10-17", "Statement": statements}))
EOF
}

# Prints the key ID behind ALIAS, or nothing.
alias_target() {
    aws kms list-aliases --region "${REGION}" \
        --query "Aliases[?AliasName=='$1'].TargetKeyId | [0]" --output text 2>/dev/null |
        grep -v '^None$' || true
}

TMP_ERR=$(mktemp)
trap 'rm -f "${TMP_ERR}"' EXIT

ensure_key() {
    local alias="$1" spec="$2" description="$3" signer="$4"
    echo "[step] Key ${alias} (${spec})"
    local key_id
    key_id="$(alias_target "${alias}")"
    ENSURED_KEY_ID="${key_id:-KEY_ID}"
    if [[ -n "${key_id}" ]]; then
        echo "  exists: ${key_id}; refreshing its policy"
        run aws kms put-key-policy --region "${REGION}" --key-id "${key_id}" \
            --policy-name default --policy "$(key_policy "${signer}")"
        return
    fi
    if [[ "${APPLY}" -eq 1 ]]; then
        # A role made seconds ago is not yet visible to KMS, which then
        # refuses the policy naming it ("invalid principals"): IAM is
        # eventually consistent. Retry that one error for up to two
        # minutes; any other error stops at once.
        local attempt err
        for attempt in 1 2 3 4 5 6 7 8 9 10 11 12; do
            if key_id=$(aws kms create-key --region "${REGION}" --key-spec "${spec}" \
                --key-usage SIGN_VERIFY --description "${description}" \
                --policy "$(key_policy "${signer}")" \
                --tags TagKey=kythira:purpose,TagValue=image-release \
                --query KeyMetadata.KeyId --output text 2>"${TMP_ERR}"); then
                break
            fi
            err=$(cat "${TMP_ERR}")
            if [[ "${err}" != *MalformedPolicyDocumentException* || "${attempt}" -eq 12 ]]; then
                echo "${err}" >&2
                exit 1
            fi
            echo "  KMS does not see the role yet; retrying in 10 s (${attempt}/12)"
            sleep 10
        done
        ENSURED_KEY_ID="${key_id}"
        aws kms create-alias --region "${REGION}" --alias-name "${alias}" --target-key-id "${key_id}"
        echo "  created ${key_id}"
    else
        run aws kms create-key --region "${REGION}" --key-spec "${spec}" --key-usage SIGN_VERIFY \
            --description "${description}" --policy "$(key_policy "${signer}")"
        run aws kms create-alias --region "${REGION}" --alias-name "${alias}" --target-key-id KEY_ID
    fi
}

if [[ "${PROOF}" -eq 1 ]]; then
    PROOF_ALIAS="alias/kythira-images-proof-$(date -u +%Y%m%d)"
    ensure_key "${PROOF_ALIAS}" ECC_NIST_EDWARDS25519 \
        "Throwaway: proves KMS Ed25519 signatures verify with antikythera (image-release-pipeline task 3)" ""
    # schedule-key-deletion takes a key ID or ARN, never an alias.
    PROOF_KEY_ID="${ENSURED_KEY_ID}"
    cat <<EOF

[next] With an antikythera build (ak-image-pack, ak-image-sign) on PATH:
  ak-image-pack --host --out /tmp/proof --image-version 1 --signing-key-id 1 IMAGE
  D=/tmp/proof/<printed digest>
  ak-image-sign --signed-bytes descriptor "\$D" >/tmp/proof/d.msg
  ak-image-sign --signed-bytes release "\$D" >/tmp/proof/r.msg
  releases/kms_sign.py sign --key kms:${PROOF_ALIAS} --alg ed25519 --in /tmp/proof/d.msg --out /tmp/proof/d.sig
  releases/kms_sign.py sign --key kms:${PROOF_ALIAS} --alg ed25519 --in /tmp/proof/r.msg --out /tmp/proof/r.sig
  releases/kms_sign.py public-key --key kms:${PROOF_ALIAS} --out /tmp/proof/pub.pem
  ak-image-sign --image-keys "1:\$(openssl pkey -pubin -in /tmp/proof/pub.pem -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \\n')" \\
      --sig-descriptor /tmp/proof/d.sig --sig-release /tmp/proof/r.sig "\$D"
Then delete the key (7 days is KMS's shortest window):
  aws kms schedule-key-deletion --region ${REGION} --key-id ${PROOF_KEY_ID} --pending-window-in-days 7
  aws kms delete-alias --region ${REGION} --alias-name ${PROOF_ALIAS}
EOF
    exit 0
fi

ROLE_NAME="kythira-image-release-${FLEET}"
ROLE_ARN="arn:aws:iam::${ACCOUNT_ID}:role/${ROLE_NAME}"
ENVIRONMENT="image-release-${FLEET}"

echo "[step] Trust policy for ${ROLE_NAME}"
if [[ -z "${SUBJECT_PREFIX}" && "${APPLY}" -eq 0 ]] && ! command -v gh >/dev/null 2>&1; then
    SUBJECT_PREFIX="repo:${GITHUB_ORG}/${GITHUB_REPO}"
fi
# shellcheck source-path=SCRIPTDIR source=../oidc-subject.sh
source "$(dirname "${BASH_SOURCE[0]}")/../oidc-subject.sh"
SUBJECT_PREFIX=$(oidc_sub_prefix "${GITHUB_ORG}" "${GITHUB_REPO}" "${SUBJECT_PREFIX}")
SUBJECT="${SUBJECT_PREFIX}:environment:${ENVIRONMENT}"
echo "  trusted subject: ${SUBJECT}"
TRUST_POLICY=$(python3 - "${ACCOUNT_ID}" "${OIDC_PROVIDER_URL}" "${OIDC_AUDIENCE}" "${SUBJECT}" <<'EOF'
import json, sys
account, provider, audience, subject = sys.argv[1:]
print(json.dumps({"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow",
    "Principal": {"Federated": f"arn:aws:iam::{account}:oidc-provider/{provider}"},
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {"StringEquals": {f"{provider}:aud": audience, f"{provider}:sub": subject}},
}]}))
EOF
)

echo "[step] Role ${ROLE_NAME}"
if aws iam get-role --role-name "${ROLE_NAME}" >/dev/null 2>&1; then
    echo "  exists; refreshing its trust policy"
    run aws iam update-assume-role-policy --role-name "${ROLE_NAME}" \
        --policy-document "${TRUST_POLICY}"
else
    run aws iam create-role --role-name "${ROLE_NAME}" \
        --assume-role-policy-document "${TRUST_POLICY}" \
        --max-session-duration "${SESSION_DURATION}" \
        --description "kythira image release signing for fleet ${FLEET} - .kiro/specs/image-release-pipeline/"
fi

# The keys after the role: their policies name the role, and KMS refuses a
# policy naming a principal that does not exist yet.
IMAGE_ALIAS="alias/kythira-images-${FLEET}-image"
DB_ALIAS="alias/kythira-images-${FLEET}-db"
ensure_key "${IMAGE_ALIAS}" ECC_NIST_EDWARDS25519 \
    "kythira fleet ${FLEET}: image signing key (HostImage, HostRelease)" "${ROLE_ARN}"
ensure_key "${DB_ALIAS}" RSA_2048 "kythira fleet ${FLEET}: Secure Boot db key" "${ROLE_ARN}"

echo "[step] Role policy: Sign and GetPublicKey on the two keys, by alias"
ROLE_POLICY=$(python3 - "${ACCOUNT_ID}" "${REGION}" "${IMAGE_ALIAS}" "${DB_ALIAS}" <<'EOF'
import json, sys
account, region, image_alias, db_alias = sys.argv[1:]
print(json.dumps({"Version": "2012-10-17", "Statement": [{
    "Sid": "SignWithTheFleetKeysOnly",
    "Effect": "Allow",
    "Action": ["kms:Sign", "kms:GetPublicKey"],
    "Resource": f"arn:aws:kms:{region}:{account}:key/*",
    "Condition": {"ForAnyValue:StringEquals": {"kms:ResourceAliases": [image_alias, db_alias]}},
}]}))
EOF
)
run aws iam put-role-policy --role-name "${ROLE_NAME}" \
    --policy-name "${ROLE_NAME}-sign" --policy-document "${ROLE_POLICY}"

# The audit job's role (task 9b): it reads CloudTrail's Sign events and
# nothing else. It may not sign, read a key or touch the store: the job
# reads the ledger from the fleet's store with the fleet runner's own
# access, as the publish job does.
AUDIT_ROLE_NAME="kythira-image-audit-${FLEET}"
AUDIT_ENVIRONMENT="image-audit-${FLEET}"
AUDIT_SUBJECT="${SUBJECT_PREFIX}:environment:${AUDIT_ENVIRONMENT}"
echo "[step] Role ${AUDIT_ROLE_NAME} (trusted subject ${AUDIT_SUBJECT})"
AUDIT_TRUST=$(python3 - "${ACCOUNT_ID}" "${OIDC_PROVIDER_URL}" "${OIDC_AUDIENCE}" "${AUDIT_SUBJECT}" <<'EOF'
import json, sys
account, provider, audience, subject = sys.argv[1:]
print(json.dumps({"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow",
    "Principal": {"Federated": f"arn:aws:iam::{account}:oidc-provider/{provider}"},
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {"StringEquals": {f"{provider}:aud": audience, f"{provider}:sub": subject}},
}]}))
EOF
)
if aws iam get-role --role-name "${AUDIT_ROLE_NAME}" >/dev/null 2>&1; then
    echo "  exists; refreshing its trust policy"
    run aws iam update-assume-role-policy --role-name "${AUDIT_ROLE_NAME}" \
        --policy-document "${AUDIT_TRUST}"
else
    run aws iam create-role --role-name "${AUDIT_ROLE_NAME}" \
        --assume-role-policy-document "${AUDIT_TRUST}" \
        --max-session-duration "${SESSION_DURATION}" \
        --description "kythira image release audit for fleet ${FLEET} (read-only) - .kiro/specs/image-release-pipeline/"
fi
# LookupEvents has no resource-level permissions, so "*" is the only
# resource it takes; it reads events and changes nothing.
AUDIT_POLICY='{"Version": "2012-10-17", "Statement": [{"Sid": "ReadSignEvents", "Effect": "Allow", "Action": ["cloudtrail:LookupEvents"], "Resource": "*"}]}'
run aws iam put-role-policy --role-name "${AUDIT_ROLE_NAME}" \
    --policy-name "${AUDIT_ROLE_NAME}-read" --policy-document "${AUDIT_POLICY}"

cat <<EOF

[next] In the environment ${AUDIT_ENVIRONMENT} (no reviewers; its job is
scheduled), variables:
  AWS_ROLE_ARN          arn:aws:iam::${ACCOUNT_ID}:role/${AUDIT_ROLE_NAME}
  AWS_REGION            ${REGION}
  IMAGE_KEY_ARN         the image key's ARN (aws kms describe-key --key-id ${IMAGE_ALIAS})
  DB_KEY_ARN            the db key's ARN (aws kms describe-key --key-id ${DB_ALIAS})
  IMAGE_STORE           the fleet's store, s3://BUCKET[/PREFIX]
  IMAGE_STORE_ENDPOINT  its S3 endpoint, if not AWS's
and secrets IMAGE_STORE_READ_ACCESS_KEY_ID / _SECRET_ACCESS_KEY: a key
that can only read the store's v1/releases/ (the ledger).
EOF

cat <<EOF

[next] In the environment ${ENVIRONMENT} (Clark sets it: the cloud proxy
refuses the environments API), variables:
  AWS_ROLE_ARN    ${ROLE_ARN}
  AWS_REGION      ${REGION}
  IMAGE_KEY       kms:${IMAGE_ALIAS}
  DB_KEY          kms:${DB_ALIAS}
Then make the fleet profile's db-cert with the "Image db certificate"
workflow (image-db-cert.yml, fleet ${FLEET}): only the role above may sign
with the db key, so it runs in ${ENVIRONMENT} and waits for approval.
EOF
