#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0
#
# Provisions the IAM role .github/workflows/s3-aws-interop.yml assumes
# (.kiro/specs/s3-compatible-storage/ task 22, Requirement 17.5): trusted
# only by GitHub's OIDC provider for jobs that declare the `s3-aws-interop`
# environment, with policy.json's permissions (buckets and SQS queues
# named kyt-s3i-*, KMS keys it creates with the kythira:s3-interop tag, and
# two IAM users for s3-tests named kyt-s3i-*). It is a role of its own, not
# a bundle of the real-cloud-tests role, whose inline policy is within a
# few characters of IAM's 10,240-character limit.
#
# The role may create IAM users only with the managed policy
# kyt-s3i-user-boundary (user-boundary.json) as their permissions
# boundary, which this script creates or updates: whatever policy the role
# puts on a user, the user can touch only kyt-s3i-* buckets.
#
# Run locally, once, with IAM-admin credentials. Then:
#   gh variable set AWS_S3_INTEROP_ROLE_ARN --body <the ARN printed>
#   gh variable set S3_AWS_INTEROP_ENABLED --body true
# and create the `s3-aws-interop` environment with Clark as its required
# reviewer, so that every run waits for his approval.
#
# Usage: provision-role.sh --github-org ORG --github-repo REPO [--role-name N]
#                          [--subject-prefix PREFIX] [--dry-run]
#
# The trusted subject's prefix comes from ../../oidc-subject.sh, which asks
# GitHub (the repository uses immutable subjects, repo:ORG@ID/REPO@ID);
# --subject-prefix overrides it.

set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
OIDC_PROVIDER_URL="token.actions.githubusercontent.com"
ROLE_NAME="kythira-ci-s3-aws-interop"
BOUNDARY_NAME="kyt-s3i-user-boundary"
ENVIRONMENT="s3-aws-interop"
GITHUB_ORG=""
GITHUB_REPO=""
SUBJECT_PREFIX=""
DRY_RUN=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --github-org) GITHUB_ORG="$2"; shift 2 ;;
        --github-repo) GITHUB_REPO="$2"; shift 2 ;;
        --role-name) ROLE_NAME="$2"; shift 2 ;;
        --subject-prefix) SUBJECT_PREFIX="$2"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) sed -n '4,/^set -euo/p' "$0" | sed '$d'; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 1 ;;
    esac
done
if [[ -z "${GITHUB_ORG}" || -z "${GITHUB_REPO}" ]]; then
    echo "ERROR: --github-org and --github-repo are required" >&2
    exit 1
fi

run() {
    if [[ "${DRY_RUN}" == 1 ]]; then
        echo "[dry-run] $*"
    else
        "$@"
    fi
}

ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
PROVIDER_ARN="arn:aws:iam::${ACCOUNT_ID}:oidc-provider/${OIDC_PROVIDER_URL}"
if ! aws iam get-open-id-connect-provider --open-id-connect-provider-arn "${PROVIDER_ARN}" \
    >/dev/null 2>&1; then
    echo "ERROR: no GitHub OIDC provider in ${ACCOUNT_ID}; run ../provision-oidc-role.sh first" >&2
    exit 1
fi

# shellcheck source-path=SCRIPTDIR source=../../oidc-subject.sh
source "${HERE}/../../oidc-subject.sh"
SUBJECT_PREFIX=$(oidc_sub_prefix "${GITHUB_ORG}" "${GITHUB_REPO}" "${SUBJECT_PREFIX}")
SUBJECT="${SUBJECT_PREFIX}:environment:${ENVIRONMENT}"
TRUST=$(cat <<EOF
{
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Federated": "${PROVIDER_ARN}"},
        "Action": "sts:AssumeRoleWithWebIdentity",
        "Condition": {"StringEquals": {
            "${OIDC_PROVIDER_URL}:aud": "sts.amazonaws.com",
            "${OIDC_PROVIDER_URL}:sub": "${SUBJECT}"
        }}
    }]
}
EOF
)
POLICY=$(sed "s/{{ACCOUNT_ID}}/${ACCOUNT_ID}/g" "${HERE}/policy.json")

echo "role ${ROLE_NAME}, trusted subject ${SUBJECT}"
if aws iam get-role --role-name "${ROLE_NAME}" >/dev/null 2>&1; then
    run aws iam update-assume-role-policy --role-name "${ROLE_NAME}" --policy-document "${TRUST}"
else
    # Three hours: s3-tests against S3 alone can take an hour.
    run aws iam create-role --role-name "${ROLE_NAME}" --assume-role-policy-document "${TRUST}" \
        --max-session-duration 10800 \
        --description "Kythira S3 AWS interop bundle (s3-compatible-storage Requirement 17.5)"
fi
BOUNDARY_ARN="arn:aws:iam::${ACCOUNT_ID}:policy/${BOUNDARY_NAME}"
if aws iam get-policy --policy-arn "${BOUNDARY_ARN}" >/dev/null 2>&1; then
    # A managed policy keeps five versions: drop the oldest non-default one.
    old=$(aws iam list-policy-versions --policy-arn "${BOUNDARY_ARN}" \
        --query 'Versions[?!IsDefaultVersion].VersionId' --output text | awk '{print $NF}')
    [[ -n "${old}" && "${old}" != "None" ]] && run aws iam delete-policy-version \
        --policy-arn "${BOUNDARY_ARN}" --version-id "${old}"
    run aws iam create-policy-version --policy-arn "${BOUNDARY_ARN}" \
        --policy-document "file://${HERE}/user-boundary.json" --set-as-default
else
    run aws iam create-policy --policy-name "${BOUNDARY_NAME}" \
        --policy-document "file://${HERE}/user-boundary.json" \
        --description "Boundary of the S3 interop bundle's s3-tests users"
fi
run aws iam put-role-policy --role-name "${ROLE_NAME}" --policy-name "${ROLE_NAME}-policy" \
    --policy-document "${POLICY}"
[[ "${DRY_RUN}" == 1 ]] && exit 0
echo "role ARN: $(aws iam get-role --role-name "${ROLE_NAME}" --query Role.Arn --output text)"
