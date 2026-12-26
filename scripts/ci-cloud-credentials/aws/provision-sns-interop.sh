#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# One-time setup for the SNS real-AWS interop job (sns-module.yml's
# interop-on-aws; .kiro/specs/sns-compatible-notifications/ task 12), run
# by an administrator with AWS credentials and gh. Safe to re-run.
#
#   1. Creates the capture function's standing execution role,
#      kythira-sns-capture, with AWSLambdaBasicExecutionRole, so CI needs
#      iam:PassRole on that one role and never iam:CreateRole.
#   2. Creates (or updates) the managed policy
#      kythira-ci-real-cloud-tests-sns-interop from policies/sns-interop.json
#      and attaches it to the CI role. sns-interop is a managed bundle, so
#      this touches nothing else on the role: the inline policy and every
#      other bundle stay as they are (no need to pass every bundle to
#      provision-oidc-role.sh).
#   3. Lets the CI role's permissions boundary pass that one role: the
#      bundle grants iam:PassRole on it, but the boundary
#      (provision-ci-role-updater.sh) caps IAM to the test node roles, and
#      the first real run was refused there. The statement is added to the
#      boundary's current document, so nothing else in it changes.
#   4. Sets the repository variables AWS_SNS_CAPTURE_ROLE_ARN and
#      REAL_CLOUD_TESTS_AWS_SNS_INTEROP_ENABLED=true.
#
# Usage:
#   scripts/ci-cloud-credentials/aws/provision-sns-interop.sh \
#       [--repo OWNER/NAME] [--role-name NAME] [--dry-run]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
RENDER="${REPO_ROOT}/scripts/ci-cloud-credentials/aws/render-ci-policy.py"
GH_REPO="bit63-org/kythira"
ROLE_NAME="kythira-ci-real-cloud-tests"
CAPTURE_ROLE="kythira-sns-capture"
DRY_RUN=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --repo) GH_REPO="$2"; shift 2 ;;
        --role-name) ROLE_NAME="$2"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) sed -n '/^# One-time/,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

run() {
    if [[ ${DRY_RUN} -eq 1 ]]; then
        { printf '[dry-run]'; printf ' %q' "$@"; printf '\n'; } >&2
    else
        "$@"
    fi
}

for tool in aws gh python3; do
    command -v "${tool}" > /dev/null || { echo "${tool} is not installed" >&2; exit 1; }
done
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
echo "[info] AWS account ${ACCOUNT_ID} as $(aws sts get-caller-identity --query Arn --output text)"
aws iam get-role --role-name "${ROLE_NAME}" > /dev/null \
    || { echo "the CI role ${ROLE_NAME} does not exist; run provision-oidc-role.sh first" >&2; exit 1; }

echo "[step] Ensure the capture role: ${CAPTURE_ROLE}"
TRUST='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}'
if ! aws iam get-role --role-name "${CAPTURE_ROLE}" > /dev/null 2>&1; then
    run aws iam create-role --role-name "${CAPTURE_ROLE}" \
        --assume-role-policy-document "${TRUST}" \
        --description "Kythira SNS interop capture function (task 12)" > /dev/null
fi
run aws iam attach-role-policy --role-name "${CAPTURE_ROLE}" \
    --policy-arn arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole
CAPTURE_ARN="arn:aws:iam::${ACCOUNT_ID}:role/${CAPTURE_ROLE}"

POLICY_NAME="${ROLE_NAME}-sns-interop"
POLICY_ARN="arn:aws:iam::${ACCOUNT_ID}:policy/${POLICY_NAME}"
POLICY=$(python3 "${RENDER}" --managed sns-interop --account-id "${ACCOUNT_ID}")
echo "[step] Ensure the managed policy: ${POLICY_NAME}"
if aws iam get-policy --policy-arn "${POLICY_ARN}" > /dev/null 2>&1; then
    # A managed policy keeps at most five versions: drop the oldest first.
    if [[ $(aws iam list-policy-versions --policy-arn "${POLICY_ARN}" \
            --query 'length(Versions)' --output text) -ge 5 ]]; then
        OLDEST=$(aws iam list-policy-versions --policy-arn "${POLICY_ARN}" \
            --query 'Versions[?!IsDefaultVersion] | sort_by(@, &CreateDate)[0].VersionId' \
            --output text)
        run aws iam delete-policy-version --policy-arn "${POLICY_ARN}" --version-id "${OLDEST}"
    fi
    run aws iam create-policy-version --policy-arn "${POLICY_ARN}" \
        --policy-document "${POLICY}" --set-as-default > /dev/null
else
    run aws iam create-policy --policy-name "${POLICY_NAME}" \
        --policy-document "${POLICY}" \
        --description "Kythira CI: SNS real-AWS interop bundle" > /dev/null
fi
run aws iam attach-role-policy --role-name "${ROLE_NAME}" --policy-arn "${POLICY_ARN}"

BOUNDARY_ARN=$(aws iam get-role --role-name "${ROLE_NAME}" \
    --query 'Role.PermissionsBoundary.PermissionsBoundaryArn' --output text)
if [[ "${BOUNDARY_ARN}" == "None" || -z "${BOUNDARY_ARN}" ]]; then
    echo "[step] ${ROLE_NAME} has no permissions boundary: nothing to widen"
else
    echo "[step] Let the boundary ${BOUNDARY_ARN##*/} pass ${CAPTURE_ROLE}"
    VERSION=$(aws iam get-policy --policy-arn "${BOUNDARY_ARN}" \
        --query Policy.DefaultVersionId --output text)
    CURRENT=$(aws iam get-policy-version --policy-arn "${BOUNDARY_ARN}" --version-id "${VERSION}" \
        --query PolicyVersion.Document --output json)
    # Same statement as provision-ci-role-updater.sh's, so a re-run of
    # either keeps it.
    WIDENED=$(CURRENT="${CURRENT}" CAPTURE_ARN="${CAPTURE_ARN}" python3 - <<'PY'
import json, os
doc = json.loads(os.environ["CURRENT"])
sid = "PassTheSnsCaptureRole"
if any(s.get("Sid") == sid for s in doc["Statement"]):
    print("")
else:
    doc["Statement"].append({
        "Sid": sid,
        "Effect": "Allow",
        "Action": "iam:PassRole",
        "Resource": os.environ["CAPTURE_ARN"],
        "Condition": {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}},
    })
    print(json.dumps(doc))
PY
)
    if [[ -z "${WIDENED}" ]]; then
        echo "[info] the boundary already allows it"
    else
        if [[ $(aws iam list-policy-versions --policy-arn "${BOUNDARY_ARN}" \
                --query 'length(Versions)' --output text) -ge 5 ]]; then
            OLDEST=$(aws iam list-policy-versions --policy-arn "${BOUNDARY_ARN}" \
                --query 'Versions[?!IsDefaultVersion] | sort_by(@, &CreateDate)[0].VersionId' \
                --output text)
            run aws iam delete-policy-version --policy-arn "${BOUNDARY_ARN}" --version-id "${OLDEST}"
        fi
        run aws iam create-policy-version --policy-arn "${BOUNDARY_ARN}" \
            --policy-document "${WIDENED}" --set-as-default > /dev/null
    fi
fi

echo "[step] Set the repository variables on ${GH_REPO}"
run gh variable set AWS_SNS_CAPTURE_ROLE_ARN --repo "${GH_REPO}" --body "${CAPTURE_ARN}"
run gh variable set REAL_CLOUD_TESTS_AWS_SNS_INTEROP_ENABLED --repo "${GH_REPO}" --body true

echo "[done] ${CAPTURE_ARN} and ${POLICY_NAME} on ${ROLE_NAME}; sns-module.yml's interop-on-aws job can run."
