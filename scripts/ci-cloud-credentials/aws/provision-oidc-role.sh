#!/usr/bin/env bash
# Copyright (c) 2026 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

# Creates everything GitHub Actions CI needs to authenticate to AWS via
# OIDC federation — no long-lived access key ever generated or stored as
# a GitHub secret. Creates (if absent) the GitHub Actions OIDC identity
# provider, an IAM role trusted only by that provider for this exact
# repository, and a least-privilege inline policy scoped to exactly the
# --bundles given.
#
# Separate from, and does not create, provision-quorum-test-node-role.sh's
# static node role — that script must be run first if --bundles includes
# ec2-quorum-manager, since this script's policy references its role ARN.
#
# .kiro/specs/ci-real-cloud-tests/ Requirement 4 / design.md Component 2.
#
# Usage:
#   scripts/ci-cloud-credentials/aws/provision-oidc-role.sh \
#       --github-org ORG --github-repo REPO --bundles BUNDLE[,BUNDLE...] \
#       [--role-name NAME] [--session-duration-seconds N] \
#       [--environment NAME] [--dry-run]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
POLICY_DIR="${REPO_ROOT}/scripts/ci-cloud-credentials/aws/policies"

GITHUB_ORG=""
GITHUB_REPO=""
BUNDLES=""
BUCKET=""
ROLE_NAME="kythira-ci-real-cloud-tests"
SESSION_DURATION="3600"
ENVIRONMENT="real-cloud-tests"
DRY_RUN=0
SUBJECT_PREFIX=""

OIDC_PROVIDER_URL="token.actions.githubusercontent.com"
OIDC_AUDIENCE="sts.amazonaws.com"
NODE_ROLE_NAME_DEFAULT="kythira-aws-quorum-test-node-role"

usage() {
    cat <<'EOF'
Usage: provision-oidc-role.sh [OPTIONS]

Creates the IAM role GitHub Actions CI assumes via OIDC federation, with
permissions scoped to exactly the bundles given. Safe to re-run — running
again with a different --bundles value replaces the role's policy content
(disabling a bundle and re-running revokes that bundle's permissions).

Required:
  --github-org ORG        e.g. bit63-org
  --github-repo REPO      e.g. kythira
  --bundles LIST          Comma-separated, one per policies/*.json:
                           ec2-quorum-manager,asg-quorum-manager,
                           ca-cluster-node,ca-cluster-node-rpc-tls,ami-build,
                           object-persistence,cloudwatch-monitoring,perf-cloud,
                           acm-pca
                           (any non-empty subset)
                          WARNING: this rebuilds the inline policy WHOLESALE, so
                           a bundle you leave out loses its permissions. To add
                           one permission, pass all nine, not just the bundle
                           you edited. This list omitted cloudwatch-monitoring
                           and perf-cloud until 2026-09-29, so anyone following
                           it silently revoked both -- and perf-cloud.yml
                           assumes this same role.

Optional:
  --bucket NAME                  S3 bucket the object-persistence bundle is
                                  scoped to (substituted for {{BUCKET}});
                                  required when that bundle is selected.
                                  Defaults to provision-object-persistence-
                                  bucket.sh's own default, kythira-ci-<account>
  --role-name NAME               default: kythira-ci-real-cloud-tests
  --session-duration-seconds N   default: 3600 (one hour)
  --environment NAME             GitHub Environment the role trusts.
                                  default: real-cloud-tests. The trust
                                  policy matches the OIDC subject
                                  repo:ORG/REPO:environment:NAME exactly,
                                  so only a job that declares this
                                  environment (and so passes its
                                  protection rules) can assume the role.
  --subject-prefix PREFIX        OIDC sub prefix to trust, e.g.
                                  repo:bit63-org@359328292/kythira@1148357760.
                                  default: read from the repository's OIDC
                                  settings (immutable subjects carry the
                                  repository and owner ids)
  --dry-run                      Print the AWS CLI calls that would run
                                  without executing them
  -h, --help                     Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --github-org) GITHUB_ORG="$2"; shift 2 ;;
        --github-repo) GITHUB_REPO="$2"; shift 2 ;;
        --bundles) BUNDLES="$2"; shift 2 ;;
        --bucket) BUCKET="$2"; shift 2 ;;
        --role-name) ROLE_NAME="$2"; shift 2 ;;
        --session-duration-seconds) SESSION_DURATION="$2"; shift 2 ;;
        --environment) ENVIRONMENT="$2"; shift 2 ;;
        --subject-prefix) SUBJECT_PREFIX="$2"; shift 2 ;;
        --ref-restriction)
            echo "ERROR: --ref-restriction was removed; the role now trusts one" \
                 "GitHub Environment (--environment, default real-cloud-tests)." >&2
            exit 1 ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown argument: $1" >&2; usage >&2; exit 1 ;;
    esac
done

if [[ -z "${GITHUB_ORG}" || -z "${GITHUB_REPO}" || -z "${BUNDLES}" ]]; then
    echo "ERROR: --github-org, --github-repo, and --bundles are all required." >&2
    usage >&2
    exit 1
fi

run() {
    if [[ "${DRY_RUN}" == "1" ]]; then
        echo "[dry-run] $*"
    else
        "$@"
    fi
}

echo "[step] Sanity check: local AWS credentials"
if ! ACCOUNT_ID=$(aws sts get-caller-identity --query 'Account' --output text 2>/dev/null); then
    echo "ERROR: 'aws sts get-caller-identity' failed — configure local AWS credentials" \
         "with IAM admin rights before running this script." >&2
    exit 1
fi
echo "  account: ${ACCOUNT_ID}"

echo "[step] Ensure GitHub Actions OIDC identity provider"
EXISTING_PROVIDER_ARN=$(aws iam list-open-id-connect-providers \
    --query "OpenIDConnectProviderList[?contains(Arn, '${OIDC_PROVIDER_URL}')].Arn | [0]" \
    --output text 2>/dev/null || true)
if [[ -n "${EXISTING_PROVIDER_ARN}" && "${EXISTING_PROVIDER_ARN}" != "None" ]]; then
    echo "  already exists: ${EXISTING_PROVIDER_ARN}"
else
    # aws iam create-open-id-connect-provider requires at least one
    # thumbprint entry even though AWS no longer validates it against the
    # actual TLS chain for well-known providers. The value here is the
    # SHA-1 fingerprint of the root CA currently at the top of
    # token.actions.githubusercontent.com's certificate chain (re-derive
    # with: echo | openssl s_client -showcerts -connect
    # token.actions.githubusercontent.com:443 2>/dev/null | openssl x509
    # -noout -fingerprint -sha1, taking the last cert in the chain).
    run aws iam create-open-id-connect-provider \
        --url "https://${OIDC_PROVIDER_URL}" \
        --client-id-list "${OIDC_AUDIENCE}" \
        --thumbprint-list "ab9d0263244dd0326eb67015705a667e79cfe998"
fi

echo "[step] Build trust policy"
# An exact match on the environment subject, not StringLike on
# repo:ORG/REPO:*. The wildcard let a workflow on any branch assume the
# role without declaring the environment, so the environment's reviewers
# and branch rules never ran. GitHub issues this subject to every job that
# declares `environment: NAME`, and only to such jobs.
# shellcheck source=../oidc-subject.sh
source "$(dirname "${BASH_SOURCE[0]}")/../oidc-subject.sh"
SUBJECT_PREFIX=$(oidc_sub_prefix "${GITHUB_ORG}" "${GITHUB_REPO}" "${SUBJECT_PREFIX}")
SUBJECT="${SUBJECT_PREFIX}:environment:${ENVIRONMENT}"
echo "  trusted subject: ${SUBJECT}"
TRUST_POLICY=$(cat <<EOF
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Federated": "arn:aws:iam::${ACCOUNT_ID}:oidc-provider/${OIDC_PROVIDER_URL}"},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {
                    "${OIDC_PROVIDER_URL}:aud": "${OIDC_AUDIENCE}",
                    "${OIDC_PROVIDER_URL}:sub": "${SUBJECT}"
                }
            }
        }
    ]
}
EOF
)

echo "[step] Ensure IAM role: ${ROLE_NAME}"
if aws iam get-role --role-name "${ROLE_NAME}" >/dev/null 2>&1; then
    echo "  already exists"
    run aws iam update-assume-role-policy \
        --role-name "${ROLE_NAME}" \
        --policy-document "${TRUST_POLICY}"
else
    run aws iam create-role \
        --role-name "${ROLE_NAME}" \
        --assume-role-policy-document "${TRUST_POLICY}" \
        --max-session-duration "${SESSION_DURATION}" \
        --description "kythira CI real-cloud-tests OIDC role - .kiro/specs/ci-real-cloud-tests/"
fi
# No permissions boundary is attached — this role never holds
# iam:CreateRole (or any IAM-write action), so there is nothing for a
# boundary to constrain. .kiro/specs/ci-real-cloud-tests/ Requirement 3.3.

echo "[step] Build bundle policy for: ${BUNDLES}"
IFS=',' read -ra BUNDLE_LIST <<< "${BUNDLES}"
for bundle in "${BUNDLE_LIST[@]}"; do
    POLICY_FILE="${POLICY_DIR}/${bundle}.json"
    if [[ ! -f "${POLICY_FILE}" ]]; then
        echo "ERROR: unknown bundle '${bundle}' — no ${POLICY_FILE}" >&2
        echo "       valid bundles: $(ls "${POLICY_DIR}" | sed 's/\.json$//' | tr '\n' ' ')" >&2
        exit 1
    fi
    # The object-persistence bundle scopes its statements to one bucket and
    # one prefix inside it, so its policy carries a {{BUCKET}} placeholder the
    # other bundles have no use for. Defaulted rather than demanded, to the
    # same name provision-object-persistence-bucket.sh creates by default —
    # but only defaulted, never guessed silently: the substitution is echoed
    # below so a mismatch between the two scripts is visible in the output
    # rather than in a 403 six weeks later.
    if grep -q '{{BUCKET}}' "${POLICY_FILE}"; then
        if [[ -z "${BUCKET}" ]]; then
            BUCKET="kythira-ci-${ACCOUNT_ID}"
            echo "  --bucket not given; scoping '${bundle}' to the default bucket ${BUCKET}"
        else
            echo "  scoping '${bundle}' to bucket ${BUCKET}"
        fi
    fi
done
# render-ci-policy.py substitutes the placeholders, collapses the tagging
# statements the EC2 bundles share (IAM rejects a repeated Sid) and refuses
# a document over the inline policy size limit. CI runs its --check mode.
BUNDLE_POLICY=$(python3 "${REPO_ROOT}/scripts/ci-cloud-credentials/aws/render-ci-policy.py" \
    --bundles "${BUNDLES}" --account-id "${ACCOUNT_ID}" --bucket "${BUCKET}")

echo "[step] Ensure inline policy: ${ROLE_NAME}-policy"
# put-role-policy replaces the named policy's content wholesale — running
# this script again with a bundle removed from --bundles genuinely revokes
# that bundle's permissions, not merely stops using them.
run aws iam put-role-policy \
    --role-name "${ROLE_NAME}" \
    --policy-name "${ROLE_NAME}-policy" \
    --policy-document "${BUNDLE_POLICY}"

# A bundle in render-ci-policy.py's MANAGED_BUNDLES is left out of the
# inline policy above (whose 10,240 characters every other bundle shares)
# and gets a customer-managed policy of its own, ${ROLE_NAME}-<bundle>,
# attached to the role. Re-running replaces its content with a new default
# version, pruning the oldest when IAM's five-version limit is reached.
MANAGED=$(python3 "${REPO_ROOT}/scripts/ci-cloud-credentials/aws/render-ci-policy.py" \
    --list-managed "${BUNDLES}")
IFS=',' read -ra MANAGED_LIST <<< "${MANAGED}"
for bundle in "${MANAGED_LIST[@]}"; do
    MANAGED_NAME="${ROLE_NAME}-${bundle}"
    MANAGED_ARN="arn:aws:iam::${ACCOUNT_ID}:policy/${MANAGED_NAME}"
    MANAGED_POLICY=$(python3 "${REPO_ROOT}/scripts/ci-cloud-credentials/aws/render-ci-policy.py" \
        --managed "${bundle}" --account-id "${ACCOUNT_ID}" --bucket "${BUCKET}")
    echo "[step] Ensure managed policy: ${MANAGED_NAME}"
    if aws iam get-policy --policy-arn "${MANAGED_ARN}" > /dev/null 2>&1; then
        VERSIONS=$(aws iam list-policy-versions --policy-arn "${MANAGED_ARN}" \
            --query 'length(Versions)' --output text)
        if [[ "${VERSIONS}" -ge 5 ]]; then
            OLDEST=$(aws iam list-policy-versions --policy-arn "${MANAGED_ARN}" \
                --query 'sort_by(Versions[?!IsDefaultVersion], &CreateDate)[0].VersionId' \
                --output text)
            run aws iam delete-policy-version --policy-arn "${MANAGED_ARN}" \
                --version-id "${OLDEST}"
        fi
        run aws iam create-policy-version --policy-arn "${MANAGED_ARN}" \
            --policy-document "${MANAGED_POLICY}" --set-as-default
    else
        run aws iam create-policy --policy-name "${MANAGED_NAME}" \
            --policy-document "${MANAGED_POLICY}" \
            --description "kythira CI role: the ${bundle} bundle"
    fi
    run aws iam attach-role-policy --role-name "${ROLE_NAME}" --policy-arn "${MANAGED_ARN}"
done

if [[ "${DRY_RUN}" == "1" ]]; then
    echo "[dry-run] done — no changes made"
    exit 0
fi

ROLE_ARN=$(aws iam get-role --role-name "${ROLE_NAME}" --query 'Role.Arn' --output text)
echo ""
echo "CI role ARN: ${ROLE_ARN}"
echo ""
echo "Next, set repository variables (requires a repo admin / gh CLI logged in):"
echo "  gh variable set AWS_CI_ROLE_ARN --body '${ROLE_ARN}'"
echo "  gh variable set REAL_CLOUD_TESTS_ENABLED --body true"
echo "  gh variable set REAL_CLOUD_TESTS_AWS_ENABLED --body true"
for bundle in "${BUNDLE_LIST[@]}"; do
    case "${bundle}" in
        ec2-quorum-manager) VAR="REAL_CLOUD_TESTS_AWS_EC2_QUORUM_ENABLED" ;;
        asg-quorum-manager) VAR="REAL_CLOUD_TESTS_AWS_ASG_QUORUM_ENABLED" ;;
        ca-cluster-node) VAR="REAL_CLOUD_TESTS_AWS_CA_CLUSTER_ENABLED" ;;
        ca-cluster-node-rpc-tls) VAR="REAL_CLOUD_TESTS_AWS_CA_CLUSTER_RPC_TLS_ENABLED" ;;
        ami-build) VAR="REAL_CLOUD_TESTS_AWS_AMI_BUILD_ENABLED" ;;
        object-persistence) VAR="REAL_CLOUD_TESTS_AWS_OBJECT_PERSISTENCE_ENABLED" ;;
        acm-pca) VAR="REAL_CLOUD_TESTS_AWS_ACM_PCA_ENABLED" ;;
        *) continue ;;
    esac
    echo "  gh variable set ${VAR} --body true"
done
if [[ ",${BUNDLES}," == *",object-persistence,"* ]]; then
    echo "  gh variable set AWS_OBJECT_PERSISTENCE_BUCKET --body '${BUCKET}'"
fi
if [[ ",${BUNDLES}," == *",ec2-quorum-manager,"* ]]; then
    echo ""
    echo "Note: the ec2-quorum-manager bundle references role"
    echo "  arn:aws:iam::${ACCOUNT_ID}:role/${NODE_ROLE_NAME_DEFAULT}"
    echo "Make sure provision-quorum-test-node-role.sh has already been run"
    echo "(with default naming, or update policies/ec2-quorum-manager.json"
    echo "and re-run this script if you used --role-name to rename it)."
fi
