# AWS real-cloud-tests setup

Sets up short-lived, OIDC-federated AWS credentials for
`.github/workflows/real-cloud-tests.yml`'s `aws` job, and (for the
`ec2-quorum-manager` bundle only) the static IAM identity its test EC2
instances launch with. See [`../README.md`](../README.md) for the
three-level toggle model and service-bundle concept this document assumes.

## Prerequisites

- An AWS account, billing enabled.
- The `aws` CLI installed and configured **locally** (not in CI) with
  credentials that have IAM-admin permissions — `iam:CreateRole`,
  `iam:PutRolePolicy`, `iam:CreateInstanceProfile`,
  `iam:CreateOpenIDConnectProvider`, and related read actions. These
  credentials are only ever used locally, by the operator running the
  scripts below, once. Neither script grants CI itself any of these
  permissions.
- The GitHub CLI (`gh`) installed and authenticated, with admin access to
  this repository (to set repository variables).
- `python3` on `PATH` (used internally by `provision-oidc-role.sh` to merge
  bundle policy JSON — no third-party packages required).

## First-time setup

**Order matters if you're enabling `ec2-quorum-manager`**: its bundle policy
references the static node role's ARN by well-known name, so that role must
exist before you provision the CI role. If you're only enabling
`ca-cluster-node` and/or `ca-cluster-node-rpc-tls`, skip straight to step 2.

### 1. Provision the static quorum-test-node role (only if enabling `ec2-quorum-manager`)

```sh
scripts/ci-cloud-credentials/aws/provision-quorum-test-node-role.sh
```

Creates `kythira-aws-quorum-test-node-role` and
`kythira-aws-quorum-test-node-profile` with the defaults `RunInstances`
expects. Run with `--dry-run` first if you want to see the exact AWS CLI
calls without making them. Safe to re-run — every step checks for existing
state first.

For the chaos_node crash test (`aws_chaos_node_crash_real_ec2_test`,
repository variable `REAL_CLOUD_TESTS_AWS_CHAOS_CRASH_ENABLED`), also run it
with `--leader`:

```sh
scripts/ci-cloud-credentials/aws/provision-quorum-test-node-role.sh --leader
```

That creates a separate `kythira-aws-chaos-node-role` and
`kythira-aws-chaos-node-profile`. In that test the Raft leader on an
instance owns `aws_ec2_quorum_manager`, so this role may run, tag (at launch
only) and terminate instances carrying `kythira:managed-by=ec2_quorum_manager`,
and pass itself to the replacements it launches. The plain node role above
keeps only `sts:GetCallerIdentity`. The CI role's `ec2-quorum-manager` bundle
may pass either role (`kythira-aws-*-node-role`).

### 2. Provision the CI identity

```sh
scripts/ci-cloud-credentials/aws/provision-oidc-role.sh \
    --github-org <org> --github-repo <repo> \
    --bundles ec2-quorum-manager,ca-cluster-node,ca-cluster-node-rpc-tls
```

Pass only the bundles you actually want CI to be able to run — a bundle
left out of `--bundles` grants the CI role none of that bundle's
permissions. Creates (if absent) the GitHub Actions OIDC provider, the
`kythira-ci-real-cloud-tests` IAM role trusted only by the exact OIDC
subject `repo:<org>/<repo>:environment:real-cloud-tests`, and an inline
policy scoped to exactly the bundles given. Only a job that declares
`environment: real-cloud-tests` can assume the role, so the environment's
protection rules (required reviewers, deployment branches) gate every use of
it; pass `--environment NAME` to trust a different environment. Prints the resulting role ARN and the exact `gh variable set`
commands to run next.

### 3. Set repository variables

Run the `gh variable set` commands the previous step printed, e.g.:

```sh
gh variable set AWS_CI_ROLE_ARN --body 'arn:aws:iam::123456789012:role/kythira-ci-real-cloud-tests'
gh variable set REAL_CLOUD_TESTS_ENABLED --body true
gh variable set REAL_CLOUD_TESTS_AWS_ENABLED --body true
gh variable set REAL_CLOUD_TESTS_AWS_EC2_QUORUM_ENABLED --body true
```

(one `REAL_CLOUD_TESTS_AWS_<BUNDLE>_ENABLED` per bundle you provisioned).
Optionally also set `AWS_REAL_CLOUD_TESTS_REGION` (defaults to
`us-east-1` if unset).

The CloudWatch monitoring-config test (`aws-monitoring` job;
`scripts/real-cloud-monitoring/aws-cloudwatch.sh`) uses the same CI role
but its own toggle, `REAL_CLOUD_TESTS_AWS_MONITORING_ENABLED` — include
`cloudwatch-monitoring` in `--bundles` when provisioning if you enable it.
Its permissions are CloudWatch Logs ingest/read scoped to the
`/kythira/chaos-node/*` log groups plus `cloudwatch:ListMetrics`; cost per
run is effectively zero (a handful of log events, deleted afterwards).

## Adding or removing a bundle later

Re-run `provision-oidc-role.sh` with the full new `--bundles` list — it
replaces the CI role's policy content wholesale, so a bundle left out of a
later run genuinely loses that bundle's permissions, not merely stops using
them (verify with `aws iam get-role-policy --role-name
kythira-ci-real-cloud-tests --policy-name kythira-ci-real-cloud-tests-policy`
if you want to confirm). Then flip the corresponding
`REAL_CLOUD_TESTS_AWS_<BUNDLE>_ENABLED` repository variable with
`gh variable set`.

## Re-applying the policy from GitHub, with approval

A bundle edit merged to main reaches AWS through the **Reprovision AWS CI
role** workflow (`.github/workflows/reprovision-aws-ci-role.yml`), with no
local admin credentials. Each run waits for a required reviewer's approval.

One-time setup, as an IAM admin:

```sh
scripts/ci-cloud-credentials/aws/provision-ci-role-updater.sh \
    --github-org bit63-org --github-repo kythira --reviewer <your-login>
```

It creates or updates:

- `kythira-ci-real-cloud-tests-boundary`, set as the CI role's permissions
  boundary. It allows everything except `iam:*`, `organizations:*` and
  `account:*`, plus `iam:PassRole` on the test node roles
  (`role/kythira-aws-*-node-role`: the quorum-test node role and the
  `--leader` chaos-node role) and on `role/kythira-sns-capture` when
  passed to Lambda (the SNS interop capture function). Whatever inline policy is applied, the CI
  role cannot gain IAM rights. A boundary change is not something the
  reprovision workflow can apply: after one lands, re-run this script.
- `kythira-ci-role-updater`, an OIDC role trusted only by jobs in the
  `ci-role-admin` environment. It may read and replace the CI role's inline
  policy, and it is explicitly denied changing the role's boundary, trust
  policy or attached policies.
- The `ci-role-admin` environment, which admits only `main` and requires
  the given reviewers, and the `AWS_CI_ROLE_UPDATER_ARN` repository
  variable.

After that, run the workflow from main. With `bundles` left empty it keeps
exactly the bundles the role already carries (`render-ci-policy.py
--detect-bundles` reads them from the live policy's Sids), so it cannot
revoke a bundle by omission. It prints a statement-level diff, applies the
policy, and reads it back. Tick `dry_run` to see only the diff.
`update-ci-role-policy.sh` is the same step, runnable locally.

The workflow cannot create the role, change its trust policy, or touch the
developer user or the node role: those still go through the scripts above.

## The `asg-quorum-manager` bundle

Grants what `tests/aws_asg_quorum_manager_real_test.cpp` needs to drive
`aws_asg_quorum_manager` against real Auto Scaling
(`.kiro/specs/aws-asg-real-cloud-tests/`, Requirement 8). No other
fragment grants any `autoscaling:*` action, which is why this is a bundle
of its own rather than an addition to `ec2-quorum-manager`.

```sh
scripts/ci-cloud-credentials/aws/provision-oidc-role.sh \
    --github-org <org> --github-repo <repo> \
    --bundles <every bundle the role already has>,asg-quorum-manager
gh variable set REAL_CLOUD_TESTS_AWS_ASG_QUORUM_ENABLED --body true
```

The bundle has **no `workflow_dispatch` input of its own**: the workflow is
at GitHub's cap of 25 inputs, so a manual dispatch selects it through
`aws_bundle_ec2_quorum` (which then runs both quorum-manager suites), and
only the scheduled run controls it independently, through the variable
above.

The `aws-ec2-launch-options` job (`tests/aws_ec2_launch_options_real_test.cpp`:
placement groups, spot vs on-demand, provision-timeout cleanup) needs no
bundle of its own. It runs on `ec2-quorum-manager`, which grants the
placement-group and `DescribeAvailabilityZones` / `DescribeSubnets` /
`DescribeSecurityGroups` actions it uses. A manual dispatch selects it
through `aws_bundle_ec2_quorum` too; its schedule toggle is separate:

```sh
gh variable set REAL_CLOUD_TESTS_AWS_EC2_LAUNCH_OPTIONS_ENABLED --body true
```

Policy JSON cannot carry comments, so the reasoning behind each statement
lives here. Each `Sid` names the rule it follows.

| `Sid` | Resource | Why it is that wide |
|---|---|---|
| `…DescribeNoResourceLevelPermissions` | `*` | Auto Scaling and EC2 `Describe*` actions do not support resource-level permissions at all; a narrower `Resource` is not "tighter", it is a policy that never matches. |
| `…MutateKythiraGroupsOnly` | ASGs named `kythira-asgtest-*` | Auto Scaling *does* support resource-level permissions for these actions, so the suite can only create, resize, terminate into, tag or delete groups under its own prefix. The test fixture MUST name its groups with that prefix. |
| `…CreateFixtureResourcesNotYetTaggable` | `*` | The resource does not exist yet, so there is nothing to scope to. `ec2:RunInstances` is here because `CreateAutoScalingGroup` with a launch template is authorised against the **caller's** permission to launch from that template, across every resource type a launch touches (image, subnet, security group, network interface, volume). |
| `…StopAndTearDownSuiteTaggedOnly` | `*`, conditioned on `kythira:suite=aws-asg-quorum-manager` | Destructive EC2 actions, and retagging (the manager's own `CreateTags` on the instances it adopts), only reach resources the fixture tagged. The fixture MUST tag its VPC, subnets, security group, launch template and (via the launch template's tag specification and ASG tag propagation) its instances. The key is deliberately **not** `kythira:managed-by`: the manager itself overwrites that tag on every instance it provisions (`asg_quorum_manager`), which would put those instances outside the condition. |

Not granted, on purpose:

- **No internet gateway or route-table actions.** Whether an instance
  needs egress to reach `running` is task 1c of the spec. Add them only if
  that measurement says so.
- **No `iam:CreateServiceLinkedRole`.** The first `CreateAutoScalingGroup`
  in an account creates `AWSServiceRoleForAutoScaling`. Make that first call
  as the admin operator (the spec's task 1 probe does), not as CI.
- **No `iam:PassRole`.** The suite's instances run nothing, so the launch
  template carries no instance profile.

Verify as the CI principal, not as admin: a probe made with the admin
credentials proves nothing about this role. After provisioning, assume
`kythira-ci-real-cloud-tests` (or dispatch a run) and confirm one
`DescribeAutoScalingGroups` call succeeds.

## The `acm-pca` bundle

Grants what `tests/aws_acm_pca_provider_real_test.cpp` needs to create,
bootstrap, use and delete its own ACM Private CAs
(`.kiro/specs/acm-pca-ephemeral-ca/`, Requirement 5), and what
`scripts/aws-acm-pca-leaks.sh` needs to find and remove any it leaked.

```sh
scripts/ci-cloud-credentials/aws/provision-oidc-role.sh \
    --github-org <org> --github-repo <repo> \
    --bundles <every bundle the role already has>,acm-pca
gh variable set REAL_CLOUD_TESTS_AWS_ACM_PCA_ENABLED --body true
```

Like `asg-quorum-manager`, it has **no `workflow_dispatch` input**: the
workflow is at GitHub's cap of 25. The repository variable is its only
switch, for scheduled and manual runs alike. Locally, run the suite with
`KYTHIRA_ACM_PCA_REAL_TESTS=1`.

Every per-CA action is conditioned on the `kythira:suite=acm-pca-real-test`
tag, which the suite passes in `CreateCertificateAuthority`'s own `Tags`.
The ACM Private CA service authorization reference lists
`aws:ResourceTag/${TagKey}` for every action on a `certificate-authority`
resource, so no per-CA action had to be left unconditioned (checked
2026-10-07 against the `iam-dataset` copy of that reference; the AWS page
itself was unreachable from the sandbox).

| `Sid` | Resource | Why |
|---|---|---|
| `AcmPcaCreateTagged` | `*`, conditioned on `aws:RequestTag/kythira:suite` | The CA does not exist yet, so there is nothing to scope to but the request. CI can create a CA only if it tags it into the suite. |
| `AcmPcaOwnedOnly` | this account's CAs, conditioned on `aws:ResourceTag/kythira:suite` | CSR, import, describe, fetch, revoke, disable and delete reach only CAs the suite created, never a production CA in the same account. |
| `AcmPcaIssueOwnedOnly` | the same, plus `acm-pca:TemplateArn` | `IssueCertificate` additionally only with `EndEntityCertificate/V1` (the provider's leaves) and `RootCACertificate/V1` (the self-issued root), so the role cannot mint a subordinate CA certificate even from its own CA. |
| `AcmPcaList` | `*` | `ListCertificateAuthorities` has no resource. `ListTags` must reach untagged CAs too, because reading a CA's tags is how the leak script tells the suite's CAs from everyone else's. Both are read-only. |

Not granted, on purpose:

- **`TagCertificateAuthority` without a resource-tag condition.** The
  requirement asked for it next to `CreateCertificateAuthority`, conditioned
  on the request tag. That would let CI add `kythira:suite` to any CA in the
  account and then disable and delete it, exactly the hole the EC2 bundles
  close for `ec2:CreateTags` (below). Tags passed in
  `CreateCertificateAuthority` are authorised by that action's own
  `aws:RequestTag` condition, so the suite does not need a separate tagging
  grant; the one it has, in `AcmPcaOwnedOnly`, can only retag a CA already in
  scope. `render-ci-policy.py --check` fails on any grant of
  `TagCertificateAuthority` or `UntagCertificateAuthority` without an
  `aws:ResourceTag` condition. If the first real run shows AWS also checks
  `TagCertificateAuthority` on tag-on-create, the create fails with
  `AccessDenied` and the suite skips without creating anything.
- **`RestoreCertificateAuthority`, `PutPolicy`, permissions and audit
  reports.** The suite uses none of them.

Cost: two short-lived CAs for the length of a run (about $0.07 an hour each)
plus four certificates at $0.058, roughly $0.25 a run per matrix leg; see
`doc/aws_acm_pca_test_cost_estimate.md`. CAs in `DELETED` status count
against the per-region CA quota (200 by default) for their seven-day restore
window but are not billed.

The role's inline policy has 10,240 characters for every bundle together
(`render-ci-policy.py --check` prints the figure). With this bundle all nine
rendered to 10,224 until the renderer started dropping actions an earlier
unconditioned `Resource: "*"` statement already grants (every EC2 bundle
lists `ec2:DescribeInstances` and friends); that changes no permission and
brought the nine down to about 8,200, leaving room for the AMI pruner's
grants and roughly one more bundle. That bundle was `cloudhsm-interop`
(9,922 with it); later dispatch-only bundles get a managed policy of their
own instead (see "The `dynamodb-layers` bundle").

Applying this bundle to the live CI role, and the first real runs, need
Clark's go-ahead (spec task 7).

## The `dynamodb-layers` bundle

Grants what `services/dynamodb/tools/evidence/layers_on_aws.sh` needs
(`.kiro/specs/dynamodb-independent-layers/` task 10): the evidence clients'
tables on real DynamoDB, the Kinesis stream KCL 3.x reads, the stream
`kinesis_destination_aws.py` makes and deletes, and one AWS KMS key the
split cluster's table keys come from.

It is the first managed bundle (`MANAGED_BUNDLES` in
`render-ci-policy.py`): it lives in a customer-managed policy of its own,
`kythira-ci-real-cloud-tests-dynamodb-layers`, attached to the CI role,
not in the inline policy, whose 10,240 characters the other ten bundles
fill (9,922 of them in December 2026). `provision-oidc-role.sh` creates or
updates that policy and attaches it when the bundle is in `--bundles`;
`update-ci-role-policy.sh` and its workflow leave it alone, because the
updater identity may replace only the inline policy. A managed policy has
6,144 characters of its own, and a role may carry ten.

```sh
scripts/ci-cloud-credentials/aws/provision-oidc-role.sh \
    --github-org <org> --github-repo <repo> \
    --bundles <every bundle the role already has>,dynamodb-layers
# The table keys' KMS key, made once by an administrator, never by CI:
aws kms create-key --description "kythira dynamodb layers bundle" \
    --tags TagKey=kythira:purpose,TagValue=dynamodb-layers-bundle \
    --query KeyMetadata.Arn --output text
gh variable set AWS_DYNAMODB_LAYERS_KMS_KEY_ARN --body <that ARN>
gh variable set REAL_CLOUD_TESTS_AWS_DYNAMODB_LAYERS_ENABLED --body true
```

The bundle runs only from a `workflow_dispatch` of `dynamodb-module.yml`
with that variable `true` (its `layers-on-aws` job), never on a pull
request, a push or a schedule, and each run needs Clark's go.

| `Sid` | Resource | Why |
|---|---|---|
| `DdbLayersTables` | tables named `evidence-*` (and their streams and indexes) | The clients name their tables `evidence-cli`, `evidence-boto3`, `evidence-java`, `evidence-locks` and `evidence-locks-sorted`; nothing else in the account is reachable. |
| `DdbLayersListTables` | `*` | `ListTables`, `DescribeLimits` and `DescribeEndpoints` have no resource. All are read-only. |
| `DdbLayersMetrics` | `*` | `kinesis_destination_aws.py` reads its stream's throttling count from CloudWatch; `GetMetricStatistics` has no resource. Read-only. |
| `DdbLayersStreams` | streams named `evidence-stream` and `kythira-ddb-dest-*` | The stream KCL 3.x reads, and the destination script's per-run streams. |
| `DdbLayersKmsTaggedKeyOnly` | this account's keys, conditioned on `aws:ResourceTag/kythira:purpose` | Only the key the administrator tagged. |

Not granted, on purpose: `kms:CreateKey`, `kms:TagResource` and
`kms:ScheduleKeyDeletion`. Tags given in `CreateKey` need
`kms:TagResource`, and a `TagResource` grant would let CI tag any key in
the account into the condition above and then use it, or with
`ScheduleKeyDeletion` delete it. A standing key costs $1 a month; a key
per run would cost less but needs exactly those grants.

## The `sns-interop` bundle

Grants what `services/sns/tests/real_cloud/run_real_cloud.sh` needs
(`.kiro/specs/sns-compatible-notifications/` task 12): the differential's
topics on real SNS, the queues a Kythira topic delivers to on real SQS,
and the Lambda function URL that real SNS and Kythira both deliver to for
the field-by-field comparison. Like `dynamodb-layers` it is a managed
bundle (`MANAGED_BUNDLES`), in its own policy
`kythira-ci-real-cloud-tests-sns-interop`, because the inline policy has
no room left.

The capture function runs under a standing execution role an
administrator makes once, so CI needs `iam:PassRole` on that one role and
never `iam:CreateRole`. `provision-sns-interop.sh` does the whole setup
(safe to re-run, `--dry-run` prints the calls): it makes the role, creates
or updates the bundle's managed policy and attaches it to the CI role
without touching its inline policy or other bundles, and sets both
repository variables. It also adds the `PassTheSnsCaptureRole`
statement to the CI role's permissions boundary when it is missing (the
bundle's grant alone is not enough: the first real run was refused by
the boundary). By hand, it is:

```sh
aws iam create-role --role-name kythira-sns-capture     --assume-role-policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}'     --query Role.Arn --output text
aws iam attach-role-policy --role-name kythira-sns-capture     --policy-arn arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole
scripts/ci-cloud-credentials/aws/provision-oidc-role.sh     --github-org <org> --github-repo <repo>     --bundles <every bundle the role already has>,sns-interop
gh variable set AWS_SNS_CAPTURE_ROLE_ARN --body <the role ARN above>
gh variable set REAL_CLOUD_TESTS_AWS_SNS_INTEROP_ENABLED --body true
```

The bundle runs only from a `workflow_dispatch` of `sns-module.yml` with
that variable `true` (its `interop-on-aws` job), never on a pull request,
a push or a schedule, and each run needs Clark's go.

| `Sid` | Resource | Why |
|---|---|---|
| `SnsInteropTopics` | topics (and their subscriptions) named `kythira-sns-rc-*`, `kythira-diff-*` and `kythira-sqs-bridge-*` | The bundle's, the differential's and the SQS bridge part's own topics. Nothing else in the account is reachable. |
| `SnsInteropList` | `*` | `ListTopics` and `ListQueues` have no resource; the run lists them to report anything left behind. Read-only. |
| `SnsInteropQueues` | queues named `kythira-sns-rc-*` | The four queues a Kythira topic delivers to. |
| `SnsInteropCaptureFunction` | functions named `kythira-sns-rc-*` | The capture function, its URL and the permission that makes the URL public, made and deleted per run. |
| `SnsInteropCaptureLogs` | the log groups of those functions | Reading the captured requests back, and deleting the group. |
| `SnsInteropPassCaptureRole` | the role `kythira-sns-capture`, passed to Lambda only | The function's execution role. |

The differential subscribes queue ARNs that never exist, which SNS
accepts without any SQS permission, so its subscriptions need nothing
beyond `SnsInteropTopics`.

## The `cloudhsm-interop` bundle

Grants what `.github/workflows/hsm-cloudhsm-interop.yml` and
`scripts/hsm-cloudhsm/` need for one CloudHSM interoperability run
(`.kiro/specs/hsm-independent-layers/` task 8, Requirement 10.5): a VPC
with one public subnet, a CloudHSM cluster with one HSM, and one Ubuntu
instance that runs `hsm_cloudhsm_interop_test` against both the split
virtual HSM and the CloudHSM token. Teardown deletes all of it, including
the cluster's backups, and reports the HSM-hours billed.

```sh
scripts/ci-cloud-credentials/aws/provision-oidc-role.sh \
    --github-org <org> --github-repo <repo> \
    --bundles <every bundle the role already has>,cloudhsm-interop
gh variable set HSM_CLOUDHSM_INTEROP_ENABLED --body true
```

The workflow has only a `workflow_dispatch` trigger: no schedule, no pull
request. **Each run needs Clark's go in his own words**, because CloudHSM
bills per started HSM-hour (roughly $1.50 to $2 for `hsm2m.medium`;
check the current price) and a run takes about an hour, most of it
waiting for the HSM to become active.

| `Sid` | Resource | Why |
|---|---|---|
| `CloudHsmInteropCreateTagged` | `*`, conditioned on `aws:RequestTag/kythira:suite` | `CreateCluster` passes the suite's tags in its own `TagList`; nothing else exists yet to scope to. |
| `CloudHsmInteropOwnedOnly` | `*`, conditioned on `aws:ResourceTag/kythira:suite` | Create the HSM, initialize, and delete the HSM, cluster and backups only for clusters the suite created. |
| `CloudHsmInteropRead` | `*` | Describe and list calls, read-only. |
| `CloudHsmInteropUbuntuAmi` | Canonical's public SSM parameters | The current Ubuntu 24.04 AMI id. |
| `CloudHsmInteropCreate` | `*` | Create the network, security groups, key pair and instance (each tagged on create by `Ec2TagOnCreate`), and the ENI and security group actions CloudHSM performs with the caller's credentials when it creates the cluster. |
| `CloudHsmInteropDeleteOwnedOnly` | `*`, conditioned on `aws:ResourceTag/kythira:suite` | Terminate and delete only what carries the suite's tag, which every resource gets in its create request. |
| `CloudHsmInteropServiceLinkedRole` | `*`, unconditioned | CloudHSM's service-linked role. With an `iam:AWSServiceName` condition, `CreateCluster` was refused for want of this permission (runs 47738921611 and 47832311355), so CloudHSM's own permission check evidently does not carry that key. A service-linked role can only be assumed by its own AWS service, so the wider grant gives the CI role nothing it can use. |

Not verified until the first run: whether CloudHSM copies the cluster's
tags onto its backups (if not, `DeleteBackup` is refused and teardown
fails loudly, naming the backup), and whether `DeleteCluster` removes
the security group CloudHSM made for the cluster (that group carries no
suite tag, and the bundle cannot add one, so if it stays, teardown
reports it and the VPC, neither of which is billed).

## The `kms-layers` bundle

Grants what `kms-module.yml`'s `layers-on-aws` job needs
(`.kiro/specs/kms-independent-layers/` task 7): use of one AWS KMS key,
which an AWS Encryption SDK keyring shares with a Kythira key, and which
Kinesis and DynamoDB's `aws` provider wraps their data keys under while
they move between the `kythira` and `aws` providers.

```sh
scripts/ci-cloud-credentials/aws/provision-oidc-role.sh \
    --github-org <org> --github-repo <repo> \
    --bundles <every bundle the role already has>,kms-layers
# The key, made once by an administrator, never by CI:
aws kms create-key --description "kythira kms layers bundle" \
    --tags TagKey=kythira:purpose,TagValue=kms-layers-bundle \
    --query KeyMetadata.Arn --output text
gh variable set AWS_KMS_LAYERS_KEY_ARN --body <that ARN>
gh variable set REAL_CLOUD_TESTS_AWS_KMS_LAYERS_ENABLED --body true
```

The bundle runs only from a `workflow_dispatch` of `kms-module.yml` with
that variable `true`, never on a pull request, a push or a schedule, and
each run needs Clark's go.

| `Sid` | Resource | Why |
|---|---|---|
| `KmsLayersTaggedKeyOnly` | this account's keys, conditioned on `aws:ResourceTag/kythira:purpose` | `GenerateDataKey`, `Encrypt` and `Decrypt` for the Encryption SDK and the `aws` provider, and `DescribeKey`, on the key the administrator tagged and nothing else. |

Not granted, on purpose: `kms:CreateKey`, `kms:TagResource` and
`kms:ScheduleKeyDeletion`. Tags given in `CreateKey` need
`kms:TagResource`, and a `TagResource` grant would let CI tag any key in
the account into the condition above and then use it, or with
`ScheduleKeyDeletion` delete it. So a run creates no AWS key and has none
to schedule for deletion; the standing key costs $1 a month.

## Instance actions are tag-scoped

No bundle lets CI stop, start, terminate or retag an EC2 instance it did not
launch. Each bundle's `…InstancesOwnedOnly` statement grants those actions on
instances only, under a condition on a tag the suite applies **in the
`RunInstances` request itself** (a tag added by a later `CreateTags` would
leave a window in which the suite could not clean up its own instance):

| Bundle | Instance actions | Condition |
|---|---|---|
| `ec2-quorum-manager` | `CreateTags`, `StartInstances`, `StopInstances`, `TerminateInstances` | `kythira:managed-by` is `ec2_quorum_manager` (every node the manager launches) or `aws_quorum_manager_real_ec2_test` (that suite's bastion) |
| `ca-cluster-node`, `ca-cluster-node-rpc-tls` | `CreateTags`, `TerminateInstances` | `kythira:managed-by` is `ec2_quorum_manager`; both suites launch every instance through the manager |
| `ami-build` | `CreateTags`, `StopInstances`, `TerminateInstances` | `kythira:built-by` is `packer`, from the template's `run_tags` |
| `perf-cloud` | `CreateTags`, `TerminateInstances` | `kythira-perf-run` is present; its value is per-run, so the key is what is checked |
| `asg-quorum-manager` | `CreateTags`, `StopInstances`, `TerminateInstances` | `kythira:suite` is `aws-asg-quorum-manager` (see the table above) |
| `cloudhsm-interop` | `TerminateInstances` | `kythira:suite` is `hsm-cloudhsm-interop`, from the `RunInstances` request |

The condition only means something if CI cannot put the tag on someone
else's instance, so `ec2:CreateTags` is the one action that is scoped
everywhere, not only in the statements above. Every EC2 bundle carries the
same two tagging statements:

- `Ec2TagOnCreate`: tags applied by the request that creates the resource
  (`ec2:CreateAction`), on any resource type. A resource CI is creating is
  CI's by definition.
- `Ec2TagExistingNonInstanceResources`: later tags on anything that is
  **not** an instance (`NotResource`), as long as the request does not set
  `kythira:suite`. That key is what `asg-quorum-manager` conditions its
  VPC, subnet, security group and launch template deletes on, so letting CI
  add it to an existing resource would let CI delete that resource.

Retagging an existing instance is allowed only through an
`…InstancesOwnedOnly` statement, that is, only on an instance already in
scope. `render-ci-policy.py` collapses the shared statements to one copy
when it merges bundles (IAM rejects a repeated `Sid`, and the role's inline
policy has 10,240 characters for every bundle together), and its `--check`
mode, run by the `aws-ci-policies` CI job, fails on any statement that
grants an instance-changing action on instances without a condition.

What is still `Resource: "*"`: `RunInstances` and the other create
actions, which have no existing resource to scope to; the `Describe*`
actions, which support no resource-level permissions; and the deletes of
VPCs, subnets, security groups, key pairs and volumes in every bundle but
`asg-quorum-manager`. AMI and snapshot deletes (`ec2:DeregisterImage`,
`ec2:DeleteSnapshot`, `ami-build` only) are conditioned on
`kythira:component=ca-cluster-node`, the tag Packer stamps on both; see
`.kiro/specs/ca-cluster-node-ami-retention/`. `ami-build`'s `CreateImage` and
`CreateSnapshot` can still read any instance's or volume's disk, though no
bundle can share the result outside the account. The account is a CI-only
account, which is what keeps those Low; the next step, if that changes, is
a dedicated account rather than more conditions.

### Applying this change

Editing these files changes nothing in AWS. Re-run the provisioning
scripts with every bundle the identity already has, because each run
replaces the policy wholesale:

```sh
scripts/ci-cloud-credentials/aws/provision-oidc-role.sh \
    --github-org bit63-org --github-repo kythira \
    --bundles <every bundle the role already has>
# and, if a developer user exists:
scripts/ci-cloud-credentials/aws/provision-developer-user.sh \
    --bundles <every bundle the user already has>
```

Then dispatch one real-cloud run per bundle you use. A suite whose
instance lacks the expected tag fails its teardown with
`UnauthorizedOperation` on `TerminateInstances` (or on `CreateTags` for a
standalone retag); the fix is to tag the instance at launch, not to widen
the condition.

## Verifying setup worked

Trigger `.github/workflows/real-cloud-tests.yml` manually via
`workflow_dispatch` (Actions tab, or `gh workflow run real-cloud-tests.yml`)
with only the cheapest bundle enabled —
`aws_bundle_ca_cluster_rpc_tls: false`, `aws_bundle_ec2_quorum: false`,
`aws_bundle_ca_cluster: true` — and confirm the `aws` job's
"Configure AWS credentials (OIDC)" step succeeds (proves the trust policy
and OIDC provider are correct) and its `ca-cluster-node` `ctest` step passes
(proves the bundle's permissions are sufficient). A `--dry-run` pass of
either provisioning script is also a good pre-check before touching real
AWS state.

## Cost per run

Real EC2 instances, NAT Gateways, and EIPs are provisioned and torn down by
each test case. `tests/aws_quorum_manager_real_ec2_test.cpp` already prints
its own per-run `[aws-cost]` breakdown at teardown. Using the same
methodology as `doc/aws_acm_pca_test_cost_estimate.md`'s EC2 section
(on-demand ceiling; actual spend is typically 40-70% lower since the suite
prefers spot pricing where available):

| Bundle | Approx. cost per full run |
|---|---|
| `ca-cluster-node` (1 case, 3-node cluster + bastion, ~12 min) | ≈ $0.02 |
| `ca-cluster-node-rpc-tls` (same shape + NACL setup, which AWS doesn't bill for) | ≈ $0.02 |
| `ec2-quorum-manager` (10 cases, 3-9 node clusters + bastion, ~157 min total) | ≈ $0.10 - $0.30 |
| `asg-quorum-manager` (one to three `t3.micro`s per case, every ASG at desired capacity 0 between cases) | ≈ cents; not yet measured |
| `acm-pca` (two short-lived CAs for ~10 min plus 4 certificates; runs on both matrix legs) | ≈ $0.25 per leg; not yet measured |
| `cloudhsm-interop` (one HSM for about an hour, billed per started HSM-hour, plus a `t3.large` for the same time; dispatch only) | ≈ $2 - $4; teardown prints the HSM-hours |
| `kms-layers` (a few dozen AWS KMS requests at $0.03 per 10,000; plus the standing key's $1 a month) | ≈ under a cent per run; the job's summary counts the Encryption SDK's requests |
| `dynamodb-layers` (one Kinesis shard for the run, a second for the destination check, a few hundred on-demand DynamoDB calls; plus the standing KMS key's $1 a month) | ≈ cents per run; not yet measured |
| `sns-interop` (a few hundred SNS requests, a few dozen SNS deliveries and SQS requests, a handful of Lambda invocations, kilobytes of logs) | ≈ under a cent per run; not yet measured |
| `aws-ec2-launch-options` job, on `ec2-quorum-manager` (6 cases, a few instances each for minutes; `c5.large`/`c6g.medium` for the cluster placement group, else `t3.micro`/`t4g.micro`) | ≈ cents; not yet measured |

IAM itself (roles, policies, instance profiles, the OIDC provider) carries
no AWS charge. At the weekly `schedule` trigger with all three bundles
enabled, expect on the order of a few cents to ~$1.50/month.

## Tearing down

Deleting either IAM role is safe at any time — with `AWS_CI_ROLE_ARN`
pointing at a role that no longer exists, or the CI role's own policy
missing a permission, the workflow's fail-closed checks (Requirement 7)
produce a clear `::error::` and stop before attempting any AWS call that
would otherwise fail confusingly partway through a test.

```sh
# CI identity (also detaches the OIDC provider only if you delete that too;
# leaving the OIDC provider in place is harmless if you plan to re-provision
# the CI role later)
aws iam delete-role-policy --role-name kythira-ci-real-cloud-tests --policy-name kythira-ci-real-cloud-tests-policy
aws iam delete-role --role-name kythira-ci-real-cloud-tests

# Static quorum-test-node role (only if you provisioned it)
aws iam remove-role-from-instance-profile --instance-profile-name kythira-aws-quorum-test-node-profile --role-name kythira-aws-quorum-test-node-role
aws iam delete-instance-profile --instance-profile-name kythira-aws-quorum-test-node-profile
aws iam delete-role-policy --role-name kythira-aws-quorum-test-node-role --policy-name kythira-aws-quorum-test-node-policy
aws iam delete-role --role-name kythira-aws-quorum-test-node-role

# chaos_node leader role (only if you ran --leader)
aws iam remove-role-from-instance-profile --instance-profile-name kythira-aws-chaos-node-profile --role-name kythira-aws-chaos-node-role
aws iam delete-instance-profile --instance-profile-name kythira-aws-chaos-node-profile
aws iam delete-role-policy --role-name kythira-aws-chaos-node-role --policy-name kythira-aws-chaos-node-policy
aws iam delete-role --role-name kythira-aws-chaos-node-role
```

Then unset the repository variables with `gh variable delete` (or just set
`REAL_CLOUD_TESTS_AWS_ENABLED` to `false` to disable without deleting
anything).

## Object-persistence bucket (cloud key-object persistence spec)

`provision-object-persistence-bucket.sh` creates the S3 bucket the
object-persistence real tier writes to. Separate from the identity scripts
above: buckets are operator-owned prerequisites, and the engine never
administers storage.

```sh
scripts/ci-cloud-credentials/aws/provision-object-persistence-bucket.sh \
    [--profile PROFILE] [--bucket NAME] [--region us-east-1]
```

Creates `kythira-ci-<account-id>` with public access blocked (all four
switches), SSE-S3 default encryption, and a lifecycle rule expiring objects
under `kythira-real-test/` after 7 days. Safe to re-run.

**Provisioned August 16, 2026:** `kythira-ci-827617851594` in `us-east-1`.

**Cost.** Effectively zero at rest — the suites write a handful of small
objects and delete them in teardown, and the lifecycle rule catches anything a
crashed run leaves behind. Request charges for these suites are a rounding
error against any storage minimum (S3 PUTs are ~$0.005/1,000). The real cost
warning in this spec is about *production* append rates, not about CI.

**Grant, and the CI switches.** The bucket alone is not enough — the CI role
needs the `object-persistence` bundle, which is
`policies/object-persistence.json`: get/put/delete on
`arn:aws:s3:::<bucket>/kythira-real-test/*` plus `ListBucket` on the bucket
itself, conditioned on that same prefix. Object operations only; no bucket
administration, and no access to anything outside the prefix.

```sh
# List EVERY bundle you want the role to keep: put-role-policy replaces the
# inline policy wholesale, so omitting a bundle revokes it.
scripts/ci-cloud-credentials/aws/provision-oidc-role.sh \
    --github-org bit63-org --github-repo kythira \
    --bundles ec2-quorum-manager,ca-cluster-node,ca-cluster-node-rpc-tls,object-persistence \
    --bucket kythira-ci-827617851594
```

`--bucket` defaults to `kythira-ci-<account-id>`, which is the same name
`provision-object-persistence-bucket.sh` creates by default; the resolved
value is echoed so a mismatch between the two scripts shows up in the output
rather than as a 403 later.

Then:

```sh
gh variable set AWS_OBJECT_PERSISTENCE_BUCKET --body kythira-ci-827617851594
gh variable set REAL_CLOUD_TESTS_AWS_OBJECT_PERSISTENCE_ENABLED --body true
```

For a single run without touching the variables, use the
`aws_bundle_object_persistence` `workflow_dispatch` input.

The bundle runs **first** among the AWS job's bundles, ahead of the
real-EC2 ones: the job mints one-hour session credentials at the top and the
EC2 suites re-federate as they go, whereas this one takes those credentials
as they are. It also runs on both the x64 and arm64 matrix legs — it launches
nothing, so it costs the job no meaningful wall-clock.

## The `ami-build` bundle: what it leaves out

The bundle grants what `packer/ca_cluster_node/` needs and not the rest of
Packer's documented example policy. In particular it does **not** grant:

- `ec2:ModifyImageAttribute` / `ec2:ModifySnapshotAttribute`. These are how
  an AMI or snapshot is shared with another AWS account, and with
  `ec2:CreateImage` on any instance they would let CI copy any instance's
  disk out of the account. The template sets no `ami_users`,
  `snapshot_users`, `ami_description` or `imds_support`, which are the
  only things Packer calls them for. Setting `imds_support` is what broke
  the scheduled AMI build on 2026-10-12, so IMDSv2 is enforced at launch
  rather than as an image attribute. A tag condition would not make the
  grant safe: `ec2:CreateImage` can tag a new image of any instance at
  creation, so a tag on the image proves nothing about where it came from.
- `ec2:ModifyInstanceAttribute`. Together with `ec2:StopInstances` and the
  `ec2-quorum-manager` bundle's `ec2:StartInstances`, it would let CI
  rewrite any instance's user data and reboot it into that code. Packer
  calls it only for `ena_support` / `sriov_support`, which the template
  leaves unset.
- `ec2:GetPasswordData`, which only Windows builds use.

If a future template change needs one of these, Packer fails with
`UnauthorizedOperation` naming it; add it back then, conditioned as narrowly
as the action allows, rather than restoring the whole list.

### AMI retention grants

The job's last step, `scripts/ami-retention/prune-amis.sh`, deregisters old
`ca_cluster_node` AMIs and deletes their snapshots
(`.kiro/specs/ca-cluster-node-ami-retention/`). For that the bundle adds
`ec2:DescribeLaunchTemplates` and `ec2:DescribeLaunchTemplateVersions` (to
keep any image a launch template names) and grants `ec2:DeregisterImage`
and `ec2:DeleteSnapshot` only in the `AmiPruneOwnImagesOnly` statement,
on resources tagged `kythira:component=ca-cluster-node`. The script already
limits itself to those images; the condition makes the rule hold even if the
script is wrong.

One trade-off: Packer tags an AMI after `CreateImage` returns. If a build
fails in that window, Packer's own cleanup can no longer deregister the
half-made image (`UnauthorizedOperation`). The image is untagged, so the
pruner never sees it either; find it by name (`kythira-ca-cluster-node-*`) and
remove it by hand. Before this change Packer could deregister any AMI in the
account, which is the larger risk.

Applying the change is a policy re-apply with the bundles the role already
carries; dispatch `reprovision-aws-ci-role.yml` on `main`, or run
`update-ci-role-policy.sh` locally.
