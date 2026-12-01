# Implementation Plan

These tasks interleave with `.kiro/specs/kms-compatible-api/` tasks. Task
1 lands before that spec's task 5 (its first handler). The shared core
pieces (layer identity, route cache, layer membership group, the
authenticated call) come from `.kiro/specs/kinesis-independent-layers/`;
a task that needs one first builds it to that spec's design.

- [x] 1. `kms_catalog_access` and the local implementation
  - The interface and a local implementation over the catalog replica;
    the KMS spec's tasks build handlers against it
  - _Requirements: 3.1-3.3_

- [x] 2. Job lease
  - Lease record and fencing token in the catalog state machine; jobs run
    on the holder; KMS spec design updated to say "lease holder"
  - _Requirements: 5.1-5.3_

- [x] 3. Roles and remote catalog access
  - `KYTHIRA_KMS_ROLES`, validation, no HSM client without `front_end`;
    remote catalog access with consistent reads; bounded-staleness switch
  - _Requirements: 1.1-1.3, 2.1-2.4, 4.1-4.3_
  - Requirement 4.2's bounded-staleness switch was not built (1fd8275),
    and Clark declined it on December 1, 2026. 4.2 is a MAY with the
    switch off by default. Without it, a disabled key, revoked grant or
    narrowed policy takes effect on a split front end exactly as on a
    co-located node, which is Requirement 4's purpose. Every operation
    does the consistent read of 4.1. Revisit only if a measurement shows
    catalog reads limiting front-end throughput.

- [x] 4. Gateway apart from the front end; throttling share
  - Authenticated-call handoff, trusted-service envelopes passed through,
    role checks; throttling share over live front ends
  - Built as `kms_front_end_api.hpp`: `front_end::authenticate` (framing
    and SigV4) on the gateway and `front_end::execute` on the front end,
    the client's request carried whole so envelopes pass unchanged; the
    gateway retries elsewhere only on "not executed" (503) or a failed
    dial; live front ends come from `KYTHIRA_KMS_FRONT_END_URLS` and
    health probes; `kms_peer.hpp`'s `admits` checks layer identities per
    route, members listed in `KYTHIRA_KMS_PEER_IDENTITIES` keep every
    layer
  - _Requirements: 6.1-6.3, 7.1, 7.2, 9.1, 9.2_

- [x] 5. In-process consumers in split layouts
  - `kms.client` published only by front-end nodes; DynamoDB and Kinesis
    tests against a co-located and a remote KMS front end
  - Built as `kythira_node_kms_consumers_test` over the shared process
    harness `kms_process_cluster.hpp` (kms_node and kythira_node members,
    roles per member, consumers on a peer set of their own): a front end
    beside Kinesis and DynamoDB answers them in process, a node with no KMS
    reaches a remote front end over HTTPS as a trusted service, and a
    consumer beside a KMS without a front end refuses to start, naming
    `KYTHIRA_KMS_ROLES`
  - _Requirements: 8.1, 8.2_

- [x] 6. Migration path tests
  - One test per path in both directions under an encrypt/decrypt and
    key-administration workload: gateway role, front-end role with the
    job lease, data role, and the whole co-located to split path and back
    with a stop and reversal midway; each checks Requirement 10.3
  - docker-chaos scenario of the full path both ways with HSM and KMS
    faults, Docker and rootless Podman
  - Status: the in-process half is built. The data role moves through
    `kms_membership.hpp`'s routes (`/v1/kms/membership/evacuate`,
    `cancel`, `release`) over core's `replica_evacuator` on the catalog
    group; `KYTHIRA_KMS_VOTERS` names the founding voters and any other
    data node, or one that has left (`catalog-left`), joins through lazy
    replica creation; a node still holding a replica refuses to start
    without `data` (`KYTHIRA_KMS_DISCARD_CATALOG` overrides).
    `kms_node_migration_test` runs each path both ways under a workload
    checking Requirement 10.3 after every step. The docker-chaos half is
    `hsm_chaos_test`'s `kms_layers_move_in_kythira_node` case
    (`services/hsm/docker/hsm-chaos-compose.yml`, `kms-layers` profile):
    a data node, a lone gateway and a lone front end on
    `libkythira_pkcs11.so` join three HSM and KMS members, a member's
    seat moves and comes back, with the HSM token leader and the lone
    front end SIGKILLed and the data node cut off on the way, under
    Docker and rootless Podman.
  - _Requirements: 10.1-10.3, 11.2, 11.3_

- [x] 7. Interoperability with real AWS
  - CI (no spend): recorded AWS KMS fixtures replayed against the split
    layout; the KMS suites against it
  - Real-cloud bundle (dispatch-only, repo-variable switch): Encryption
    SDK multi-keyring of a Kythira key and a real AWS KMS key, each side
    decrypting the other's messages; Kinesis and DynamoDB moving between
    the `kythira` and `aws` providers on a split layout with old data
    still readable
  - Each run needs Clark's go, reports cost, schedules deletion of every
    AWS key it made
  - Status: the CI half is built. `kms_node_cluster_test` runs the CLI,
    boto3 and Encryption SDK suites
    (`aws_clients_work_with_every_layer_apart`) and replays the AWS
    recording (`the_aws_recording_replays_with_every_layer_apart`) through
    a lone gateway in front of two front ends and three data nodes. The
    real-cloud bundle is built and has never run: `kms-module.yml`'s
    `layers-on-aws` job (dispatch only, with
    `REAL_CLOUD_TESTS_AWS_KMS_LAYERS_ENABLED`) runs
    `the_encryption_sdk_mixes_a_kythira_and_an_aws_key`
    (`clients/kms_aws_interop.py`, a multi-keyring of a Kythira key and
    the AWS key, each generating in turn, every message decrypting
    through either alone) and
    `consumers_move_between_the_kythira_and_aws_providers` (Kinesis and
    DynamoDB beside a front end over the data nodes' catalog, moving to
    `aws` and back with every record and item still readable). The
    interop case runs on every pull request as a dry run, a second
    Kythira key standing in for AWS; the provider moves can only run
    against AWS, since Kinesis and DynamoDB refuse a KMS endpoint while
    both providers are in use. The AWS key is a standing, tagged key
    (`scripts/ci-cloud-credentials/aws/README.md`, `kms-layers`), so a
    run creates no key and has none to schedule for deletion; the job's
    summary reports the requests it made. First run, December 1, 2026,
    on Clark's go (run 46746202789): both cases passed against real AWS
    KMS in us-east-1, the interop case with 5 AWS KMS requests (about
    $0.00002). The job itself went red on a bad guard (it took the other
    cases' "skipped because disabled" lines for this case being
    skipped), fixed before this landed.
  - _Requirements: 11.1, 11.4_

- [x] 8. Plaintext scan and documentation
  - Scan gateway and data-node directories; docs with the secrets-by-layer
    table and the runbook
  - Built as `kms_node_cluster_test`'s
    `no_plaintext_anywhere_and_no_pin_off_the_front_ends`: after a
    workload through a lone gateway and with every member stopped, no
    member's files hold a plaintext or data key (raw or base64), and the
    gateway's and data nodes' files hold no HSM PIN. The harness's PIN is
    a long, distinctive string, so the scan cannot match a port number.
    The docs are `services/kms/doc/independent-layers.md`.
  - _Requirements: 11.5, 12.1_
