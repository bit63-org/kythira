# Implementation Plan

Depends on IAM (SigV4, authorizer, STS), service colocation (module
interface), the KMS module (signing keys, per-lineage keys, the recipient
extension of task 8), multi-raft transactions (placement and cross-group
workflow steps), and the shared core pieces of
`.kiro/specs/kinesis-independent-layers/` (a task that needs one first
builds it to that design). On the antikythera side it consumes
`src/proto/` and `ak_hold_master` from `bit63-org/antikythera`, and
unblocks that repository's controller-interface tasks 7 and 12. Each task
is one PR unless noted.

- [ ] 1. Module skeleton and evidence
  - `EC2` Kconfig option, `services/ec2/`, module number 11 in
    `module_numbers`, boundary list, `configs/ci_no_ec2_defconfig`,
    `ec2-module.yml` (Docker and rootless Podman)
  - Pinned botocore `ec2` model, generated operation table with its
    `--check` test, coverage test with every operation listed in
    `services/ec2/doc/unsupported.md` against its task
  - Overlay port for antikythera's header-only `src/proto/` at a pinned
    commit, in `DEPENDENCIES.md`; a test that reproduces
    `src/proto/test_vectors.hpp` byte for byte
  - Recorded wire evidence (AWS CLI v2, boto3, aws-sdk-java-v2,
    aws-sdk-go-v2, aws-sdk-js-v3, Terraform's AWS provider) from a
    recording stub
  - _Requirements: 1.1-1.4, 2.1_
  - Part done (November 27, 2026): the module skeleton (`EC2`, CMake,
    empty boundary allow list, `ec2_node` placeholder with `--self-test`),
    `module_numbers::ec2 = 11` in core, `ci_full` and its copies turning it
    on, `configs/ci_no_ec2_defconfig` and `ec2-module.yml` (boundary,
    module-on tests, module-off assertion, `--self-test` under Docker and
    rootless Podman), the pinned model (botocore 1.43.126, 811 operations,
    no error shapes), the generated operation table (with which operations
    take `ClientToken`, `DryRun`, filters and paging) and its `--check`
    test, and the coverage test: 75 operations planned in tasks 4 and
    10-14, 156 refused or answered empty under Requirements 10.6 and 14,
    580 out of scope, all answered with `UnsupportedOperation` until
    implemented.
  - Part done (November 27, 2026): the recording stub and wire evidence
    from the AWS CLI v2, boto3 and the Java, JS and Go SDKs, one
    25-request scenario each, checked by `ec2_wire_evidence`
    (`services/ec2/tests/evidence/README.md`).
  - Part done (December 16, 2026): the module consumes the
    `antikythera-proto` overlay port (from khold, PR #971), moved to
    antikythera main `0927b1f` and widened to helm's mailbox slot codec
    (its source is installed uncompiled and built by the module as
    `kythira_ec2_ak_mailbox`, because vcpkg would compile it with Clang 18,
    which lacks `std::expected`); `ec2_proto_vectors_test` reproduces every
    controller-signed vector of `src/proto/test_vectors.hpp` (23 cases,
    envelope through instance metadata) with OpenSSL Ed25519. The parts of
    the module that use the link codecs build under `KYTHIRA_EC2_FLEET`
    (GCC 13+, Clang 19+). Still open: Terraform's recording, which needs a
    much larger stub and joins task 18's Terraform suite.

- [x] 2. EC2 query protocol codec
  - Core `aws_ec2_protocol.hpp`: `Name.N` flattening, EC2 response and
    error documents, reusing the query codec's form decoder, XML writer
    and marker sealer; unit tests against the recorded evidence and a
    fuzz target
  - _Requirements: 3.1_
  - Done (November 27, 2026): `include/raft/aws_ec2_protocol.hpp` with
    `params` (`Name.N` lists and nested structures at any depth, booleans,
    bounded integers, a sorted re-encoding), `read_request` (Action and
    Version), filters, tags, tag specifications, `MaxResults`, sealed
    `NextToken` through the query codec's marker sealer, the answer and
    error documents, `item_list`/`tag_set`, time stamps and the HTTP
    status per error code. Every decoder returns the value or the EC2
    error to answer with. Tests: `aws_ec2_protocol_test` (cases copied
    from the recordings), `aws_ec2_protocol_fuzz_test` (mutated recorded
    bodies, round-trip and accounting properties, run under the sanitizer
    legs) and the module's `ec2_protocol_evidence_test` (every recorded
    request decodes, and all five clients decode to the same requests).

- [ ] 3. Gateway, authorization and profile
  - SigV4; `ec2` action table with every resource and condition key per
    action from the IAM service reference; `iam:PassRole` for instance
    profiles; static keys; `DryRun`; encoded authorization messages that
    Kythira STS decodes; the `aws` profile, quotas and throttling
  - _Requirements: 2.2, 2.3, 3.2-3.5_
  - Done (November 27, 2026), bar the daemon: `ec2_front_end.hpp` (SigV4
    through `aws_request_authorizer`, with static keys or IAM; the codec's
    errors; `UnsupportedOperation` for an operation with no handler;
    admission; each operation's `prepare` validating and naming every
    resource EC2 authorizes it on, checked with `ec2:Region`, resource
    tags as `aws:ResourceTag/*` and `ec2:ResourceTag/*`, request tags,
    `ec2:CreateTags` with `ec2:CreateAction` for tagging on create, and
    `iam:PassRole` with `iam:PassedToService`; an action the plan misses is
    checked on `*` only when it has no resource types, otherwise the
    request is InternalError; `DryRun` answers DryRunOperation or
    UnauthorizedOperation and never runs the operation; the denial carries
    the authorizer's encoded authorization message). The `ec2` action
    table, resource ARNs, operation-to-action map and static-key roles are
    generated from AWS's Service Authorization Reference (`ec2`, v1.5),
    pinned with a `--check` test. `ec2_throttle.hpp` has EC2's request and
    resource buckets per account; `ec2_profile.hpp` the `aws` profile and
    its cluster and account switches (quotas, retentions, throttling). The
    quotas are enforced by the tasks that create the resources (4, 11-13).
    Still open: serving the front end from `ec2_node` over HTTPS, which
    comes with the first handlers (task 4), and with it the end-to-end
    check that `sts:DecodeAuthorizationMessage` on an IAM cluster opens an
    EC2 denial's message (the IAM module's tests already show the
    authorizer's messages round-trip; the front end passes them through
    unchanged).

- [ ] 4. Catalog, identifiers, idempotency, tags and describes
  - Catalog group: per-kind ID counters with block allocation, EC2 ID
    encoding, VNI and MAC counters, the instance-type catalog and
    `DescribeInstanceTypes`, `DescribeRegions`,
    `DescribeAvailabilityZones`
  - `ClientToken` index with `IdempotentParameterMismatch`
  - Tags, `TagSpecifications`, the filter engine and sealed `NextToken`
    pagination shared by every `Describe*`
  - Property tests: IDs never reused across leader changes and group
    splits; a retried token returns the original result
  - _Requirements: 2.4, 4.1-4.5_
  - Part done (November 28, 2026): `ec2_catalog.hpp`, the catalog group's
    state machine (per-kind 64-bit counters handed out in blocks, VNIs
    from a configured first VNI to 2^24-1, MACs from a locally
    administered prefix, all exhausting rather than wrapping; the
    ClientToken index keyed by account, operation and token, with a
    fingerprint of the request's sorted parameters and expiry by the
    leader's stamped clock), with both property tests; `ec2_tags.hpp`
    (EC2's limits, CreateTags, DeleteTags, TagSpecifications);
    `ec2_filters.hpp` (filters with EC2's wildcards and tag filters, and
    sealed paging scoped to the operation and account); `ec2_region.hpp`
    (the region, zones and instance-type catalog with AWS aliases, and
    DescribeRegions, DescribeAvailabilityZones and DescribeInstanceTypes
    registered on the front end).
  - Part done (December 16, 2026): `ec2_ids.hpp` renders and parses IDs
    through antikythera's `proto::ec2_id` (with each kind's
    `InvalidXxxID.Malformed` code). `ec2_node` now serves DescribeRegions,
    DescribeAvailabilityZones and DescribeInstanceTypes over core's Beast
    server behind the full front end (`ec2_node_options.hpp`,
    `ec2_listener.hpp`, `ec2_node_serve_test`, and a signed DescribeRegions
    against the daemon in a container under Docker and rootless Podman),
    and they are in `implemented-operations.txt`. Still open: CreateTags,
    DeleteTags and DescribeTags, which need the resource groups of tasks
    10-13.

- [x] 5. Fleet layer, server records and the simulated backend
  - Link server over core TLS (TLS 1.3, client certificates from Kythira's
    CA naming the `server_id`), antikythera link framing, `hello`,
    reports, acks after commit, `(boot_id, report_seq)` dedup
  - Server group: inventory, reconciliation, silence clocks, the
    server-lost decision (operator-confirmed by default)
  - Storage-role enrollment: `cert_request` → `role_certificate` from the
    storage CA; `enrollment` transport keys recorded
  - `ec2_sim_fleet`: fake helms that speak the link with antikythera's
    codecs, run commands against a model of hull and the roles, and can
    fail commands, drop reports, lose and partition servers
  - _Requirements: 5.1-5.4, 5.6, 5.7, 15.7, 17.2_
  - Done (December 16, 2026): `ec2_server_group.hpp`, `ec2_fleet.hpp`,
    `ec2_link_listener.hpp`, `ec2_enrollment.hpp`, `ec2_sim_fleet.hpp`,
    tested by `ec2_fleet_test` (with a 40-seed exactly-once property test)
    and `ec2_link_listener_test`. Reports are accepted in sequence only: a
    hole (a proposal that timed out, a report lost with its batch) closes
    the link and helm replays everything unacknowledged, because acks are
    cumulative. Loss is an operator decision (`declare_lost` /
    `reinstate`); silence only makes a server unreachable. The hull model
    runs VM, volume and network commands; the storage roles are modelled
    by their enrollment only, until tasks 9 and 10 need more. Selecting
    the backend by `KYTHIRA_EC2_BACKEND` waits for `ec2_node` to serve
    (task 4's remainder).

- [x] 6. Signing and outboxes
  - Ed25519 through Kythira KMS (`ECC_NIST_EDWARDS25519`) or the virtual
    HSM; the signing key table, `key_id`s and a rotation procedure
  - Per-server sequence numbers committed with the recorded command
    before signing; re-signing after a leader change
  - Per-server outbox: envelopes in order, frames newest-per-key, trimmed
    by outcome and applied reports; fleet streams from a position
  - Tests: signatures verify with antikythera's verifier; a fleet node
    with no KMS rights can relay but never produce an accepted command;
    no sequence hole or reuse under injected leader changes
  - _Requirements: 5.5, 6.1-6.4_
  - Done (December 16, 2026): `ec2_signer.hpp` (key table, rotation,
    `remote_signer` for KMS and the HSM, `sign_envelope`, `sign_frame`,
    `sign_pending`) and the outbox in the server group
    (`record_command`, `store_envelope`, `store_frame`, outcomes), tested
    by `ec2_signer_test`. Every signature a backend returns is verified
    against the key table before it is committed. Retirement waits for
    every server not lost to have accepted a command signed by the new
    key (`_accepted_keys`, from command outcomes). Envelopes go out in
    sequence order and stop at the first unsigned command, since hull
    treats a lower number after a higher one as stale. Kythira KMS has
    no `ECC_NIST_EDWARDS25519` signing yet (its model lists the key spec;
    the HSM module has Ed25519), so `ec2_node` wires `remote_signer` to
    the HSM until the KMS module adds it; wiring waits for `ec2_node` to
    serve (task 4's remainder).
  - Later (December 28, 2026, metal-host-lifecycle task 16b): `host_power`
    orders share the outbox and its sequence numbers (type 0x8015, signed
    as a `HostPower` frame, sent as link record `host_power`), the server
    record keeps helm's identity, service VM and sanitize reports, and
    `ec2_helm_relay.hpp` serves metal's `helm` driver. Both run in a
    daemon only once task 16 hosts the data layer.

- [x] 7. Workflows and placement
  - Workflow records, the leader-side worker, idempotent steps,
    compensation in reverse; cross-group steps as tier-1 transactions
  - Server reservations and the first placement policy; `MinCount` /
    `MaxCount`; `InsufficientInstanceCapacity`
  - Failure-domain path (cell, spine, rack) on the server record with
    defaults for missing levels; account footprint groups fed by
    reservation and release deltas, rebuilt after loss; spread ranking
    (cell, spine, rack, host, then free cores) with in-call placements
    counted; per-cluster widest-level setting; defaulted-level metric
  - Tests: spread across one call and across separate calls, full-fleet
    placement unchanged, missing levels, footprint loss and rebuild
  - Property tests: every workflow finishes or compensates under leader
    changes, fleet reconnects and failed commands at every step
  - _Requirements: 7.1, 7.2, 7a.1-7a.8, 16.4_
  - Done (December 16, 2026): `ec2_placement.hpp`, `ec2_workflows.hpp`,
    `ec2_launch.hpp`, reservations in the server group, tested by
    `ec2_placement_test` (every toolchain) and `ec2_workflow_test`. The
    launch workflow is reserve, `CREATE_VM`, `ATTACH_DEVICE` per NIC;
    task 13 adds the instance record, the root volume and the API around
    it. Cross-group steps are proposals keyed by the workflow ID
    (reservations by ID, commands by origin), so a re-run is the same
    proposal; running them through `multi_raft_txn_client` as tier-1
    transactions waits for `ec2_node` to host the groups (task 4's
    remainder). An undo hull refuses for a passing reason is retried
    twice, then left to reconciliation. The defaulted-level count is
    returned with each placement (`_defaulted_servers`) for the metric
    `ec2_node` exports.

- [x] 8. KMS recipient decrypt
  - In `services/kms/`: the Kythira extension of `Decrypt`'s `Recipient`
    (`KYTHIRA_HPKE_X25519_SHA256_AES256GCM`, public key, AAD), key
    policy and condition key, CFRG HPKE vectors and antikythera's
    `volume_key` vectors; documented as a Kythira extension in the KMS
    module's docs
  - Done (November 28, 2026): `model/kythira-extensions.json` (a merge
    patch over the AWS model, applied by the shape generator's
    `--overlay`) adds `KythiraPublicKey`, `KythiraAssociatedData` and
    `KythiraInfo`; `kms_hpke.hpp` seals; the condition key is
    `kms:KythiraRecipientPublicKeySha256`. antikythera has no
    `volume_key` vector file, so `kms_recipient_test` carries a
    VolumeKey frame made by antikythera's own `helm/hpke.cpp` and
    `encode_volume_key` (main 99e1a5e) and reproduces it byte for byte.
    The lineage key policy itself is written by task 11's
    `CreateVolume`
  - _Requirements: 10.2, 10.3_

- [x] 9. Volume master
  - Decide port versus link (design open question 1); add the
    export/restore and decisions-before-actions interface to
    `ak_hold_master` in antikythera if linking
  - `ec2_volume_master`: the master on each volume group's leader,
    decisions committed before publication, rebuild from committed state
    on leader change, the `lease_ms × 1.1` rule after taking leadership,
    lease requests from fleet nodes and grants back
  - Property tests on the simulated backend: epochs only grow; no two
    primaries hold leases across leader changes and fleet failover; a
    planned fleet drain triggers no failover
  - _Requirements: 9.3-9.5, 16.2_
  - Done (December 16, 2026): linked, not ported. antikythera
    bit63-org/antikythera#224 adds `Master::export_state` / `restore` /
    `reconnecting` and `hold/master/master_state.hpp` (per-record
    encodings), with leader changes in `hold_sim_test`; the overlay port
    installs the master's sources and kythira compiles them as
    `kythira_ec2_ak_hold_master` under `KYTHIRA_EC2_FLEET`.
    `ec2_volume_group.hpp` keeps the master's committed records (batches
    against a version, so a deposed leader's diff cannot land);
    `ec2_volume_master.hpp` buffers the master's transport, commits the
    diff of every call that decided something before releasing anything,
    drops and rebuilds from the log on a lost or stale commit, grants only
    under the Raft leader lease, and resends a volume key only while
    `key_allowed`. `ec2_volume_master_test` covers the rules and the
    three properties on simulated holds. Left for ec2_node (task 4b and
    later): routing replica reports from the fleet layer to the group
    leader, the link side of the sink (signing configs and ops, the
    `lease_grant` record, KMS-wrapped volume keys), and the fleet drain
    repeating `reconnecting` to each new leader until its deadline.

- [x] 10. VPCs, subnets, route tables and network interfaces
  - `CreateVpc` / `DeleteVpc` with VNIs and `CREATE_NETWORK` /
    `DELETE_NETWORK`; primary and secondary IPv4 blocks and one IPv6 /56
    (`AssociateVpcCidrBlock`, `DisassociateVpcCidrBlock`); default VPC
    per account and `CreateDefaultVpc`
  - Subnets, up to 200 per VPC: `CreateSubnet`, `DeleteSubnet`,
    `DescribeSubnets`, `ModifySubnetAttribute`,
    `AssociateSubnetCidrBlock` / `DisassociateSubnetCidrBlock`; overlap
    checks; address pools with the five reserved addresses
  - Route tables: the main table, `CreateRouteTable`,
    `DeleteRouteTable`, `DescribeRouteTables` (`blackhole` state),
    `AssociateRouteTable`, `DisassociateRouteTable`,
    `ReplaceRouteTableAssociation`; `local` routes per block;
    `CreateRoute`, `ReplaceRoute`, `DeleteRoute` with
    `NetworkInterfaceId` / `InstanceId` targets and the limits; other
    targets refused
  - `VpcConfig` version 2 frames with committed versions, sent before
    the `MapUpdate` that first uses a subnet; IDs rendered with
    antikythera's `proto::ec2_id`
  - Network interfaces: NIC IDs, MACs, addresses from the subnet's
    pool, `ATTACH_DEVICE` / `DETACH_DEVICE`, `MapUpdate` version 4
    (subnet per NIC) versions and convergence
  - `TunnelPeers` per VTEP on peer-set or key change
  - Tests against antikythera's codecs and test vectors: frames at the
    limits, the config-before-mapping order, a NIC route going
    `blackhole` on detach and `active` again on attach
  - _Requirements: 4.1, 11.1-11.13, 14.1_
  - Part done (December 23, 2026): the network group's state machine
    (`ec2_network_group.hpp`): VPCs with up to five IPv4 blocks and one
    IPv6 /56, subnets with their address pools (a bitmap per IPv4 prefix
    with the five reserved addresses, a counter per IPv6 /64), route
    tables with their local routes, interface routes (by
    `NetworkInterfaceId` or an instance's one interface), associations and
    the main association, interfaces with their addresses and attachments,
    and tags; every EC2 refusal and every frame bound decided before the
    commit; config and map versions, member servers and convergence on
    `map_applied`. The catalog gained the `eni-attach-` kind (snapshot
    version 2 reads version 1). `ec2_network_frames.hpp` builds each
    member's `VpcConfig` (version 3, the format antikythera now speaks,
    without gateways until task 17a) and `MapUpdate` (version 4), with
    outbox keys that sort the config before the map. Tests:
    `ec2_network_group_test` (the rules, limits and a property test across
    leader changes) and `ec2_network_frames_test` (frames decode back
    through antikythera's codecs, at every bound and from every reachable
    state).
  - Part done (December 23, 2026): the 25 VPC, subnet, route-table and
    network-interface operations (`ec2_vpc_service.hpp`, listed in
    `implemented-operations.txt`): EC2's parameter errors, authorization
    on each resource with its tags and tagging on create, catalog
    allocations, one network-group command per change, the four describes
    with filters and paging, ClientToken retries (CreateRouteTable,
    CreateNetworkInterface), and the default VPC made on an account's
    first call (172.31.0.0/16, a /20 default subnet per zone, claimed with
    the catalog's compare-and-set so racing front ends agree on one;
    CreateDefaultVpc / CreateDefaultSubnet after a delete).
    `AmazonProvidedIpv6CidrBlock` is the region's /32 pool plus the VPC's
    VNI. `ec2_node` serves them from an in-process store
    (`ec2_local_network.hpp`) until it hosts the groups. Refused until
    later tasks: security groups on interfaces (17b), gateway route targets
    and `MapPublicIpOnLaunch` (17a).
  - Part done (December 23, 2026): the network publisher
    (`ec2_network_publisher.hpp`), the leader-side pass after a
    network-group commit: `CREATE_NETWORK` for a server that joins a VPC
    (recorded before its expected state changes, by an origin naming the
    VNI and map version), its signed `VpcConfig` then `MapUpdate`, and for
    a server that left (or a deleted VPC) its frames dropped (the server
    group's new `drop_frames`) and `DELETE_NETWORK`. `TunnelPeers` per
    VTEP lists the VTEPs it shares a VNI with, keyed by the WireGuard key
    each helm reported, a new version only when the set changes and an
    empty frame when the last peer goes. Every write is idempotent, so a
    pass re-runs safely after a lost answer or a leader change
    (`ec2_network_publisher_test`). Still open: calling it from the attach
    and detach steps of the launch workflow and from
    `AttachNetworkInterface` / `DetachNetworkInterface`, which move to
    task 13 with instances; `ec2_node` publishes nothing until it hosts a
    fleet.

- [ ] 11. Network volumes and keys
  - `CreateVolume`, `DeleteVolume`, `AttachVolume`, `DetachVolume`
    (cooperative, `busy`, forced with fencing), `ModifyVolume` and
    `DescribeVolumesModifications`, `DescribeVolumes`,
    `DescribeVolumeStatus`, `EnableVolumeIO`, `AutoEnableIO`, per
    antikythera's parameter and state tables
  - Per-lineage KMS keys, tenant `KmsKeyId` grants and the outer layer,
    `VolumeKey` through task 8, lineage key deletion, the EBS
    encryption-by-default calls
  - _Requirements: 9.1, 9.7, 10.1, 10.4-10.6_
  - Part done (December 23, 2026): the EBS encryption-by-default calls
    (`ec2_account_settings.hpp`): `EnableEbsEncryptionByDefault` and
    `GetEbsEncryptionByDefault` always answer true (Disable stays
    refused), `ModifyEbsDefaultKmsKeyId` stores the account's default key
    as an ARN from a key ID, alias or ARN, `ResetEbsDefaultKmsKeyId` and
    an unset Get answer `alias/aws/ebs`. They live in a new per-account
    settings group, served in-process by `ec2_node`.
  - Part done (December 23, 2026): the volume operations
    (`ec2_volumes.hpp`, `ec2_volume_backend.hpp`): `CreateVolume`
    (without `SnapshotId`, which waits for task 12), `DeleteVolume`,
    `DescribeVolumes`, `DescribeVolumeStatus`, `ModifyVolume`,
    `DescribeVolumesModifications`, `EnableVolumeIO` and the
    `AutoEnableIO` attribute, over a volume-record group and the volume
    master. States, status and modification progress are derived from
    the master's view of each volume on every describe, never stored.
    `ec2_node` serves them once it hosts a volume group (task 13), and
    `AttachVolume` / `DetachVolume` need instances, so both moved to
    task 13.
  - Part done (December 23, 2026): per-lineage keys
    (`ec2_lineage_keys.hpp`). A create commits the lineage as
    `provisioning`, then makes its KMS key and wrapped data key (with a
    grant on the tenant's key and only the outer blob kept when
    `KmsKeyId` names one), then commits it `ready`. `volume_key` peels
    the tenant layer and has KMS seal the data key to the attaching
    helm. A delete that leaves the lineage unused retires the grant and
    schedules the key with the shortest window, and the leader's sweep
    finishes one KMS couldn't. Still open: the `kms_client` over the
    Kythira KMS module's API (ec2_node's wiring, with task 13), and
    sweeping keys a lost `CreateKey` answer left behind (found by their
    description).

- [ ] 12. Snapshots and images
  - `CreateSnapshot`, `CreateSnapshots`, `DeleteSnapshot`,
    `DescribeSnapshots`, fast snapshot restores, `CopyVolumes`; snapshot
    manifests in the configured S3-compatible store
  - `RegisterImage` (snapshot root or `ImageLocation` manifest),
    `CreateImage`, `DescribeImages`, `DeregisterImage`, launch
    permissions
  - _Requirements: 8.1-8.4, 9.1, 9.6_
  - Split (December 31, 2026): `CreateSnapshots` and `CreateImage` start
    from an instance, so they move to task 13. Snapshots are khold's
    only (Clark's rule): hold refuses every snapshot call.
  - Part done (December 31, 2026): the snapshot operations
    (`ec2_snapshots.hpp`): `CreateSnapshot`, `DeleteSnapshot`,
    `DescribeSnapshots`, and `CreateVolume` with `SnapshotId`. The volume
    backend concept (`raft/block_volume_backend.hpp`) gains
    `create_snapshots`, `delete_snapshot`, `snapshot_condition` and a
    volume's `_source` (snapshot, image or copy), with defaults that
    refuse as `unsupported`, so hold keeps them and the router sends
    every snapshot call to khold. The volume group keeps a
    `snapshot_record` per snapshot (what EBS shows besides the backend's
    data); states and progress are derived from the backend on every
    describe; a deleted snapshot's record stays until the backend swept
    its data, so the lineage's key outlives every chunk it encrypted. A
    restore joins the snapshot's lineage (its key and its group);
    `KmsKeyId` naming another key is refused until a backend re-encrypts
    as it copies. `VolumeInitializationRate` is the backend's copy rate.
    Still open: khold's hosted controller answering the calls (after
    khold task 28d), images, and `ec2_node` serving them.
  - Part done (December 31, 2026): fast snapshot restores and
    `CopyVolumes`. `EnableFastSnapshotRestores`,
    `DisableFastSnapshotRestores` and `DescribeFastSnapshotRestores`
    keep (snapshot, zone) pairs in the volume group, at most 50 per
    account, gone with their snapshot. khold's fast restore copies a
    volume whole before it can be attached, so there is nothing to warm
    ahead: a pair is `enabled` at once, and a volume restored in an
    enabled zone is a fast restore (`fastRestored`, `creating` until
    whole). EBS's creation credits are not modelled. `CopyVolumes` is the
    backend's clone: same lineage, size and zone, read from a cut of the
    source while it keeps serving; the type may change within the
    source's class, and another size, class or key is refused.
  - Part done (December 31, 2026): images (`ec2_images.hpp`), in a group
    of their own: `RegisterImage`, `DescribeImages`, `DeregisterImage`,
    `ModifyImageAttribute`, `DescribeImageAttribute` and
    `ResetImageAttribute`. A root is a completed snapshot of the
    caller's, or an `ImageLocation` (`bucket/key`) naming an image
    manifest in the operator's image store, read through an
    `image_manifests` reader the node supplies (none: refused). Names
    are unique per account among registered images; launch permissions
    are per account or public (`UserGroup` `all`), in both request
    forms; a registered image holds its snapshots against
    `DeleteSnapshot` (`InvalidSnapshot.InUse`); a deregistered image
    leaves every describe at once and its record is purged an hour later.
    `DeleteAssociatedSnapshots`, kernels, ramdisks, paravirtual and
    `i386` images are refused. Still open: the production manifest
    reader over S3 and `ec2_node` hosting the image group.

- [ ] 12a. The data and fleet layers in `ec2_node`
  - Added December 28, 2026. Tasks 5-11 built the state machines, the
    fleet link, signing and the volume master as libraries with
    in-process tests, and `ec2_node` served them from in-process stores
    (or not at all), so nothing built on them (khold volumes, metal's
    host power through helm) could run in a deployment. This task hosts
    them co-located (Requirement 15.6); task 16 splits the layers.
    It needs no images, snapshots or instances, so it comes before 13.
  - 12a-1. The data groups on the node's multi-raft host: `ec2_node`
    with `KYTHIRA_NODE_ID` set runs the module on `kythira_node`'s Raft
    transport (as `metal_node` does); without it, the in-process stores
    as before. One group per kind to begin with, the kind in the local
    group ID's top byte, so a kind can grow to many groups later without
    renumbering: catalog (the catalog; the signing key table from
    12a-2), account (key pairs, account settings), network (VPCs,
    subnets, ENIs); server and volume follow in 12a-2 and 12a-3. A group
    is one state machine of tagged parts, so a kind gains a part without
    a new group. A member that does not lead a group forwards the
    command to the leader's EC2 listener (HMAC under
    `EC2_FORWARD_SECRET`, as SNS and SQS forward) and answers once its
    own replica has applied that far; describes read the local replica,
    which is EC2's own eventual consistency. Built under
    `KYTHIRA_EC2_FLEET` only, so every replica of a group has the same
    parts. In-process three-node tests: writes on a follower, reads on
    another member, a leader stopped, a member restarted from its data
    directory.
  - 12a-2a. The fleet layer in the daemon (`ec2_fleet_layer.hpp`): the
    server group as the `server` kind and the signing key table as a
    part of the catalog; the mutual-TLS link listener
    (`ec2_link_listener.hpp`, `EC2_LINK_PORT`) over `server_group_backend`
    on every member; the leader's fleet pass (`sign_pending` through a
    PKCS#11 Ed25519 key, `EC2_SIGNER_PKCS11_URI`, so Kythira's HSM, a
    YubiHSM 2 or SoftHSM2 signs and the key never enters the process;
    role certificate answers with the storage CA, `EC2_STORAGE_CA_*`);
    the admin calls (register, lose, reinstate and describe servers; add,
    use, retire and describe signing keys; a key becomes the signing key
    only once this member's signer signed a probe that verifies) on an
    internal mutual-TLS listener (`EC2_ADMIN_PORT`) to the URI SANs
    `EC2_ADMIN_CLIENTS` lists. Core's PKCS#11 session gains Ed25519
    (`CKM_EDDSA`, key generation, the public point). In-process
    three-member test: register on one member, helm links to another,
    a recorded command signed on a SoftHSM2 key reaches helm.
  - 12a-2b. Metal's helm relay (`ec2_helm_relay.hpp`, metal task 16b)
    served on the admin listener (`POST /kythira-ec2/v1/helm`) to the URI
    SANs `EC2_HELM_CLIENTS` lists, kept apart from `EC2_ADMIN_CLIENTS` so
    metal cannot register servers or rotate keys and an operator cannot
    order host power. Any member answers: orders forward to the server
    group's leader and are signed by the member's own signer. In-process
    test: the two lists refused across, `Status` on a member helm did
    not link to, an order retried on another member recorded once and
    sent to helm as `host_power`.
  - 12a-3. The volume groups, in four steps:
    - 12a-3a. The lineage keys' `kms_client` over Kythira's KMS
      (`ec2_kms_client.hpp`). A lineage key lives in the EC2 service's
      own account with a policy admitting only EC2's principal (Clark
      chose this on 2026-12-30 over the tenant's account), so every
      call on it goes
      to the KMS listener as EC2 itself
      (`kms_https_endpoint::call_as_self`). A tenant key's grant is
      created as the principal whose CreateVolume asked (the KMS's
      forwarding path, `kms:ViaService` ec2), never the account's root,
      and names EC2 as grantee and retiring principal, so the outer
      Encrypt, later Decrypts and RetireGrant are EC2's own. Kythira's
      KMS takes CreateGrant on the forwarding path for this, as AWS
      does for EBS (Clark's choice, 2026-12-30). Unit tests over
      fake transports; the KMS module's client test signs a call
      without the forwarding headers.
    - [x] 12a-3b. The volume kind (group kind 5, parts 7 and 8): volume
      records, lineages and the master's committed records as parts of
      one group (`replicated_volume_record_store`). The master and the
      router on its leader (`ec2_volume_host.hpp`), rebuilt after a
      no-op barrier when the member starts leading, ticked every
      `EC2_VOLUME_INTERVAL_MS`, and dropped when it stops;
      `block_volume_backend` calls from any other member sent to that
      leader (`ec2_volume_forward.hpp`, HMAC as proposals forward).
      The volume operations are served only with `EC2_KMS_ENDPOINT`
      and `EC2_KMS_SERVICE_ARN` (the client of 12a-3a over
      `kms_https_endpoint`, EC2's own credentials from `AWS_*`).
      Three-member test: the master only on the leader, calls from a
      follower answered there, a new master after the leader stops.
    - [x] 12a-3c. The sink's link side (`ec2_volume_link.hpp`).
      `ReplicaConfig` and `VolumeOp` signed with the catalog's signing
      key and stored as frames of the recipient's server record
      (`vol/<volume>/config` at the epoch, `vol/<volume>/op/<op>`);
      volume keys sealed by KMS to the attaching helm's transport key
      (`vol/<volume>/key/<attachment>` at the generation). Lease grants
      are never committed (design "Leases"): the fleet node holding a
      server's link passes that server's committed volume reports to
      the volume group's leader (`reports` on the volume forward path)
      and puts the grants it answers on the link ahead of the outbox.
      Grants only under the Raft leader lease (`read_lease` now on for
      the module's groups; a heartbeat that cannot renew it is
      refused). Storage servers join the master with the admin call
      `AddStorageServer` (its first storage address, `Port`,
      `CapacityBytes`, the rack as failure domain): antikythera's
      reports carry no hold capacity or port to learn them from.
      Left: lineage sweeps and key destruction are counted and kept for
      task 12, which owns lineage lifetimes; op frames are not yet
      pruned after their outcome; a fleet node's planned drain does not
      yet repeat `reconnecting` to each new leader; volume key sealing
      is tested only through the lineage keys' fake KMS (task 11).
    - [x] 12a-3d. khold's hosted controller beside the master for the
      classes `EC2_VOLUME_BACKENDS` gives khold, composed by ec2_node
      (`cmd/ec2_node/ec2_khold.hpp`, the module's one `module-adapter`
      onto khold; a build without the khold module refuses a khold
      class). It commits through core's `record_commit` into the volume
      group's khold record space (`space_records_commit`), takes
      leadership after the master's barrier, is ticked with it and reads
      the volume reports the fleet nodes pass on (group status and
      faults, capacity and attachment status now among them); a khold
      rebuild that fails is retried next step without holding hold
      back. Its layouts go out through the master's sink: signed with
      the catalog's key (`key_id` at 0x0A) and stored as
      `vol/<volume>/layout` frames at the epoch; its volume keys are
      sealed as hold's are. khold nodes join with `AddStorageServer`
      `Backend` `khold` (no `CapacityBytes`: drives arrive with their
      capacity reports); refusals now carry the backend's own reason.
      Three-member test: six khold nodes registered (half through a
      follower), gp3 placed by khold from a follower while io2 stays on
      hold, the next leader rebuilding khold's controller with the
      volume. Left: khold's volume-deleted notices have no link record
      yet and are counted (the node keeps the replica, which wastes
      space but loses nothing); khold task 33's `HostLink` over the
      hosted controller is not composed yet.
  - _Requirements: 5.1-5.7, 6.1-6.4, 9.3-9.5, 15.5, 15.6_

- [ ] 13. Instances
  - `RunInstances` (placement, root from the image, `Ebs` and
    `ephemeralN` mappings, NICs), `TerminateInstances`, `StopInstances`,
    `StartInstances`, `DescribeInstances`, `DescribeInstanceStatus`,
    instance attributes; `vm_exited` handling; server loss
  - `CreateSnapshots` (an instance's volumes at one cut) and
    `CreateImage` (`NoReboot` as a crash-consistent cut), moved from
    task 12 on December 31, 2026
  - The network publisher (task 10) called from the launch workflow's
    attach and detach steps and from `AttachNetworkInterface` /
    `DetachNetworkInterface`, moved from task 10 on January 1, 2027
  - The refusals of Requirement 14 and the empty describes for refused
    features
  - _Requirements: 5.6, 7.1-7.8, 8.2, 9.2, 14.1, 14.2_
  - Part done (January 1, 2027): the instance records
    (`ec2_instances.hpp`: the instance group's state machine, with
    transitions that name the phases they may start from, so a late or
    repeated workflow step changes nothing once another moved the
    instance on; reservation IDs are the call's first instance ID under
    `r-`; terminated instances shown for an hour) and
    `ec2_instance_service.hpp`: `DescribeInstances` (reservations, the
    network group's addresses, filters, pages of whole instances),
    `DescribeInstanceStatus` (both checks from the server's link and
    inventory, Requirement 5.6), `DescribeInstanceAttribute` and
    `ModifyInstanceAttribute` (type and user data only while stopped;
    `SourceDestCheck`, groups, kernel and device mappings refused with
    UnsupportedOperation). Tested by `ec2_instances_test`. Nothing
    creates instances yet: the launch, stop, start and terminate
    workflows come next, and `ec2_node` serves none of it until it hosts
    the instance group (kind 6, parts 20 and 21).
  - Part done (January 1, 2027): `RunInstances`, `StopInstances`,
    `StartInstances` and `TerminateInstances`
    (`ec2_instance_lifecycle.hpp`, built with `KYTHIRA_EC2_FLEET`).
    RunInstances validates everything, places (MinCount that does not
    fit makes nothing), creates each primary interface (in the default
    VPC's subnet for the zone when no subnet is named), commits the
    records `pending`, attaches the interfaces and starts one launch
    workflow per instance: reserve (now with the server's storage
    functions, server group snapshot v6), create the local root from the
    image's manifest, create the VM, attach, then `running`; a failure
    compensates in reverse and leaves the record `terminated` with EC2's
    reason. Stop, start and terminate move the record first, then run a
    lifecycle workflow (wait for the launch, destroy the VM, delete local
    volumes on terminate, release). A start returns to the server its
    local root is on (Requirement 7.4), so instance-store roots can stop,
    a deliberate difference from EC2. The leader's sweep (`resume`)
    starts any workflow a record names that the group lacks and cleans
    up terminated instances' interfaces. Snapshot roots, block device
    mappings, security groups and existing interfaces at launch answer
    UnsupportedOperation until parts 4 and 5. Tested by
    `ec2_instance_lifecycle_test`.
  - Part done (January 2, 2027): VM exits, lost servers and the empty
    describes. `instance_lifecycle_service::observe` reads a server
    record for the leader's sweep: a `vm_exited` report moves a running
    instance to `stopping` (guest power-off:
    `Client.InstanceInitiatedShutdown`; guest fault or VMM failure:
    `Server.InternalError`) or, for a guest power-off with
    `InstanceInitiatedShutdownBehavior = terminate`, to `shutting-down`,
    under a workflow named after the report (`exit/<id>/<boot>/<seq>`),
    so the same report read again before the next inventory changes
    nothing (Requirement 7.6). A server declared lost terminates every
    instance on it that no workflow is moving, with
    `Server.InternalError`: its instance-store roots went with it. The
    read-only calls of transit gateways, Spot, dedicated hosts and
    placement groups answer empty lists (`ec2_empty_describes.hpp`,
    served by `ec2_node` now; `DescribeSpotDatafeedSubscription` answers
    `InvalidSpotDatafeed.NotFound`, as EC2 does without one), each
    checked against the pinned model (Requirement 14.2); the Elastic IP,
    security group and gateway describes are left to tasks 17a and 17b.
    Tested by `ec2_instance_lifecycle_test` and
    `ec2_empty_describes_test`.
  - Part done (January 2, 2027): network volumes on running instances.
    The volume backends take attachments (`block_volume_backend::attach`
    answers the generation, `detach` retires it; hold, khold, the router
    and the leader forwarding all carry them). `AttachVolume` and
    `DetachVolume` (`ec2_instance_lifecycle.hpp`) run as workflows: the
    record shows the device `attaching`, the backend makes the
    attachment, the server group claims a free storage function for the
    volume in the instance's reservation (`claim_blk_command`, server
    group snapshot v7), hull plugs it in, then `attached`; a refusal
    undoes each step. A detach unplugs (forced), retires the attachment,
    frees the function and drops the device. A stop or termination
    retires every attachment after the VM is gone, a termination deletes
    the volumes marked `DeleteOnTermination`, and a start attaches them
    again with a new generation. DescribeVolumes lists the attachments
    and their `attachment.*` filters from the instance records. Only a
    running instance takes an attach (EC2 also attaches to stopped
    ones); the attachment's ID is the instance's. Tested by
    `ec2_instance_lifecycle_test` and `ec2_volumes_test`.
  - Part done (January 2, 2027): network volumes at launch. An image
    rooted in an EBS snapshot launches on a volume restored from it (a
    mapping of the root device may change its size, type and
    `DeleteOnTermination`, not its snapshot), and `BlockDeviceMapping`
    `Ebs` entries add volumes. RunInstances creates them through the
    volume service (`volume_service::create_for_instance`: CreateVolume's
    checks, key and backend steps), all or none and before the
    interfaces, so a refused mapping makes nothing; `volume` tags apply
    to them. The launch workflow attaches them after the VM as AttachVolume
    does. A launch undone leaves its `DeleteOnTermination` volumes to the
    sweep, which deletes them (`delete_for_instance`, refused while the
    backend still holds the attachment). An instance without local
    volumes still starts on its last server: its interface attachment
    names that server until interfaces follow a move (part 5).
    Instance-store `VirtualName` mappings and a mapping of a local root
    answer UnsupportedOperation; `NoDevice` may not name the root.
    Tested by `ec2_instance_lifecycle_test` and `ec2_volumes_test`.
  - Part done (January 2, 2027): `CreateSnapshots` and `CreateImage`
    (`ec2_instance_images.hpp`, built without the fleet layer). Both take
    the instance's attached network volumes in one multi-volume cut
    (`snapshot_service::snapshot_volumes`: every record, then one
    `create_snapshots` call), so the snapshots are crash-consistent with
    each other. CreateSnapshots honours `ExcludeBootVolume`,
    `ExcludeDataVolumeId` and `CopyTagsFromSource=volume`. CreateImage
    checks the name first, registers the image at once with one `Ebs`
    mapping per snapshot (`image_service::register_created`), and the
    image is `pending` until its snapshots complete (`failed` if one
    fails), so DescribeImages and its `state` filter now derive the state
    from the snapshots. `NoReboot` is the crash-consistent cut; without
    it the cut is the same, as there is no guest agent to shut the guest
    down cleanly (a documented difference). Only network-volume roots
    make images; a mapping may only drop a data volume with `NoDevice`.
    Tested by `ec2_instance_images_test`.

- [ ] 13a. Hydration and local ↔ network conversion
  - Per-replica `total_bytes` / `hydrated_bytes` from `replica_status`
    in leader memory, the committed `hydrated` flag, `creating` for
    fast-restored volumes, `warning` with `InitializationStatusDetails`
    otherwise; a root volume restored from an image boots before
    hydration finishes
  - The `convert_volume` workflow of design "Restores and conversions"
    in both directions: target creation with a new lineage and the
    utility attachment, the hydration wait, `CONVERT_VOLUME`,
    `conversion_progress` to `completed` or `failed`, the record switch
    and deletes, cancellation; admin calls `convert-volume`,
    `describe-conversions` and `cancel-conversion`
  - Property tests on the simulated backend (fake helms that answer
    `CONVERT_VOLUME` and stream `conversion_progress`): leader changes
    and dropped or duplicated reports at every step, `failed` with each
    `ConversionFailure`, server loss mid-copy; each run ends with exactly
    one of the two volumes, no utility attachment, and `hydrated` never
    set before every in-sync replica reported it
  - Snapshot-sourced hydration (`CreateVolume` with `SnapshotId`) follows
    task 12; this task needs only image restores and re-keyed sources
  - _Requirements: 7.4, 9.8, 9.9_

- [ ] 14. Instance metadata and key pairs
  - Draft the metadata record type in antikythera's controller-interface
    spec first; per-instance records keyed by NIC ID, the signed identity
    document, instance profile credentials through Kythira STS
  - Key pair operations; private keys returned once
  - _Requirements: 13.1-13.3_
  - Part done (December 23, 2026): key pairs (`ec2_key_pairs.hpp`):
    CreateKeyPair with RSA 2048 (PKCS#1 PEM, fingerprint the SHA-1 of the
    PKCS#8 DER) and ED25519 (OpenSSH private key format, fingerprint the
    base64 SHA-256 of the public blob), the private key answered once and
    never committed; ImportKeyPair of OpenSSH public key lines (RSA
    fingerprinted by the MD5 of its SubjectPublicKeyInfo, as EC2 does for
    imports); DeleteKeyPair by name or ID (absent is success);
    DescribeKeyPairs with names, IDs, filters and `IncludePublicKey`. The
    key-pair group allocates `key-` IDs from its own counter, keeps one
    name per account and EC2's 5,000-per-account quota. `ec2_node` serves
    them from an in-process store. `KeyFormat=ppk` and PEM / RFC 4716
    imports are refused with UnsupportedOperation. The antikythera record
    type exists: controller-interface Requirement 11 and task 16 define
    the signed `InstanceMetadata` frame (`src/proto/instance_metadata.hpp`,
    version 2 with public IPv4 associations, link record type 16), and
    the overlay pin already carries it. Still open, all needing task 13's
    instances: the per-NIC records and their frames, sent before each
    `ATTACH_DEVICE`, `MetadataOptions` and `ModifyInstanceMetadataOptions`,
    the identity document and instance profile credentials.

- [ ] 15. Multicast policy, admission and metering
  - `kythira:multicast:*` tags validated against region bounds;
    `GroupPolicy` versions per VNI applied before an opted-in NIC sends;
    flood-list admission on opt-in and on placement
  - `group_usage` deltas per series, faults on decreasing readings,
    enablement hours, hourly S3 export and Prometheus metrics
  - This is antikythera controller-interface task 12
  - _Requirements: 12.1-12.5_

- [ ] 16. Independent layers
  - `KYTHIRA_EC2_ROLES`; local, remote and hybrid data access; the
    authenticated call; layer identities with `ec2` and per-route role
    checks; outbox streams, report submission and lease forwarding over
    the data-layer API; workers on data-node leaders only; drains for
    every role, the fleet drain's silence grace included
  - _Requirements: 15.1-15.6, 16.1, 16.2_

- [ ] 17. Migration operations and path tests
  - `evacuate` for the data role
  - One test per path in both directions under a launch, attach,
    snapshot and terminate load on the simulated backend: gateway role,
    front-end role, fleet role with reports and lease requests in flight,
    data role with workflows in flight, and the whole co-located to split
    path and back with a stop and reversal midway; each checks
    Requirement 16.4
  - docker-chaos scenario of the full path killing one node per layer,
    Docker and rootless Podman, compose services addressed by name
  - _Requirements: 16.3, 16.4, 17.4_

- [ ] 17a. Internet gateways, public addresses and NAT
  - Public pools in region configuration; edge servers in the inventory,
    kept free of guests; edge peers flagged in `TunnelPeers` version 2
  - Internet and egress-only gateways, routes with `GatewayId`,
    `EgressOnlyInternetGatewayId` and `NatGatewayId` (`blackhole` when
    the gateway goes); `VpcConfig` version 3
  - Elastic IPs and public IPs on launch; public addresses in the
    describes; `InstanceMetadata` version 2
  - The regional `edge` group: edge-table sequence, ordered deltas and
    snapshots to edge servers, `edge_applied` tracking and the wait
    before associations, NAT gateways and blocks go live; NIC moves
    updating edge entries with the `MapUpdate`
  - NAT gateways with port block grants, pressure-driven growth and
    revocation in the safe order
  - `edge_usage` and `nat_usage` metering, public address and NAT gateway
    hours, `ErrorPortAllocation`
  - Tests against antikythera's codecs on the simulated backend: an
    association never reported done before every edge applied it, a
    block never given to a server before the edge has it, a NIC move
    updating the edge in the same commit, a snapshot after a reported
    gap
  - This is antikythera vpc-internet-gateways task 13
  - _Requirements: 14.1, 19.1-19.12_

- [ ] 17b. Security groups
  - Group and rule model in the VPC's network group: `CreateSecurityGroup`,
    `DeleteSecurityGroup`, `DescribeSecurityGroups`,
    `DescribeSecurityGroupRules`, authorize, revoke and
    `ModifySecurityGroupRules` both directions, rule description
    updates; `sg-`/`sgr-` IDs; EC2's validation, normalisation and errors
  - The default group per VPC and the new-group egress rule; interfaces
    without groups joining the default; deletion rules
    (`DependencyViolation`, `CannotDelete`); quotas per account
  - `SecurityGroupIds` / `SecurityGroups` and
    `ConnectionTrackingSpecification` on `RunInstances` and
    `CreateNetworkInterface`; `ModifyNetworkInterfaceAttribute` with
    `Groups` and `ConnectionTrackingSpecification`; conntrack allowance
    per instance type in the catalog
  - The enforcement bit on every API-made interface's `MapUpdate` entry
  - Per-VPC policy versions and the per-server `SecurityPolicy` builder,
    signed and committed before the first enforced interface's
    `MapUpdate` on a server and before a move's; bounds checked before
    commit and in placement
  - `security_usage` series, `conntrack_allowance_exceeded` and the
    Prometheus counters
  - Tests against antikythera's `security_policy` codec and vectors on
    the simulated backend: a frame per server carrying exactly the
    groups with a local member, the policy-before-mapping order on
    attach and on move, a refused call at each frame bound, the default
    group's rules, and a group deletion refused while referenced
  - This is antikythera vpc-security-groups task 12
  - _Requirements: 6.1, 14.1, 20.1-20.11_
  - Part done (January 1, 2027): the group and rule model in the network
    group (`ec2_security_groups.hpp`, `ec2_network_group.hpp`): each
    VPC's `default` group made in the VPC's own commit (in from its
    members, out to 0.0.0.0/0 and ::/0 with an IPv6 block), refused
    deletion (`CannotDelete`) and removed with the VPC; new groups with
    their allow-all egress rule, names unique per VPC and never `sg-*`;
    authorize, revoke (by content or `sgr-` ID), modify and description
    commands, all or nothing, with EC2's normal form (so `6` and `tcp`
    are one rule and a repeat is `InvalidPermission.Duplicate`), peers
    that are CIDRs or groups of the same VPC (another VPC's is
    `UnsupportedOperation`); interfaces joining the default group when
    made without groups, set through a new command with their tracking
    settings, and marked enforced; deletion refused while a group has a
    member or another group's rule names it; per-account quotas carried
    in the commands; one policy version per VPC, bumped with every change
    the frames carry (attach and detach included, descriptions not); and
    every server's frame bounds and the 1,000 rules a direction across an
    interface's groups checked before the commit, with `policy_fits` for
    placement. The catalog gains the `sg-`, `sgr-`, `igw-`, `eigw-`,
    `eipalloc-`, `eipassoc-` and `nat-` kinds (snapshot version 5). Still
    open: the operations themselves, `SecurityPolicy` frames and the
    enforcement bit in `MapUpdate`, the per-account group count, the
    conntrack allowance per instance type, and metering.

- [ ] 18. Client suites in CI
  - CLI, boto3, the Java, Go and JavaScript SDKs, Terraform's AWS
    provider, and Kythira's `aws_ec2_quorum_manager` and
    `aws_ec2_peer_discovery` against Kythira EC2 on the simulated
    backend, co-located and split
  - _Requirements: 17.1, 17.3_

- [ ] 19. Interoperability with real Amazon EC2
  - CI (no spend): recorded EC2 responses replayed as differential
    fixtures (shapes, errors, pagination, state sequences)
  - Real-cloud bundle (dispatch-only, repo-variable switch): the client
    and Terraform suites against EC2 and Kythira compared
  - Each run needs Clark's go, reports cost, deletes what it made
  - Spend planned (Clark, December 1, 2026): a cheap run, mostly API
    calls, expected once the rest of this spec is done. Each run still
    needs Clark's go
  - _Requirements: 17.5_

- [ ] 20. End to end on antikythera
  - AWS CLI `run-instances` against Kythira landing in a harbor server:
    boot from a network volume, attach and detach a second volume, stop,
    start on another server, terminate (antikythera controller-interface
    task 7); harbor runs on tikhov need Clark's go
  - Security groups from the CLI: `create-security-group`,
    `authorize-security-group-ingress` with a CIDR and with a group,
    `run-instances --security-group-ids` into two subnets, connections
    allowed and refused as the rules say, `revoke-security-group-ingress`
    under a live connection, `modify-network-interface-attribute
    --groups` (antikythera vpc-security-groups task 13)
  - _Requirements: 17.6_

- [ ] 21. Measurement and documentation
  - Launch latency and control-plane throughput rows, co-located and
    split; `services/ec2/doc/`
  - _Requirements: 17.7, 18.1_

- [ ] 22. Capacity beside service VMs
  - Zero capacity on dedicated storage hosts with service VMs; on mixed
    hosts, only the tenant socket's capacity; refusal tests for assigning
    a held function, core or memory node;
    a storage `vm_host` with service VMs in the end-to-end harbor case
    (metal-host-lifecycle Requirement 17, antikythera hull-host-agent
    task 12)
  - _Requirements: 5.8_
