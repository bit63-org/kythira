# EC2 module

An Amazon EC2-compatible compute API for Kythira, and antikythera's
controller. The AWS CLI, the AWS SDKs, Terraform's AWS provider and Kythira's
own EC2 clients point their EC2 endpoint at a Kythira cluster to launch,
stop, start and terminate instances, create and attach EBS-style volumes,
take snapshots and make VPCs and network interfaces. The instances run on
antikythera servers (`bit63-org/antikythera`): every VM, device, volume and
VPC change originates here and reaches a server's helm as a signed command or
frame over a mutually authenticated link. The spec is
`.kiro/specs/ec2-compatible-api/`; this directory follows
`services/README.md`.

Built when `CONFIG_EC2=y` (`services/ec2/Kconfig`, off by default).
`configs/ci_full_defconfig` turns it on, so ci.yml builds and tests it;
`configs/ci_no_ec2_defconfig` is the module-off configuration
`.github/workflows/ec2-module.yml` checks. Its module number is 11.

## What is here

| Path | What | Task |
|---|---|---|
| `model/service-2.json` | the pinned botocore `ec2` model (botocore 1.43.126, unchanged; version, source and SHA-256 in `model/README.md`; Apache-2.0, `model/LICENSE` and `model/NOTICE` are botocore's) | 1 |
| `tools/gen_operations.py`, `tools/fetch_model.sh` | generate `include/kythira/ec2/model/operations.hpp` from the model (`--check` fails when the header is stale), and fetch a new model | 1 |
| `include/kythira/ec2/model/operations.hpp` | the generated operation table: all 811 names, and which take `ClientToken`, `DryRun`, a `Filter.N` list and `NextToken` paging (checked in, so a model upgrade shows its diff) | 1 |
| `implemented-operations.txt` | operations the gateway implements | 1 onward |
| `doc/unsupported.md` | every other operation, with the task that takes it (or the Requirement 14 refusal, or out of scope), the reason and the exact error it returns | 1 onward |
| `tools/check_coverage.py`, `tools/test_check_coverage.py` | the coverage check (Requirement 2.1) and its fixture tests | 1 |
| `tests/evidence/` | the recording stub and checked-in wire evidence from the AWS CLI v2, boto3 and the Java, JS and Go SDKs, with what the gateway must accept (`tests/evidence/README.md`) | 1 |
| `tests/ec2_protocol_evidence_test.cpp` | every recorded request through the core EC2 query codec (`include/raft/aws_ec2_protocol.hpp`, with its own `aws_ec2_protocol_test` and fuzz target in `tests/`) | 2 |
| `tools/ec2-service-reference.json`, `tools/gen_ec2_actions.py`, `include/kythira/ec2/ec2_actions.hpp` | AWS's Service Authorization Reference entry for `ec2` (v1.5, fetched 2026-11-27, unchanged, SHA-256 `18154e8e8044206cc9c169041db5bd0ee87d980a645e15eacf1851659869d678`), and generated from it: every resource type with its ARN format, every condition key, every action with its resource types and keys, the operation-to-action map (with `iam:PassRole` for instance profiles) and the static-key roles; `ec2_actions_up_to_date` fails when the header is stale | 3 |
| `include/kythira/ec2/ec2_front_end.hpp` | the front end: framing, SigV4, the codec's errors, `UnsupportedOperation` for unimplemented operations, admission, authorization on every resource EC2 checks (tagging on create, `iam:PassRole`), `DryRun`, encoded authorization messages, dispatch | 3 |
| `include/kythira/ec2/ec2_throttle.hpp` | EC2's request token buckets (by category, per uncategorized action, filtered describes) and its resource buckets for RunInstances, StartInstances, StopInstances and TerminateInstances, per account | 3 |
| `include/kythira/ec2/ec2_profile.hpp` | the `aws` profile and the switches set per cluster and per account: throttling, instance, vCPU, volume and snapshot quotas, terminated-instance and ClientToken retention | 3 |
| `tests/ec2_front_end_test.cpp`, `tests/ec2_gateway_inputs_test.cpp` | the front end with real SigV4 and a recording authorizer; the action table, throttling and profile | 3 |
| `include/kythira/ec2/ec2_catalog.hpp` | the catalog group's state machine: ID counters handed out in blocks (`id_block`), VNI and MAC counters, the ClientToken index with request fingerprints and retention | 4 |
| `include/kythira/ec2/ec2_tags.hpp`, `ec2_filters.hpp` | EC2's tag rules, CreateTags/DeleteTags and TagSpecifications; the filter engine (wildcards, `tag:`, `tag-key`, `tag-value`) and sealed paging every describe shares | 4 |
| `include/kythira/ec2/ec2_region.hpp` | the region, its zones and the instance-type catalog (Kythira types, AWS aliases), and DescribeRegions, DescribeAvailabilityZones and DescribeInstanceTypes | 4 |
| `include/kythira/ec2/ec2_node_options.hpp`, `include/kythira/ec2/ec2_listener.hpp` | `ec2_node`'s environment settings; the Beast handler and the region stack it serves (static keys, front end, region describes) | 4 |
| `include/kythira/ec2/ec2_codec.hpp` | the byte codec of the module's Raft commands and snapshots | 4 |
| `tests/ec2_catalog_test.cpp`, `tests/ec2_describe_test.cpp` | the catalog with its property tests (no ID reuse across leader changes and splits; a retried token returns its first result); tags, filters, paging and the three describes | 4 |
| `include/kythira/ec2/ec2_ids.hpp` | EC2 IDs rendered from and parsed back to the catalog's 64-bit IDs through antikythera's `proto::ec2_id`, and each kind's `InvalidXxxID.Malformed` code | 4 |
| `include/kythira/ec2/ec2_ed25519.hpp` | pure Ed25519 through OpenSSL: a signing key from a raw secret, verification under a raw public key | 1, 6 |
| `tests/ec2_ids_test.cpp`, `tests/ec2_proto_vectors_test.cpp` | IDs through `proto::ec2_id`; antikythera's signing vectors (every frame the controller signs) reproduced byte for byte through the overlay port | 1, 4 |
| `include/kythira/ec2/ec2_server_group.hpp` | the server group's state machine: registration (failure domain, storage addresses), link up and down, reports deduplicated by (boot_id, report_seq) and accepted only in sequence, the newest inventory replacing what came before, reconciliation findings against the expected state, silence versus loss, enrollment (transport key, certificate requests and answers) | 5 |
| `include/kythira/ec2/ec2_scale_harness.hpp`, `ec2_silence_tracker.hpp`, `ec2_batch_signer.hpp`, `ec2_vpc_stream.hpp`, `ec2_vpc_stream_frames.hpp`, `ec2_stream_refs.hpp`, `ec2_credentials.hpp`, `ec2_usage_stream.hpp`, `ec2_usage_metering.hpp`, `scale/` | the `ec2-controller-scale` spec (tasks 1-6, 10, 11): the scale harness and its scenarios, the silence brake, Merkle batch signing, VPC streams signed once per change with outbox references and the frame store, VTEP credentials and revocations, reusable VNIs and per-VPC MACs, and usage reports on a stream with metering; `scale/README.md` and `scale/results-baseline.md` | scale |
| `include/kythira/ec2/ec2_cells.hpp`, `ec2_cell_routing.hpp`, `ec2_cell_router.hpp`, `cells/` | the `fleet-cells` spec (tasks 1-2 and 5, library half): cells with cell 0 as the one-cell default, the regional and cell role sets and which groups each hosts, the regional cell directory (`id_range -> cell`), a cell's cached ID blocks, and the regional front end's routing of instance and volume calls to their cells (by ID, describe fan-out, paging across cells); the cell router (capacity summaries, ordered candidates, hand-back, ClientToken and cluster group binding); not used by `ec2_node` yet | cells |
| `include/kythira/ec2/ec2_fleet.hpp` | the fleet layer's link session (hello rule, strict records, acks only after commit, closing on a hole), the backend interface, and the co-located backend over the server group | 5 |
| `include/kythira/ec2/ec2_link_listener.hpp` | the TLS 1.3 listener helm connects to; the server comes from the client certificate's `urn:antikythera:server:<id>` | 5 |
| `include/kythira/ec2/ec2_enrollment.hpp` | storage-role certificates (hold, khold, initiator) issued by the storage CA from what the server group registered, never from what a request asks for | 5 |
| `include/kythira/ec2/ec2_sim_fleet.hpp` | simulated helms and hulls over the real link codecs, with link, report and command faults | 5 |
| `tests/ec2_fleet_test.cpp`, `tests/ec2_link_listener_test.cpp` | the server group, sessions, signed envelopes on the hull model, the seeded exactly-once property test, enrollment; the listener end to end over TLS | 5 |
| `include/kythira/ec2/ec2_signer.hpp` | the signing key table (add, sign with, retire; rotation waits for every server's acceptance), signers over KMS or the virtual HSM (the private key never enters the module; every signature is checked against the table), envelope and frame signing, and `sign_pending`, which signs recorded outbox commands in order | 6 |
| `include/kythira/ec2/ec2_helm_relay.hpp` | the helm relay kythira metal calls (`POST /kythira-ec2/v1/helm`): `Power` and `ServiceVm` orders recorded in the outbox and signed, idempotent by origin, `PowerPolicy` stored as a signed `power_policy` frame (a new version only when the timing changes), and `Status` with the outcomes, helm's identity, service VM states, sanitize results and the stored power policy; `host_power` orders are outbox commands signed as `HostPower` frames | metal 16b, az-cold-start 2c |
| `tests/ec2_helm_relay_test.cpp` | host power through the outbox and a simulated helm, frames checked against the order, helm's reports kept across inventories, snapshots and leaders, power policies kept by the simulated helm and refused outside helm's rules, and the relay's wire | metal 16b, az-cold-start 2c |
| `tests/ec2_signer_test.cpp`, `tests/ec2_fleet_test_support.hpp` | the key table, signers, outbox rules, forgery by a fleet node, rotation, and a property test for sequence holes and reuse; the in-process server group both fleet tests share | 6 |
| `include/kythira/ec2/ec2_placement.hpp` | failure-domain paths with defaults, the per-account footprint group, and the first placement policy with its best-effort spread (cell, spine, rack, host, then free cores) and `MinCount` / `MaxCount` | 7 |
| `include/kythira/ec2/ec2_workflows.hpp` | workflows as committed sagas: the record (one result per step, compensation in reverse), its state machine, and the leader-side worker | 7 |
| `include/kythira/ec2/ec2_launch.hpp` | the launch workflow (reserve, `CREATE_VM`, `ATTACH_DEVICE` per NIC, compensated in reverse) and the placement call that starts it | 7 |
| `tests/ec2_placement_test.cpp`, `tests/ec2_workflow_test.cpp` | spread by one call and by many, capacity first, defaulted levels, the footprint rebuilt; workflow records, launches with a refusal at each step, and a property test under lost proposals, leader changes, link cuts and refusals | 7 |
| `include/kythira/ec2/ec2_volume_group.hpp` | the volume master's committed state: one record per server, volume, snapshot, lineage and op, committed as batches against a version; since khold task 21, one record space per backend (hold, khold) | 9, khold 21 |
| `include/kythira/ec2/ec2_volume_master.hpp` | antikythera's volume master (linked from the overlay port) on the volume group's leader: decisions committed before release, rebuilt from the log on a leader change, grants only under the leader lease, planned reconnects | 9 |
| `tests/ec2_volume_master_test.cpp` | the group's batches; commit-before-release, lost and stale commits, the lease after a takeover; property tests on simulated holds (epochs only grow, one lease holder, no failover from a planned fleet drain) | 9 |
| `include/kythira/ec2/ec2_network_group.hpp` | the network group's state machine: VPCs with their IPv4 blocks and IPv6 /56, subnets with their address pools (a bitmap per IPv4 prefix with the five reserved addresses, a counter per IPv6 /64), route tables with their local and interface routes, associations and the main table, interfaces with their addresses and attachments; EC2's refusals and the frames' bounds checked before the commit; config and map versions, members and convergence | 10 |
| `include/kythira/ec2/ec2_network_frames.hpp` | `VpcConfig` (version 3, no gateways yet), `SecurityPolicy` (the groups with a member on the server, every member of the VPC, the server's tracking settings; task 17b) and `MapUpdate` (version 4, with the enforcement bit) for one member server, built from the network group and encoded with antikythera's codecs; outbox keys that sort the config, then the groups, then the map | 10, 17b |
| `tests/ec2_network_group_test.cpp`, `tests/ec2_network_frames_test.cpp` | the group's rules, limits and versions with a property test across leader changes; the frames decoding back to the group's state, at every bound and from every reachable state | 10 |
| `include/kythira/ec2/ec2_security_groups.hpp` | security group records and rules as the network group stores them: EC2's protocol names and numbers, its port and ICMP validation and normal form (a duplicate is the same rule however it was spelled), connection tracking ranges, the account quotas a command carries, and the `SecurityPolicy` frame bounds | 17b |
| `tests/ec2_security_groups_test.cpp` | each VPC's default group, groups, rules and memberships with EC2's refusals and quotas, the policy version, every server's frame bounds checked before the commit, and a property test across leader changes | 17b |
| `include/kythira/ec2/ec2_vpc_service.hpp` | the VPC, subnet, route-table and network-interface operations: parameters and EC2's errors, what each is authorized on, catalog allocations, one network-group command each, describes with filters and paging, ClientToken retries, the default VPC made on first use (172.31.0.0/16, a /20 default subnet per zone) | 10 |
| `include/kythira/ec2/ec2_local_network.hpp` | the in-process `network_store` (catalog and network group behind a mutex, through their byte codecs) that `ec2_node` serves VPCs from until it hosts the groups | 10 |
| `tests/ec2_vpc_service_test.cpp` | the VPC operations through the front end | 10 |
| `include/kythira/ec2/ec2_network_store.hpp` | the `network_store` interface the VPC and security group services share, and their parameter and address helpers | 10 |
| `include/kythira/ec2/ec2_security_group_service.hpp` | the security group operations and `ModifyNetworkInterfaceAttribute`: `IpPermissions` parsed into rules, EC2's XML (permissions grouped by protocol and ports), filters and paging, the per-account quotas; the VPC service owns and registers it | 17b |
| `tests/ec2_security_group_service_test.cpp` | the security group operations through the front end | 17b |
| `include/kythira/ec2/ec2_edge_group.hpp` | the regional `edge` group's state machine: internet gateways (made detached, attached to one VPC, deleted only detached, the account's quota), Elastic IPs from the region's public pools and their associations, NAT gateways' state and addresses, and the edge-table sequence; the `edge_store` interface | 17a |
| `include/kythira/ec2/ec2_gateway_service.hpp` | the internet and egress-only gateway, Elastic IP and NAT gateway operations: attach commits in the edge group then the VPC, detach the other way; describes with filters and paging; the VPC service owns it when its store hosts the edge group | 17a |
| `tests/ec2_gateway_service_test.cpp` | the gateway, Elastic IP and NAT gateway operations through the front end, and the edge group's replay and snapshot | 17a |
| `include/kythira/ec2/ec2_network_publisher.hpp` | brings servers' outboxes in line with the network group: `CREATE_NETWORK` / `DELETE_NETWORK` as servers join and leave a VPC, each member's signed `VpcConfig` then `MapUpdate`, dropped frames for a VPC a server left, and every VTEP's `TunnelPeers` from the inventories' WireGuard keys; idempotent, so any pass can be re-run | 10 |
| `tests/ec2_network_publisher_test.cpp` | joins, leaves, VPC deletion, tunnel peers and lost answers | 10 |
| `include/kythira/ec2/ec2_key_pairs.hpp` | key pairs: CreateKeyPair (RSA 2048 in PKCS#1 PEM, ED25519 in OpenSSH's format, the private key answered once and never stored), ImportKeyPair (OpenSSH public lines), DeleteKeyPair, DescribeKeyPairs; EC2's fingerprints; the key-pair group's state machine (IDs from its own counter, one name per account, 5,000 per account) and its in-process store | 14 |
| `tests/ec2_key_pairs_test.cpp` | the key-pair operations through the front end and the group's snapshot | 14 |
| `include/kythira/ec2/ec2_account_settings.hpp` | the settings group (a string map per account) and the EBS encryption-by-default calls: always on, the default KMS key per account as an ARN, `alias/aws/ebs` when unset | 11 |
| `tests/ec2_account_settings_test.cpp` | the EBS default calls, KMS key forms, the group's snapshot | 11 |
| `include/kythira/ec2/ec2_client_token.hpp` | ClientToken idempotency over the catalog's token index, shared by every service whose creates take a token | 4, 10, 11 |
| `include/kythira/ec2/ec2_volumes.hpp` | the EBS volume operations (Create, Delete, Describe, DescribeVolumeStatus, Modify, DescribeVolumesModifications, EnableVolumeIO, the AutoEnableIO attribute): EBS's type bounds, gp2/gp3 to class `general` and io1/io2 to `provisioned`, states and status derived from the master's view, the volume-record group's state machine and its in-process store | 11 |
| `include/kythira/ec2/ec2_lineage_keys.hpp` | per-lineage KMS keys: the `kms_client` calls the controller makes, the lineage records (provisioning, ready, retiring, retired) kept in the volume-record group, provisioning with the tenant layer through a grant, the VolumeKey sealed to a helm by KMS, retirement with the shortest deletion window | 11 |
| `include/kythira/ec2/ec2_kms_client.hpp` | the lineage keys' `kms_client` over Kythira's KMS: lineage keys as EC2's own (KMS listener, EC2's credentials, a policy admitting only EC2), tenant-key grants as the calling principal (KMS forwarding path) naming EC2 as grantee, KMS errors mapped to the lineage keys' failures | 12a-3a |
| `tests/ec2_kms_client_test.cpp` | each call's identity and request, the recipient Decrypt's HPKE members, error mapping, repeated retire and delete | 12a-3a |
| `tests/ec2_volumes_test.cpp` | the volume operations over a fake master and a fake KMS, lineage keys and grants, the record group's codec and snapshot | 11 |
| `include/kythira/ec2/ec2_snapshots.hpp` | the EBS snapshot operations (CreateSnapshot, DeleteSnapshot, DescribeSnapshots, fast snapshot restores per snapshot and zone) over the volume backend, which cuts and stores them (khold only; hold refuses): records in the volume group, states and progress derived from the backend's view, records kept until the backend swept the data; CreateVolume `SnapshotId` restores into the snapshot's lineage (fast in an enabled zone), CopyVolumes clones a volume within its lineage | 12 |
| `tests/ec2_snapshots_test.cpp` | the snapshot operations, restores, fast snapshot restores and copies over a fake backend, deleted snapshots holding their lineage's key until swept, the records' codec, the router sending snapshots to khold | 12 |
| `include/kythira/ec2/ec2_images.hpp` | the AMI operations (RegisterImage, DescribeImages, DeregisterImage, Modify/Describe/ResetImageAttribute) in their own image group: a root is a completed snapshot of the caller's or an `ImageLocation` manifest in the operator's image store; launch permissions per account or public; a registered image holds its snapshots against DeleteSnapshot; deregistered records go an hour later | 12 |
| `tests/ec2_images_test.cpp` | registering from snapshots and manifests, the refusals, launch permissions in both request forms, attributes, filters and paging, images holding their snapshots, the image group's codec | 12 |
| `include/kythira/ec2/ec2_volume_backend.hpp` | the volume operations' backend over a volume group's master (`KYTHIRA_EC2_FLEET`); its test is a case of `ec2_volume_master_test` | 11 |
| `include/kythira/ec2/ec2_data_groups.hpp`, `ec2_forward.hpp`, `ec2_raft.hpp` | the data groups (`KYTHIRA_EC2_FLEET`): one Raft group per kind (catalog, account, network, server, volume; the kind in the top byte of the group id), the state machine holding that kind's parts with a versioned snapshot, the replicated stores the services run over, proposals forwarded to the leader with an HMAC (`EC2_FORWARD_SECRET`) and read-your-writes on the local replica | 12a |
| `tests/ec2_data_groups_test.cpp` | group ids, which parts a command reaches, the services over the groups, snapshots, the forward codec and signature; the volume kind's parts and record store, backend calls carried to the leader and back, the master following leadership | 12a |
| `include/kythira/ec2/ec2_volume_host.hpp` | the volume group's backends on its leader: antikythera's hold master (and khold's controller, when ec2_node composes one) rebuilt after a no-op barrier when the member starts leading, dropped when it stops, ticked, every call under one mutex; the backend the volume operations use on any member (here, or the leader's) | 12a-3b, 12a-3d |
| `include/kythira/ec2/ec2_volume_link.hpp` | the master's link side: configs and ops signed into the members' outboxes, volume keys sealed by KMS to the attaching helm, lease grants held for the primary's next report; the fleet node's backend that passes committed volume reports to the volume group's leader and puts its grants on the link uncommitted | 12a-3c |
| `tests/ec2_volume_link_test.cpp` | signed configs per member at one epoch, a grant only for the primary's status and only under the leader lease, committed volume reports passed on and grants sent once, AddStorageServer (hold and khold), malformed forwarded messages; khold layouts signed per epoch, khold's controller leading, ticked and fed reports beside the master | 12a-3c, 12a-3d |
| `include/kythira/ec2/ec2_volume_forward.hpp` | the `block_volume_backend` calls a member that does not lead the volume group sends to its leader (`/_kythira/ec2/v1/volume`, HMAC as proposals): their encoding, the leader's side and the follower's backend | 12a-3b |
| `include/kythira/ec2/ec2_fleet_layer.hpp` | the fleet layer over the data groups (`KYTHIRA_EC2_FLEET`): the server group (`server` kind) and the signing key table (a catalog part) as the link listener and workers reach them, the PKCS#11 Ed25519 signer (`CKM_EDDSA`; the key stays on the token), the admin calls (servers, signing keys), the leader's fleet pass (signing the outbox, answering role certificate requests) | 12a |
| `tests/ec2_fleet_layer_test.cpp` | the admin calls, key rotation checks, the fleet pass, and the PKCS#11 signer on a SoftHSM2 token where one is installed | 12a |
| `cmd/ec2_node/` | the daemon: the full front end on core's Beast server (settings from `EC2_*`, `ec2_node_options.hpp`); with `KYTHIRA_NODE_ID` set (and a `KYTHIRA_EC2_FLEET` build) it hosts the data groups on a multi-raft host (`ec2_module.hpp`) and every member serves the API, otherwise the same operations run over in-process stores; operations without a service answer `UnsupportedOperation`; `--self-test` checks the operation table; `ec2_khold.hpp` composes khold's controller beside the hold master (the module's one `module-adapter`, `boundary-allow.txt`) | 1, 4, 12a |
| `tests/ec2_module_test.cpp` | three in-process `ec2_node` members: writes on any member reach every member, leader loss, a full restart, page tokens across members, refused settings, the volume master on the volume group's leader and its hand-over | 12a |
| `include/kythira/ec2/ec2_volume_classes.hpp`, `include/kythira/ec2/ec2_volume_router.hpp` | each volume class's block backend (`EC2_VOLUME_BACKENDS`, `hold` by default), and the router that sends new volumes to their class's backend and every other call to the backend holding the volume; khold's backend is the khold module's, reached through core's `raft/block_volume_backend.hpp` | khold 21 |
| `tests/ec2_volume_router_test.cpp` | the setting, the router, and the volume group's record space per backend (hold's version 1 commands and snapshots still read) | khold 21 |

## Upgrading the authorization reference

Like the model, an upgrade is a reviewed change: replace
`tools/ec2-service-reference.json` with the current
`https://servicereference.us-east-1.amazonaws.com/v1/ec2/ec2.json` byte for
byte, rerun `tools/gen_ec2_actions.py tools/ec2-service-reference.json
include/kythira/ec2/ec2_actions.hpp`, and update the version, date and
SHA-256 above. The header's diff shows every action, resource type and
condition key that changed.

## Core pieces used

| From core | Used for |
|---|---|
| `kythira_core_headers` | the public headers; `aws_ec2_protocol.hpp` (the EC2 query codec, task 2) over `aws_query_protocol.hpp`; later SigV4, the authorizer and the multi-raft host |
| `aws_request_authorizer.hpp`, `sigv4_verifier.hpp`, `static_key_authorizer.hpp` | authentication and authorization in the front end (task 3) |
| `OpenSSL::Crypto`, `OpenSSL::SSL` | SigV4, request ids, the link's TLS, Ed25519 |
| `certificate_authority` (`raft/certificate_authority.hpp`) | the storage CA that signs storage-role certificates (task 5) |
| `antikythera::proto` (overlay port `vcpkg-overlays/antikythera-proto`) | `proto::ec2_id` for every rendered ID; the link framing, envelopes, reports and the frames the controller signs; helm's mailbox slot codec, compiled here as `kythira_ec2_ak_mailbox`; the hold volume master, compiled here as `kythira_ec2_ak_hold_master` |
| `cmake/kythira_test_helpers.cmake` | `kythira_scale_test_timeouts()` |

## Toolchains

The module builds wherever kythira does. antikythera's link codecs and
helm's mailbox codec need `std::expected` (GCC 13+, Clang 19+ over
libstdc++), so the parts that use them (the vectors test, and the signing,
fleet, volume-master and network-frame code of tasks 5, 6, 9 and 10) build
only where the top level sets `KYTHIRA_EC2_FLEET`; Clang 18 builds (the
clang legs and clang-tidy) leave them out with a status line.
`kythira_ec2_fleet` is the target those parts link. The g++-14 x64 and
g++-13 arm64 legs of ci.yml run them. The data groups and `ec2_node`'s
data layer are fleet parts too: a Clang 18 `ec2_node` always runs over
in-process stores, and refuses to start with `KYTHIRA_NODE_ID` set.

## Running the data layer

`ec2_node` hosts the data groups when `KYTHIRA_NODE_ID` is set. It takes
the node settings every Kythira daemon takes (`KYTHIRA_NODE_ID`,
`KYTHIRA_NODE_PEERS`, `KYTHIRA_NODE_RAFT_PORT`, `KYTHIRA_NODE_DATA_DIR`,
`KYTHIRA_NODE_TLS_*`, the Raft timeouts) and:

| Variable | Meaning |
|---|---|
| `EC2_FORWARD_SECRET` | at least 16 characters, the same on every member; signs proposals forwarded to a group's leader and derives the page-token key, so a page token from one member pages on another. Required with more than one voter. |
| `EC2_PEER_URLS` | `id=https://host:port,...`, where each member's API listens; default each peer's host on the port `EC2_LISTEN` names |
| `EC2_FORWARD_CA` | the CA a forward's server certificate is checked against; default the node CA |
| `EC2_PROPOSE_TIMEOUT_MS` | how long a write waits for its commit (default 5000, at least 100) |
| `EC2_LINK_PORT` | helm's management link (TLS 1.3, mutual), on `EC2_LISTEN`'s host; needs `EC2_LINK_CA` (the CA helm's link certificates chain to); serves `EC2_LINK_CERT` / `EC2_LINK_KEY` (default the node's) |
| `EC2_ADMIN_PORT` | the internal mutual-TLS listener for the admin calls (`POST /kythira-ec2/v1/admin`), answering only the URI SANs in `EC2_ADMIN_CLIENTS` whose certificates chain to `EC2_ADMIN_CA` (default the node CA) |
| `EC2_HELM_CLIENTS` | the URI SANs (comma-separated) that may call metal's helm relay (`POST /kythira-ec2/v1/helm`) on the admin listener; their certificates chain to `EC2_ADMIN_CA` too. Separate from `EC2_ADMIN_CLIENTS`: each list opens its own path only |
| `EC2_SIGNER_PKCS11_URI` | the token holding the controller's Ed25519 keys, e.g. `pkcs11:token=ec2?module-path=/usr/lib/softhsm/libsofthsm2.so&pin-source=/run/ec2-pin`; a key's `Ref` is its label. Without it nothing is signed |
| `EC2_STORAGE_CA_CERT`, `EC2_STORAGE_CA_KEY` | the storage CA that answers storage roles' certificate requests; without it none are answered |
| `EC2_FLEET_INTERVAL_MS` | how often the server group's leader signs and answers (default 500) |
| `EC2_PROFILE` | the cluster's EC2 profile switches, `switch = value` split by `;` (`ec2_profile.hpp`). The data layer takes `accept-direct-drives` and `accept-host-storage-vm` (default `off`) as the starting storage policy: whether it admits antikythera hosts that give tenant VMs whole drives, or run storage in a host VM. After that the admin call `SetStoragePolicy` changes them, audited (`DescribeStoragePolicy`). A build without `CONFIG_ANTIKYTHERA_DIRECT_DRIVES` / `CONFIG_ANTIKYTHERA_HOST_STORAGE_VM` refuses `on` |

Every member serves the whole API. Writes go to the group's leader
(forwarded when this member does not lead) and answer once this member's
replica has applied them; describes read the local replica, so another
member may lag a moment, as EC2's own reads do. `/health` is unhealthy
while a group has no leader this member knows; `/metrics` shows each
group's leader, applied index and forwards.

To bring a server under the controller: generate an Ed25519 key on the
token, `AddSigningKey` with its public key and label, `UseSigningKey`
(refused unless this member's signer can sign with it), then
`RegisterServer` for each server (metal does this for the hosts it
enrolls). helm then links to any member's `EC2_LINK_PORT`; the server
group's leader signs every command recorded for it, and the link sends
them in order.

## What a split into its own repository would still need

Nothing beyond the other modules' list (services/README.md): the module
includes only core public headers, and the boundary list names only the
daemon's composition root (`cmd/ec2_node/ec2_module.hpp`).

## Tests

Every module test carries the labels `ec2` and `ec2-module`:

```
ctest --test-dir build -L '^ec2$' --output-on-failure
```
