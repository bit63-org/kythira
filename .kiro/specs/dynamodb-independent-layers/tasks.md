# Implementation Plan

Each task is one PR unless noted. Co-located behaviour must be unchanged
after every task. The shared core pieces (layer identity, route cache,
`segment_store` and the volume service, the layer membership group) are
built by `.kiro/specs/kinesis-independent-layers/` tasks 1, 3, 5, 9 and
11; a task here that needs one first builds it to that spec's design.

- [x] 1. `KYTHIRA_DYNAMODB_ROLES` and role validation
  - Config, `kythira_node` aliases, start-time validation, no engine or
    Raft log without `data`, roles in health and metrics
  - _Requirements: 1.1, 2.1-2.4_
  - Built with the role set from the Kinesis spec's task 3
    (`include/raft/layer_roles.hpp`). Until the remote backend (task 4),
    the handoff (task 5) and remote volumes (task 6) exist, the node
    serves all four roles or `data,segments` and refuses every other set
    at start, naming the missing part; each of those tasks lifts its
    refusal. A `data,segments` voter keeps the gateway's listener for
    forwarded ops and answers clients 404.

- [x] 2. Leader-side workers in the data role
  - Move the TTL sweeper out of the gateway composition; place catalog
    jobs, propagator, publisher, replicator, PITR, backups and exports in
    the data role; tests that a front-end-only node starts none
  - _Requirements: 6.1-6.4_
  - Built as `data_workers.hpp`: the gateway's one-second worker loop
    (TTL sweeper, backups, PITR, exports and imports, bulk puts, vector
    indexes, strong tables, the replicator and the Kinesis publisher),
    built only when the node has the data role. The GSI propagator and
    the catalog jobs were already `raft_backend`'s own. The gateway
    still constructs `data_workers` because the vector worker shares the
    vector API's registry and the strong-table worker waits for the
    gateway's settled table names; a node without a front end (a data
    node) still has the gateway object for its forward listener.

- [x] 3. Op additions, epochs and `remote_backend`
  - Ops for `change_shards`, `read_changes` and `read_stamped_range`;
    route epoch on every op; `remote_backend` and `hybrid_backend` over
    the route cache
  - Handler tests over both backends against an in-process data cluster
  - _Requirements: 3.1-3.6, 7.3, 12.1_
  - Built as `op_wire.hpp` (the op protocol, moved out of
    `raft_backend.hpp`, plus the `routes` and `routed` ops and the
    `stale_epoch` and `unknown_group` answers), `op_client.hpp` (the
    client half of `raft_backend` as a CRTP base, so the three backends
    share one encoding of every call) and `remote_backend.hpp`
    (`remote_backend` and `hybrid_backend`). The three ops named above
    already existed as forwarded ops; what was missing was a way to run
    them on a node with no replica. A data node checks a routed op's
    epoch with the core `check_route` and answers a stale one with the
    current route. Tests in `dynamodb_raft_backend_test.cpp`: the
    handler stack over a `remote_backend` through a split, a
    cross-group transaction and a leader loss; an old-layout routed op;
    a `hybrid_backend` on a follower.

- [x] 4. Front end without the data role
  - Wire `remote_backend` when the node lacks `data`; capacity share over
    live front ends; `DescribeEndpoints` names the gateway layer
  - _Requirements: 4.3, 5.1-5.4_
  - Built as `front_end_node` (`run_cluster.hpp`) and the module's
    `front_end_serving`: `KYTHIRA_DYNAMODB_ROLES=gateway,front_end` with
    `KYTHIRA_DYNAMODB_DATA_NODES` (seed gateways), the forward secret and
    no `PEERS`. Ops go over the existing authenticated forward channel
    (`forward_client::send_to`); data nodes answer routes naming each
    voter's gateway. The live front-end count is configuration for now
    (`KYTHIRA_DYNAMODB_FRONT_ENDS`, also on voters, replacing one over
    the voters when set); following the layer membership group within a
    refresh interval comes with the membership group (Kinesis
    independent-layers task 11). `DescribeEndpoints` already answered
    the node's own advertised endpoint, which is the gateway's; the
    cluster test checks it on a front-end-only node.

- [x] 5. Gateway apart from the front end
  - The authenticated-call handoff (shared with Kinesis), drain, role
    checks on internal routes, forward secret only from data nodes
  - _Requirements: 4.1, 4.2, 4.4, 8.1-8.3_
  - Built: `front_end` splits into `authenticate` (framing faults, SigV4,
    and with `check_body` the body's framing and limits) and `execute`
    (authorization and the handler); `handle` is both, so a co-located
    node is unchanged. The insights report and replication paths split
    the same way.
  - The handoff (`front_end_handoff.hpp`) follows Kinesis's: the same
    route layout (`POST /_kythira/dynamodb/fe/v1/call` on every node with
    `front_end`), the same admission (a layer identity with `gateway`
    when a route guard is set, else the forward secret over path and
    body) and the same "not executed" rule (retry on the next front end
    only when the call was never written or the front end answered 503
    `x-kythira-not-executed`; a written call without an answer is
    InternalServerError). What is shared is that contract, not code:
    DynamoDB's internal routes all use the item codec's varints, so the
    call does too, and DynamoDB has no event streams, so there is one
    route. The call carries the request as it arrived, the principal and
    the request id; the front end re-frames the body. `forward_client`
    gained `post`, which says whether the request was written.
  - Roles: the client roles combine freely. `gateway` alone is a
    `gateway_relay` (no backend, nothing on disk) that needs
    `KYTHIRA_DYNAMODB_FRONT_END_NODES` and the forward secret;
    `front_end` without `gateway` serves only handoffs;
    `gateway,data,segments` hands its calls to front ends elsewhere.
    `DescribeEndpoints` is answered by the gateway with its own endpoint.
  - Drain: `POST /_kythira/dynamodb/v1/drain` (signed with the forward
    secret over the path) or shutdown: `GET /` answers 503, the listener
    stops accepting, answers close their connections, handoffs answer
    not executed, and requests in flight get
    `KYTHIRA_DYNAMODB_DRAIN_TIMEOUT_MS` (10 s).
  - Internal routes: `route_guard_options_for` gives the forward channel
    to `data` and `front_end` and the handoff to `gateway`; the core guard
    counts the forward secret as `data` alone (8.2). The strong host's
    path keeps the strong secret (8.3). The daemons load no layer
    identities yet (Kinesis independent-layers task 3), so the guard is
    set by tests and the forward secret admits callers as before.
  - Tests: `dynamodb_gateway_test` (wire round trip and every truncation;
    a gateway alone in front of a front end; authorization in the front
    end; framing, SigV4 and `DescribeEndpoints` at the gateway; handoff
    admission; failover and no retry of an unanswered call; drain; layer
    identities on both internal routes; configuration);
    `dynamodb_gateway_cluster_test`: a gateway alone in front of a front
    end alone and a voter, a client moving from a voter's gateway onto it
    and back with every acknowledged write present, and the gateway
    failing over to the voter when the front end alone stops (the
    gateway role's migration paths, ahead of task 8).

- [x] 6. Change log on remote volumes
  - `change_log` on `segment_store*`; DynamoDB volume assignment in its
    catalog; records sealed before append for encrypted tables
  - _Requirements: 7.1, 7.2, 9.1-9.3_
  - Status: built.
    - Roles: `data` without `segments` keeps its change log in one volume
      on a segment node in `KYTHIRA_DYNAMODB_SEGMENT_NODES`
      (`id=host:port[@group],...`, the Kinesis format); `segments` alone
      is a segment node, listed there under its `KYTHIRA_DYNAMODB_NODE_ID`,
      holding the volumes placed on it under `KYTHIRA_DYNAMODB_DATA_DIR`
      and serving them on `POST /_kythira/dynamodb/v1/volume`, signed with
      the forward secret over path and body (`segment_node.hpp`, core's
      `segment_volume_service` and `remote_segment_store`). Volume ids are
      `dynamodb-<node id>`, so a segment node can be the same machine as
      Kinesis's (7.2). The settings check refuses too few segment nodes for
      the founding voters to have one each.
    - Placement: a founding voter's first volume is the settings'
      placement (`initial_volume_assignments`, the same on every node); a
      joining node's goes on a segment node the founders do not use, if
      there is one. The catalog keeps each replica's record (`assign_volume`,
      catalog command format 17, `\0...volume/<node id>`), changed only by
      an epoch compare-and-set. Each data node publishes the volume it
      opened; the catalog leader runs core's `volume_replacer`
      (`segment_volume_keeper.hpp`, lifted out of Kinesis's keeper, which
      now uses it) and moves the volumes of a segment node silent for
      `KYTHIRA_DYNAMODB_VOLUME_REPLACE_AFTER_MS` (60 s) to one that answers
      at the next epoch, fencing the old writer.
    - Loss: a replica whose volume does not answer stops applying (the
      store throws; the halted group retries), hands each group it leads to
      another voter, and answers `GET /` (and kythira_node's health) 503
      with the reason. One whose record moved saves it in
      `dynamodb-volume.json` and says so until it restarts into the new
      volume. There the group's state names records of the open stream the
      empty volume lacks, so before its next append, split or Streams read
      it fetches that segment from a peer (`segment_info` op, then the
      existing `segment` fetch by digest) and truncates what it has not
      applied; sealed segments come back lazily as before.
    - Sealing (9.2): records of an encrypted table are sealed in the state
      machine before `segment_store::append`, whatever the store, so a
      segment node holds only ciphertext
      (`dynamodb_table_keys_test`'s `change_records_of_an_encrypted_table_
      are_sealed`). Streams reads go through `read_changes` at the leader
      (7.3), unchanged.
    - Tests: `dynamodb_segment_layer_test` (three data nodes on four
      segment nodes in process: placement, the catalog records, every
      acknowledged write read back through Streams, and a lost segment node
      replaced by the spare while writes go on); `dynamodb_change_log_test`
      (a replaced volume fetches the open stream from a peer before it
      appends, and refuses a write it cannot fill rather than leave a
      hole); `dynamodb_catalog_test` (the compare-and-set);
      `dynamodb_gateway_test` (the settings, and health with a reason);
      `kinesis_volume_keeper_test` unchanged over the shared replacer.

- [x] 7. Migration operations
  - `evacuate` for the data role with per-voter range handling; in-place
    store move for the change log; refuse to start without `data` while
    holding replicas
  - _Requirements: 11.1, 11.2_
  - Status: built.
    - The in-place store move: a data node's change log sits behind
      core's `movable_segment_store` (Kinesis task 13), so `store-move`
      (`{"to":"local"}` or `{"to":"volume","segment_node":"<id>"}`, an
      optional `"max_fence_bytes"`) copies it outside a fence, pauses
      the replica's apply for the tail, and switches it without
      replacing the replica. The new record (`@local`, or the volume at
      the next epoch) is saved in `dynamodb-volume.json` under the fence
      and committed through the catalog's `assign_volume`; a saved record
      decides where the change log opens on a restart, ahead of the
      `segments` role. `store-move/status` answers the last move's
      report (rounds, fence bytes, pause). The request body moved from
      `kinesis_migration.hpp` to core (`raft/replica_migration_wire.hpp`).
      The strong host's change log stays local.
    - Evacuation runs core's `replica_evacuator` (Kinesis task 13) on each
      data node over the groups it leads (`migration_admin.hpp` in the
      daemon). The calls are `POST /_kythira/dynamodb/v1/admin/<op>`,
      signed with the forward secret over path and body like the drain
      route: `evacuate` (fanned out to every data node), `evacuate/status`
      (merged across them, or `{"scope":"node"}`), `evacuate/cancel`,
      `release` and `descriptor`. Every call is a POST because the forward
      channel's MAC covers a body. The bodies and the view merge moved from
      `kinesis_migration.hpp` to core (`raft/replica_migration_wire.hpp`),
      which Kinesis now uses through using-declarations, unchanged.
    - `KYTHIRA_DYNAMODB_VOTERS` names the founding voters (unset, every
      peer, so a co-located cluster is unchanged). A data node left out
      joins: it creates no group, learns each descriptor from its peers'
      `descriptor` call when a leader first reaches it (lazy replica
      creation), and while it holds no replica sends an op no node named a
      leader for to a peer (`raft_backend::set_fallback_peers`). An
      evacuation's targets carry their Raft URL and gateway, which every
      data node adds to its transport and forward channel and keeps in
      `dynamodb-peers.json`.
    - Per-voter ranges (11.2): a founding voter's range is its position
      among the sorted founding voters, as before. A joining node claims
      one through the catalog (`claim_id_range`, catalog command format
      16): the lowest unclaimed range at or above the founders' count,
      the same range again for a node that claims twice, never released.
      Until the claim is answered it hands out no ids, so its splits wait.
      It keeps the range in `id-range` for restarts. An evacuated node's
      range therefore stays reserved for good, which covers "release only
      after its replicas have moved" with nothing to release.
    - A node without `data` refuses to start while its data directory
      holds replicas (`raft/<group>` or `layout.json`), naming the calls
      to make, unless `release` (which needs a finished evacuation of this
      node on every data node) or `KYTHIRA_DYNAMODB_DISCARD_REPLICAS=1`
      let it; it then deletes them, keeps `group-ids` and `id-range`, and
      records that it left its groups, so it joins when it is a data node
      again instead of founding them empty.
    - Tests: `dynamodb_migration_test` (the refusal, a joining node's
      range, the merged views, and four nodes in process evacuating a
      founding voter to a joining node under writes, the voter leaving and
      coming back as a joining node, and the replicas moving back, no
      acknowledged write lost); `dynamodb_catalog_test` (range claims);
      `dynamodb_gateway_test` (the admin route's signature, the settings);
      `dynamodb_segment_layer_test` (a data node's change log moved off
      its volume to its own directory and onto the spare segment node,
      under writes, each move a new epoch, every acknowledged write still
      in the stream, the node healthy throughout).

- [x] 8. Migration path tests
  - One in-process test per path, each in both directions, under a
    conditional-write, transaction and Streams workload: gateway role,
    front-end role, data role (with per-voter ranges), change log by
    replica replacement, change log by in-place store move, and the whole
    co-located to four-way path and back with a stop and reversal midway
  - Each checks no lost acknowledged write, transaction and condition
    guarantees, every stream record in order per shard, GSI convergence
  - docker-chaos scenario of the full path both ways, killing one node per
    layer, on Docker and rootless Podman
  - Status: built.
    - The six in-process paths are
      `services/dynamodb/tests/dynamodb_migration_paths_test.cpp`.
    - The container scenario is `services/dynamodb/tools/migration/`
      (`run_migration.sh OUT_DIR`, compose.yml, migration_driver.py), run
      by the module's CI job under Docker and rootless Podman: every layer
      apart and back, the front end folded back half way and split off
      again, and one gateway, front end, segment node and voter SIGKILLed
      while the workload must keep acknowledging writes.
    - The tests found six bugs, fixed with them: a format-1 snapshot
      refused as stale was resent forever; routes replies did not name a
      joining leader's address; a store move's target volume was never
      watched, so a leader whose moved change log lost its segment node
      kept leading groups it could not apply; the forward client's
      blocking calls ignored their deadline, so a data node whose segment
      node was SIGKILLed hung in apply for the kernel's SYN retries; and
      a forwarded write whose answer was lost was retried, so it could
      apply twice; and an evacuation was fanned out once, so a peer
      that missed it (a recreated one, under rootless Podman) kept its
      earlier job, whose finished steps the merged status counted as
      this job's.
  - _Requirements: 11.3, 11.4, 12.3, 12.5_

- [x] 9. Compose layout, Kinesis interaction and measurement
  - Four-service compose file wired by name; SDK, KCL 3.x and lock-client
    suites; Kinesis destination with and without co-located Kinesis
    gateway roles; measurement row against today's
  - Status: built.
    - The evidence compose file's `split` profile
      (services/dynamodb/tools/evidence/compose.yml): a gateway (ddb-gw),
      a front end without data (ddb-fe), three data-only voters and
      three segment nodes, wired by service name.
      `KYTHIRA_DYNAMODB_LAYOUT=split clients_on_kythira.sh compose`
      waits until a signed call crosses every layer, then runs the
      clients through ddb-gw; the module's CI job runs boto3,
      aws-sdk-java-v2, the lock client and KCL 3.x (lease table, its
      GSI and the worker-metrics entries, Requirement 10.2) on it under
      Docker and rootless Podman.
    - Kinesis destinations (Requirement 10.1): `publishes_put_records`
      (Kinesis's config.cpp) says only a node with Kinesis's gateway and
      front-end roles publishes `kinesis.put_records`, and
      `choose_kinesis_route` (kinesis_destination.hpp) sends a node's
      destinations to it when its registry has it and no endpoint is set,
      to the network otherwise. kinesis_node_config_test covers every role
      set, dynamodb_kinesis_destination_test the routes and a layout
      change that moves a publisher to the other path mid-stream with
      every record delivered once in order.
    - Measurement: `migration_driver.py measure` and
      `tools/migration/measure_layers.sh` put the same load on five
      layouts; the numbers are in doc/dynamodb.md ("What each layer
      apart costs"). On one host every layout is within about ten
      percent of co-located; each hop shows mostly in p99.
  - _Requirements: 10.1, 10.2, 12.2, 12.4_

- [x] 10. Interoperability with real AWS
  - CI (no spend): recorded AWS DynamoDB fixtures replayed against the
    four-way split layout
  - Real-cloud bundle (dispatch-only, repo-variable switch): Kinesis
    destination to real AWS Kinesis from the split layout; `aws` KMS
    provider for table keys; KCL 3.x reading real AWS Kinesis with leases
    on the split layout; SDK and lock-client suites against real AWS
    DynamoDB and the split layout, results compared
  - Each run needs Clark's go, reports cost, deletes what it made
  - Status: CI half built. tools/ops-corpus/replay.py replays the
    operations corpus (tests/data/ops_corpus.jsonl, recorded against
    DynamoDB Local; there is no real-AWS recording of item operations to
    replay without spend) over SigV4 against a running cluster, with
    dynamodb_ops_corpus_test's comparisons plus waits for table and index
    states and retries for GSI reads. `clients_on_kythira.sh ...
    ops-corpus` runs it, and the module's CI job runs it on the split
    layout under Docker and rootless Podman: 12 scenarios, 359 steps, no
    mismatch, locally on one node and on the split layout.
  - Real-cloud bundle run and passed December 4, 2026 (Clark's go
    November 29; run 47285685039, the 16th attempt; every resource
    deleted; about $0.02, $0.015 of it the destination's Kinesis
    stream). aws-cli, boto3, aws-sdk-java-v2 and the lock client saw
    the same outcomes on real DynamoDB and on the split layout (14, 20,
    11 and 6). KCL 3.x read a real Kinesis stream with its leases on
    the split cluster. The Kinesis destination streamed 227 records
    from a split-cluster table to real Kinesis, with no duplicates and
    none after disable. Table keys came from a real AWS KMS key. Earlier
    attempts found and fixed: AWS applying tags asynchronously (tag,
    untag and delete refused while they settle), a table streaming
    only to a stream in its own account (the evidence keys now name the
    caller's account), and a write whose leader still lacked its new
    table's key being answered 500 although it then landed
    (`kythira::apply_deferred`).
  - The bundle (each run needs Clark's go):
    tools/evidence/layers_on_aws.sh, the dispatch-only `layers-on-aws`
    job in dynamodb-module.yml (repository variable
    REAL_CLOUD_TESTS_AWS_DYNAMODB_LAYERS_ENABLED), and the CI role's
    `dynamodb-layers` policy bundle. The recording stub can pass calls
    to real AWS, signed again (`--dynamodb-upstream aws:REGION`,
    `--kinesis-upstream aws:REGION`). The same clients run against real
    DynamoDB and against the split layout, and compare_runs.py fails on
    any outcome one side saw and the other did not. On the split layout,
    KCL 3.x reads a real Kinesis stream with its leases on Kythira,
    kinesis_destination_aws.py streams a split-cluster table to real
    Kinesis, and table keys come from an AWS KMS key. Each run deletes
    its streams and tables and prints a cost note.
  - _Requirements: 12.6_

- [x] 11. Documentation
  - Layers, roles, which layer holds which secret, sizing, runbook
  - Status: built. services/dynamodb/doc/independent-layers.md: the four
    layers, the role sets and what each kind of node needs, a table of
    which layer holds which secret (table keys and every cloud
    credential on data nodes only, ciphertext on segment nodes), sizing
    per layer with the measured cost of each hop, and the migration
    runbook for each layer both ways with the admin calls and what to do
    when a step fails. doc/dynamodb.md points to it and lists
    SEGMENT_NODES and VOLUME_REPLACE_AFTER_MS. It records one gap found
    while writing it: every node needs the access keys at start,
    although only gateways check signatures.
  - _Requirements: 13.1_
