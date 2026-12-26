# Implementation Plan

Depends on IAM (SigV4, authorizer), service colocation, the shared
`kms_key_provider`, the core record segment store, `.kiro/specs/
sqs-compatible-queues/` (tasks 1-4 for SQS delivery) and the shared core
pieces of `.kiro/specs/kinesis-independent-layers/` (a task that needs one
first builds it to that design). Each task is one PR unless noted.

- [x] 1. Module skeleton and evidence
  - `SNS` Kconfig option, `services/sns/`, module number 10, boundary
    list, `sns-module.yml`; pinned model and coverage test; recorded wire
    evidence from the CLI and SDKs; recorded SNS HTTP deliveries
  - _Requirements: 1.1-1.3, 2.1_
  - Part done (November 18, 2026): the module skeleton (`SNS`, CMake,
    empty boundary allow list, `sns_node` placeholder with `--self-test`),
    `module_numbers::sns = 10` in core, `ci_full` and its verbatim copies
    turning it on, `configs/ci_no_sns_defconfig` and `sns-module.yml`
    (boundary, module-on tests, module-off assertion), the pinned model
    (botocore 1.43.126, 42 operations, 34 error shapes), the generated
    operation table (with each error's query code and HTTP status) and its
    `--check` test, and the coverage test: 21 operations planned in task 4,
    21 SMS and mobile push operations listed as out of scope, all answered
    with `InvalidAction` until implemented.
  - Part done (November 18, 2026): the recording stub
    (`tests/evidence/recorder.py`) and checked-in wire evidence from the
    AWS CLI v2, boto3 and the Java, JS and Go SDKs running one 21-request
    scenario; `sns_wire_evidence` decodes every recording as the query
    codec must and requires all five to agree.
  - Done (November 18, 2026): real SNS HTTP deliveries,
    `tests/evidence/deliveries/` (one run on Clark's machine, under
    $0.01, nothing left behind). 14 deliveries: confirmations and
    notifications for wrapped and raw subscriptions, SignatureVersion 1 and
    2, subject, String/Number/Binary attributes, `MessageStructure` json
    and `PublishBatch`. `sns_real_deliveries` checks headers against bodies
    and verifies all 9 signatures by the documented strings. Finding: SNS
    sent no `UnsubscribeConfirmation` within a minute of the topic owner's
    `Unsubscribe` on either of two runs, although the documentation lists
    one; task 6 follows the recording.

- [x] 2. Topic state machine and publish log
  - Topics, subscriptions, FIFO dedup, publish into the record segment
    store, delivery partitions, leases with fencing, cursors and retry
    state; property tests
  - _Requirements: 4.3, 5.1, 5.3_
  - Done (November 18, 2026): `sns_topic_state_machine.hpp` and
    `sns_codec.hpp`. Topic ids come from a counter and are never reused;
    `CreateTopic` and `Subscribe` are idempotent on identical attributes;
    a publish (up to ten entries) appends to `t/<topic id>/<partition>`
    and barriers before `apply()` returns; FIFO dedup records (five
    minutes of leader time) are in the state and its snapshots; a
    delivery partition is (topic, log partition, subscription bucket)
    under a lease whose token fences cursor and retry commits. The
    snapshot carries segment descriptors, never message bytes, and a
    restore truncates a tail past it and fetches the active segment it
    lacks. `sns_topic_state_machine_test` runs random command mixes
    through two replicas, and through a replica restored midway, and
    requires identical results, state and logs. Splitting a topic's
    state across groups (task 9) is not done yet.

- [x] 3. Gateway, protocol and authorization
  - Query codec, SigV4, `sns` action table, topic policies, static keys,
    compatibility profile
  - _Requirements: 2.2, 2.3, 3.1, 3.2_
  - Done: `sns_front_end.hpp` takes a transport-free request through
    framing (form POST or GET), SigV4 (`sns`, query-protocol errors),
    the form (MissingAction, InvalidAction for an unknown version,
    operation or one with no handler), admission, the topic the request
    names (`TopicArn`, `ResourceArn`, the topic in `SubscriptionArn`, or
    CreateTopic's `Name`), and authorization of the operation's `sns:`
    action with the topic policy and tags, `aws:SourceOwner`,
    Subscribe's `sns:Protocol` and `sns:Endpoint`, and the extra
    actions CreateTopic needs for tags and a data protection policy.
    `sns_actions.hpp` is generated from AWS's pinned service reference
    (with the static-key roles), `sns_query.hpp` reads attribute maps,
    message attributes, tags and batches by name in any order,
    `sns_topic_policy.hpp` has the default topic policy, AddPermission
    and RemovePermission, and `sns_compat_profile.hpp` the five
    `kythira:compat:*` switches and SNS's documented limits by region.
    Static keys are core's `static_keys_file.hpp` with
    `sns_static_roles()`. The daemon mounts the front end on the Beast
    host with task 4's handlers; the rate limiter that uses the profile's
    rates plugs into the admission hook there too.

- [x] 4. Topic, subscription and publish API
  - Operations, confirmation tokens, attributes, message structure,
    `PublishBatch`
  - _Requirements: 4.1, 4.2, 5.1-5.4_
  - Part done (November 19, 2026): `sns_service.hpp` with the 12 topic
    operations (CreateTopic, DeleteTopic, Get/SetTopicAttributes,
    ListTopics, Tag/Untag/ListTagsForResource, Add/RemovePermission,
    Get/PutDataProtectionPolicy) over a `topic_store` (a local one over a
    single state machine; routing topics to groups is task 9), and
    `sns_service_test` through the front end.
  - Part done (November 19, 2026): the 7 subscription operations.
    HTTP/HTTPS, email and cross-account SQS subscriptions wait for a
    256-hex-character token valid three days; same-account SQS, Lambda
    and Firehose do not (Requirement 4.2). Sending the confirmation
    message is delivery's (task 6). Subscription ARNs end in the topic and
    subscription ids in UUID form, so they are never reused.
  - Done (November 19, 2026): Publish and PublishBatch. A message id is
    answered after the publish command commits (Requirement 5.1) and
    never waits for delivery (5.4); subject, `MessageStructure` json and
    message attributes are checked as SNS does and kept in the record
    (`sns_message.hpp`, 5.2); FIFO topics need a group id, deduplicate on
    an explicit id or the body's SHA-256 for five minutes, and hash groups
    to log partitions (5.3). PublishBatch reports each entry. The daemon
    serving these handlers comes with the gateway work of task 6 or 9.

- [x] 5. Filter policies
  - _Requirements: 6.2_
  - Done (November 19, 2026): `sns_filter_policy.hpp` parses a policy for
    its scope and matches message attributes or a JSON body: exact
    strings, numbers, booleans and null, `prefix`, `suffix`,
    `equals-ignore-case`, `wildcard`, `anything-but` (values, prefix,
    suffix), `numeric`, `exists`, `cidr` (IPv4 and IPv6) and `$or` at
    any level, with arrays matching on any element and SNS's typing of
    attribute data types (Binary ignored). Limits: 5 keys on any path,
    150 combinations, 256 KiB, and 200 filtered subscriptions per topic
    (`FilterPolicyLimitExceeded`). Subscribe and SetSubscriptionAttributes
    check the policy in its scope, so changing the scope cannot strand a
    nested policy. Error wording beyond the known SNS strings, and which
    body a `MessageStructure=json` message is filtered on, wait on task
    12's recordings. Delivery (task 6) calls `filter_policy::matches`.

- [x] 6. Delivery workers and targets
  - Leased workers; Kythira SQS, real SQS, HTTP/HTTPS with retry policies,
    SMTP; raw delivery; dead-letter queues; FIFO ordering per group and
    subscription
  - _Requirements: 6.1, 6.3-6.7_
  - Part done (November 19, 2026): `sns_delivery_format.hpp` writes the
    Notification and SubscriptionConfirmation documents, checked byte for
    byte against every recorded wrapped delivery (signature fields passed
    in; task 7 computes them), the HTTP headers including raw delivery,
    the body each protocol takes from `MessageStructure=json`, and the
    confirm and unsubscribe links. `sns_delivery_policy.hpp` has SNS's
    four retry phases, the four backoff curves (approximated: SNS does
    not publish formulas), the fixed policies for SQS/Lambda/Firehose
    (100,015 retries, about 23 days) and SMTP (50), and the topic and
    subscription DeliveryPolicy grammar with override rules.
  - Part done (November 28, 2026): `sns_delivery.hpp` is the leased
    worker loop. A `delivery_worker` acquires and renews delivery
    partition leases, tries due retries, reads new records from the
    lowest cursor, filters, delivers, and commits cursors and retry state
    together under its lease token, so delivery is at least once and a
    stale worker stops at its next commit. Failures follow the effective
    delivery policy; exhausted or refused messages go to the
    `RedrivePolicy` dead-letter queue with `ErrorCode` and `ErrorMessage`
    attributes (layout to confirm against task 12's recordings), or are
    dropped without one. FIFO parks a message behind an earlier one of its
    group in the subscription's retry state, so one group waits without
    holding back the rest. Pending subscriptions skip to the end of the
    log; `maxReceivesPerSecond` is a token bucket per subscription;
    `release_all` is the drain. `sns_targets.hpp` holds the requests (SQS,
    HTTP, email) and `delivery_targets`, which routes SQS by account to
    Kythira SQS or real SQS and answers refused when a target is not
    configured (email off without a relay); `http_status_result` treats
    429 and 5xx as retryable and other non-2xx as refused (to confirm in
    task 12). Subscribe calls `service_config::_on_confirmation_needed`,
    and `send_confirmation` sends the `SubscriptionConfirmation`.
    `sns_delivery_test` covers it end to end.
  - Done (November 28, 2026): `sns_transports.hpp` has the clients behind
    the targets: `http_transport` (one POST, SNS's 15 second timeout,
    HTTPS checked against the system store), `sqs_api_transport`
    (SigV4-signed `SendMessage` over SQS's JSON protocol, to real Amazon
    SQS or to a Kythira SQS endpoint, errors mapped by type) and
    `smtp_transport` (plain, STARTTLS or implicit TLS, `AUTH PLAIN`,
    dot-stuffing; 5xx refused, 4xx retried). `network_targets` binds them
    from configuration. `sns_transports_test` runs each against a loopback
    server. The daemon binds these, and Kythira SQS in-process, when it
    gains its roles (task 9).

- [x] 7. Message signatures
  - v1 and v2, certificate serving, configurable host, rotation
  - _Requirements: 7.1-7.3_
  - Done (November 28, 2026): `sns_signing.hpp` builds SNS's strings to
    sign (every signed delivery recorded from real SNS verifies over them
    in `sns_signing_test`), signs SHA1withRSA or SHA256withRSA by the
    topic's `SignatureVersion`, and generates RSA 2048 keys with
    self-signed certificates. `signing_keyring` signs with its newest key
    and serves a replaced key's certificate for an overlap (24 days by
    default, past the 23-day managed retry schedule), at a configurable
    base URL. `certificate_route` serves the certificates through the
    front end's new public route for unsigned GETs, and `use_keyring`
    makes delivery workers sign. `doc/signatures.md` documents the rule and
    how to point validators at a Kythira host. Sealing the key at
    bootstrap and sharing it between nodes came with the daemon's roles
    (task 9), as did the unsigned `ConfirmSubscription` GET a
    `SubscribeURL` makes.

- [x] 8. Archive, replay and encryption
  - FIFO archive retention and tiering, replay policies; SSE sealing in
    the front end, opening in delivery
  - _Requirements: 8.1, 8.2, 9.1, 9.2_
  - Part done (November 29, 2026): SSE. `sns_sse.hpp` seals a message
    of a topic with `KmsMasterKeyId` in the front end, under a data key
    from the shared `kms_key_provider` that is reused for five minutes per
    (topic, key). The encryption context is `aws:sns:topicArn`, and the
    additional data binds the key id, the topic ARN and the message id.
    The log, snapshots and data nodes hold only ciphertext. Delivery
    workers open it (`use_sse`) before filtering. A key that cannot be had
    now stops the pass at that message and it is retried, as is a sealed
    message on a worker without SSE; a payload that will never open is
    dropped. Publishing to such a topic without a provider answers
    KMSNotFound, and provider failures answer SNS's `KMS*` errors.
    Delivery to encrypted SQS queues needs nothing more (the queue seals
    under its own key).
  - Part done (November 29, 2026): archive and replay. `sns_archive.hpp`
    checks `ArchivePolicy` (`MessageRetentionPeriod` 1 to 365 days, FIFO
    only) and `ReplayPolicy` (`PointType` `Timestamp`, `StartingPoint`,
    optional `EndingPoint`, FIFO only). The state machine gained
    `trim_log_command`, which drops sealed segments every subscription has
    passed (cursor and waiting retries) and, under an archive policy, that
    are also older than the retention, and `start_replay_command` /
    `finish_replay_command`, which move a subscription's cursor back to the
    replay's start under the partition's lease and, once it reaches the
    end, forward to where it stood, so nothing between is sent twice.
    Replays are in snapshots (version 2, which still reads version 1).
    The holder of a log partition's bucket 0 trims it every minute; a
    worker starts the replay a new policy asks for (found by a hash of the
    policy text), stops each pass at its end, and finishes it after the
    commit. New messages wait until the replay ends. GetSubscriptionAttributes
    answers `ReplayStatus` (`Pending`, `In progress`, `Completed`).
    Still to do: tiering archived segments to object storage as Kinesis
    does, which needs the daemon's object tier (task 9); and the
    `ReplayStatus` values and whether live messages wait for a replay are
    to be checked against SNS in task 12.
  - Done (December 25, 2026): tiering. `sns_tiering.hpp`: on a data node
    with `SNS_TIER_BUCKET`, the topic group's leader seals an idle
    archive's active segment (`seal_log_command`), uploads every sealed
    segment that every subscription has passed once its newest message is
    `SNS_TIER_AFTER_HOURS` old, and commits `tier_segment_command`, on
    whose apply every replica drops its copy. Object keys are a function of
    the descriptor (stream, first sequence, SHA-256). `read_publish_log`
    fetches a tiered segment back for a replay and now stops at the first
    gap in the sequence, so a segment a replica lacks reads as not yet,
    never as skipped messages; a replay whose start cannot be found waits
    (`replays_waiting`). Copies fetched back are evicted after
    `SNS_TIER_KEEP_FETCHED_MS`. Trims and topic deletions hand tiered
    segments to `untiered()` until the leader has deleted their objects
    (`forget_tiered_command`). Snapshots (version 5) carry the tiered
    segments, and a restoring replica does not fetch them. The store is
    any S3-compatible endpoint, signed with SigV4 by the node
    (`s3_tier_client`), so the daemon needs no AWS SDK. `sns_tiering_test`
    covers it; locally a durable `sns_node` tiered an archive to a moto S3
    and replayed it from there to a new subscription. The `ReplayStatus`
    checks against SNS stay with task 12.

- [x] 9. Independent layers
  - `KYTHIRA_SNS_ROLES`; local, remote and hybrid data access; publish log
    on volumes; delivery nodes apart with leases over the network;
    delivery scaling through the membership group; credentials only on
    delivery nodes
  - _Requirements: 10.1-10.6_
  - Part done (November 30, 2026): `sns_node` serves the API. One node
    with every layer in the process (`sns_local_node.hpp`): the handlers
    and a delivery worker share the state machine behind one lock, each
    call holding it alone, and `delivery_runner` is the delivery thread
    (woken by each handler commit, idle wait otherwise, jobs between
    passes so Subscribe's confirmation never waits on the endpoint, leases
    released on stop). Settings come from the environment
    (`sns_node_options.hpp`, `doc/configuration.md`): the listener, static
    keys, the signing key (generated when none is given), HTTP, Kythira
    SQS through its API, real SQS for listed accounts and SMTP. The
    listener (`sns_listener.hpp`) serves the certificates and, through
    `sns_links.hpp`, the unsigned `ConfirmSubscription` GET a
    `SubscribeURL` makes, while a request with an `Authorization` header
    or `X-Amz-*` parameters still goes to SigV4. `sns_node_test` drives it
    over real sockets and SigV4 to a signed notification checked against
    the served certificate. Topics are in memory, so this is the
    development mode.
  - Part done (November 30, 2026): the durable module
    (`cmd/sns_node/sns_module.hpp`, registered for `kythira_node` as
    `sns`; `sns_node` runs it alone when `KYTHIRA_NODE_DATA_DIR` is set).
    One Raft group over the whole key space with every node of
    `KYTHIRA_NODE_PEERS` voting, as SQS's first step did; the publish log
    in the node's record segment store. `raft_topic_store` proposes on the
    leader and, on a follower, forwards to the leader's listener
    (`sns_forward.hpp`, HMAC under `SNS_FORWARD_SECRET`) and waits for its
    own replica to reach the answered index, so a handler reads back what
    it wrote; a replica restoring a snapshot fetches the segments it lacks
    (sealed ones too) from its peers. Every node runs a delivery worker
    under the leases. Running a three-node cluster found two bugs, both
    fixed with tests: a restart without a snapshot replayed the Raft log
    over the publish log the last run wrote, and the refused re-appends
    halted the replica's apply loop (the state machine now drops the
    streams no restored state names, on restore or before the first
    replayed entry); and every worker proposed a doomed `acquire_lease`
    each pass for partitions another node held, about seven entries a
    second on an idle cluster (workers now read the replica's lease first,
    `delivery_state::lease_of`). `sns_raft_store_test` covers the store on
    a fake host and the wire; `sns_module_test` runs whole in-process
    nodes: two restarts, three nodes answering, forwarding and confirming
    each other's links with one delivery per notification, and the
    refused cluster settings.
  - Part done (November 30, 2026): `KYTHIRA_SNS_ROLES` with `gateway`,
    `front_end` and `data`. A node without `data` reaches the topic
    state through `remote_topic_store` (`sns_remote_store.hpp`): commits
    to the data nodes' propose route (the leader commits), reads as named
    reads (`sns_data_access.hpp`, `/_kythira/sns/v1/query`) carrying the
    highest applied index it has seen, which a data node waits for or
    refuses, so a client reads its own writes. With one group, local or
    remote is per node rather than per call; hybrid routing follows once
    topics spread over groups. Internal routes check layer identities
    over TLS (`sns_layers.hpp`, Requirement 10.5) and the forward secret
    otherwise. Delivery runs on data nodes for now. Tests:
    `sns_remote_store_test` (the API and a delivery worker over played
    data nodes, one down and one lagging; every read round-trips), the
    listener's internal routes in `sns_node_test`, and
    `sns_module_test`'s API node serving from three data nodes apart.
  - Part done (November 30, 2026): the gateway's hand-off to front ends
    apart (`sns_gateway.hpp`, Requirements 10.1 and 10.5). A node with
    `gateway` and without `front_end` checks each client's SigV4
    signature (`front_end::admit`) and hands the request to a front end of
    `SNS_FRONT_END_ENDPOINTS`, in turn, as an authenticated call at
    `/_kythira/sns/v1/call`: the request as it arrived, its source address
    and transport, and the principal, in the module's binary codec. The
    front end runs everything after authentication
    (`front_end::handle_as`). Unsigned GETs go on whole; a call that fails
    in transit is SNS's retryable InternalError and is never sent twice.
    The call route is open to the `gateway` identity; a caller with the
    forward secret and no identity now reaches every internal route over
    TLS too. Tests: `sns_gateway_test` (the wire, admit and handle_as,
    the forwarder against an in-process front end), the call route in
    `sns_node_test`, and `sns_module_test` with every layer apart (a
    gateway, a front end and three data nodes).
  - Part done (December 17, 2026): delivery nodes apart (Requirements
    10.1, 10.3, 10.5, 10.6). `delivery` is a fifth role in core's
    `layer_roles.hpp`, outside `every_role` and `role_set::all()` so the
    services without a delivery layer still refuse the name; SNS parses
    with it allowed, and identities and membership records carry it. The
    default roles are `gateway,front_end,data,delivery`. A delivery node
    runs the worker and runner over its own replica with `data` (in
    process) and over `remote_topic_store` without it, so leases, cursors
    and retries commit through the data layer and the propose and query
    routes are open to the `delivery` identity. A data node without
    `delivery` delivers nothing. Only delivery nodes read the SQS, AWS and
    SMTP credentials, and any other node given one refuses to start. A
    front end without `delivery` hands Subscribe's confirmation to a node
    of `SNS_DELIVERY_ENDPOINTS` (`sns_confirm_handoff.hpp`: the
    subscription's id and the index its commit reached, at
    `/_kythira/sns/v1/confirm`, open to `front_end`, in turn with backoff);
    the delivery node reads the subscription back at that index and sends
    the confirmation if it is still pending. Tests: the role in
    `layer_identity_test`, the settings, the route, the read-back and the
    hand-off queue in `sns_node_test`, and `sns_module_test`'s every layer
    apart (a gateway, a front end, a delivery node and three data nodes,
    the data nodes delivering nothing).
  - Part done (December 17, 2026): the delivery layer's member list
    (Requirement 10.4). Core's `layer_load` and `node_report` carry a
    backlog and a latency, and `layer_capacity_policy` has watermarks for
    both (backlog per member, mean latency; off by default; latency does
    not hold a scale-in back by projection). The member list is a
    `layer_membership_core` inside the topic state machine (command 16,
    snapshot version 3), since a multi_raft host runs one state machine
    type; data nodes answer it as read kind 17. Each delivery node
    announces itself, reports its backlog, mean latency and CPU share
    every `SNS_MEMBERSHIP_INTERVAL_MS`, follows its drain state (no new
    partitions, leases given back, `drained` committed) and leaves on
    stop. Tests: `layer_membership_test`, `layer_capacity_test`,
    `sns_topic_state_machine_test` (replicated and snapshotted),
    `sns_delivery_test` (announce, report, drain) and `sns_module_test`
    (reports from a delivery node apart).
  - Part done (December 17, 2026): the delivery capacity loop
    (Requirement 10.4). `sns_delivery_capacity.hpp` runs core's elastic
    capacity controller on the topic group's leader (lease = leadership
    fenced by the term) over the member list, with
    `layer_capacity_policy` on backlog, latency and CPU overload and the
    Docker quorum manager (`KYTHIRA_SNS_CAPACITY=delivery`, dry run by
    default). Scale-in drains through the member list (`layer_drain_hooks`)
    before the machine goes; core now picks the member to remove by
    requests, then backlog, then open streams, since delivery nodes report
    no requests. Tests: `sns_delivery_capacity_test` (scripted manager),
    the settings in `sns_node_test`, `layer_capacity_test`, and
    `sns_module_test` (the leader's rounds in the all-layers-apart case).
  - Part done (December 17, 2026): the publish log on segment volumes
    (Requirement 10.2's second half). `segments` is served: beside `data`
    the log stays on the node's disk; a data node without it keeps the
    log in a `remote_segment_store` volume on the segment node
    `initial_volume_assignments` gives it from `SNS_SEGMENT_NODES` (one
    per voter), over `/_kythira/sns/v1/volume`, signed over path and
    body and open to `data` identities; `segments` alone is a segment
    node serving `segment_volume_service`. The topic state machine takes
    the `segment_store` interface. The default roles are all five. Tests:
    the settings in `sns_node_test`, and `sns_module_test`'s data node on
    a segment node (publish, deliver, restart and replay over the volume,
    nothing on the data node's disk).
  - Part done (December 17, 2026): SSE key providers in the daemon.
    `SNS_KMS` (`off`, `local`, `aws`, `kythira`) builds the shared
    `kms_provider::key_provider` (`sns_kms.hpp`) on front ends and
    delivery nodes, in the durable module and the in-memory mode, with
    KMS credentials of their own (`SNS_KMS_*`) rather than the delivery
    credentials. Tests: the settings and a local provider sealing on one
    node and opening on another in `sns_node_test`, and an SSE topic in
    `sns_module_test` (delivered in the clear, no plaintext anywhere in
    the node's files).
  - Part done (December 17, 2026): the shared signing key and the
    unsigned `UnsubscribeURL`. Without a key file, front ends and delivery
    nodes share one key through the topic group (`sns_signing_share.hpp`):
    the first to find none commits it (`add_signing_key_command`, refused
    when another went in first), sealed with AES-256-GCM under a key
    derived from the forward secret; every node adds the keys to its
    keyring, and a rotated key (`SNS_SIGNING_KEY_ROTATE_DAYS`) is served at
    once and signs a minute later. Delivery starts once the key is there.
    `ConfirmSubscription` records `AuthenticateOnUnsubscribe` (signed calls
    only); `unsubscribe_link_route` honours an unsigned `UnsubscribeURL`
    for a confirmed subscription without it. Snapshot version 4. Tests:
    the command, its refusal and snapshot in the state machine test,
    sealing and two-node sync with rotation in `sns_signing_test`, the
    link in `sns_node_test`, and `sns_module_test`'s split layout signing
    with the shared key (no key files) and the signature verified against
    the certificate the gateway serves.
  - Done (December 26, 2026): topics spread over groups, with hybrid
    access. `sns_topic_groups.hpp` routes a topic by an FNV-1a hash of its
    account and name over `SNS_TOPIC_GROUPS` groups (1 to 64), and every
    id the state machine allocates names its group (`topic_id_space`,
    stride and offset), so commands about a topic, a subscription, a
    lease or a cursor go to that group without a lookup; the delivery
    member list and the signing keys stay in group 0. The grouped store
    merges ListTopics, ListSubscriptions and the topic ids across groups
    in the order one group gives. The count is fixed when the cluster
    forms (kept in the data directory; another refused at start, and a
    read routed over another count refused by the data node). With
    `SNS_GROUP_REPLICAS` each group forms on that many founding voters in
    turn, so groups and their leaders spread over the data nodes; a data
    node reaches the groups it holds no replica of (or no longer serves:
    released, a learner) over the network, choosing per call, so an
    evacuation that adds or removes one of its replicas changes nothing
    for its clients. Evacuation moves each group the evacuee holds onto a
    target that does not hold it yet; with groups apart, each data node
    reports the evacuee gone from the groups it holds and `sns_admin.py`
    waits for every node and for every group to be held by another node.
    Tests: routing, placement and the hybrid choice in
    `sns_topic_groups_test`; `sns_module_test` runs three groups with
    every layer apart, a two-group restart and the refused count change,
    and three groups of two replicas over three data nodes with one
    node's replicas moved onto a fourth while every topic is published
    to and delivered once.

- [x] 10. Migration operations and path tests
  - Drain for gateway, front-end and delivery roles (leases released after
    cursor commit); `evacuate` for data; segment moves as in Kinesis
  - One test per path in both directions under standard and FIFO load with
    SQS and HTTP subscribers: gateway, front-end, delivery and data roles,
    publish log by replica replacement and by in-place store move, and the
    whole co-located to five-way path and back with a stop and reversal
    midway; each checks Requirement 11.3
  - docker-chaos scenario of the full path killing one node per layer,
    Docker and rootless Podman
  - _Requirements: 11.1-11.3, 12.3_
  - Part done (December 25, 2026): `evacuate` for data.
    `sns_membership.hpp` serves evacuate, status, cancel and release on a
    data node's listener (internal routes, data role only, signed over the
    path and the body). Every data node runs core's `replica_evacuator` on
    the topic group while a job is set; the leader adds the target as a
    learner, promotes it, hands leadership off and removes the evacuee.
    `SNS_DATA_VOTERS` names the founding voters; any other data node in
    `KYTHIRA_NODE_PEERS` joins through lazy replica creation once it is
    added. A released replica (`data-left`) is discarded at the next start
    and the node only ever rejoins. `sns_module_test` moves node 1's replica
    onto a fourth node and back under publishing, with every notification
    delivered once; `sns_membership_test` covers the bodies, routes and
    marker. Drain for gateway, front end and delivery was already there
    (a clean stop releases the leases after the cursor commits; delivery
    also through the member list).
  - Part done (December 25, 2026): the in-place store move. A data
    node's publish log moves between its disk and a volume on a segment
    node through core's `movable_segment_store` (`.../membership/store`,
    status at `.../store-status`); the record of where it is
    (`store-assignment.json`) is saved under the fence, so a restart
    reopens it there, and each move raises the volume's writer epoch.
    `sns_module_test` moves a node's log onto a segment node and back under
    publishing, restarting in between, with every notification delivered
    once.
  - Part done (December 25, 2026): the docker-chaos scenario.
    `services/sns/tests/docker/` (compose, `sns_path_load.py`,
    `sns_path_scenario_test`) walks three co-located nodes to gateway,
    front end, delivery, data and segment layers and back under standard
    and FIFO publishing, with an SQS queue (a Kythira `sqs_node`) and an
    HTTP endpoint subscribed to each topic, killing one node of every layer
    on the way; it passes when every acknowledged publish reached each
    subscriber, FIFO groups in order. The SNS Module workflow runs it under
    Docker and rootless Podman. It found that a joining data node's volume
    was placed over every peer at once, which asks for one segment node per
    peer; founders and joiners are now placed apart. It also found three
    delivery faults, fixed with unit tests: a publish the store failed
    (a segment node restarting) took its sequence number again when Raft
    re-applied it, putting that replica one record off its peers so a
    worker reading across replicas skipped a message; a released replica
    went on answering reads at the index it left at, so workers delivered
    from its cursors on every pass; and a worker whose commit went
    unanswered delivered the same batch on every pass until the group
    answered. Known cost, not fixed: a data node restarting without a
    snapshot replays its whole Raft log into its publish log, over the
    network when that is a volume, and if it wins the election meanwhile
    publishing waits for the replay (about 40 seconds in the scenario).
  - Done (December 25, 2026): the stop and reversal midway, as the
    scenario's second case: two founders evacuated onto data nodes on
    volumes, released, restarted (discarding their replicas) and moved
    back, then a co-located node's publish log moved in place to a volume
    and back with its segment node killed meanwhile; standard and FIFO
    load with SQS and HTTP subscribers throughout. Together with the first
    case this walks every path of the list both ways under that load: the
    gateway, front-end and delivery layers each start, take traffic, lose
    a node and stop; the data role moves by replica replacement both ways;
    and the publish log moves by replacement onto volumes and back, and in
    place both ways. The per-layer paths are steps of the two cases, not
    one case each.

- [x] 11. Client suites in CI
  - CLI and SDKs with SNS to SQS fan-out on co-located and split layouts
  - _Requirements: 12.1, 12.2_
  - Done (December 25, 2026): `services/sns/tests/clients/`. The AWS CLI
    v2, boto3, aws-sdk-go-v2, aws-sdk-js-v3 and aws-sdk-java-v2, at the
    evidence recordings' SNS versions, each run one fan-out scenario:
    standard and FIFO topics delivering to queues on a Kythira `sqs_node`,
    raw and enveloped, with a filter policy, message attributes, a batch,
    FIFO order and deduplication, and an unsubscribe, every check made on
    what the queues receive. `run_suite.sh` runs them on one in-memory node
    and on five durable nodes, one per layer (gateway, front end,
    delivery, data, and a segment node holding the publish log); the SNS
    Module workflow's `clients` job runs both. Each queue is given the
    policy real SQS needs, so task 12's real-cloud bundle can run the same
    clients against AWS. Requirement 12.1's unit, property and in-process
    cluster tests were already in place (tasks 2-10).

- [x] 12. Interoperability with real AWS
  - CI (no spend): recorded SNS responses replayed as differential fixtures
  - Real-cloud bundle (dispatch-only, repo-variable switch): Kythira topic
    to a real SQS queue (raw, wrapped, standard, FIFO); a real SNS topic
    and a Kythira topic delivering to one HTTP endpoint, requests compared
    field by field; a real SNS topic to a Kythira queue through the SQS
    bridge; SDK validators checking Kythira signatures
  - Each run needs Clark's go, reports cost, deletes what it made
  - Spend planned (Clark, December 1, 2026): a cheap run, mostly API
    calls, expected once the rest of this spec is done. Each run still
    needs Clark's go
  - Done (December 25, 2026): the CI part's tool.
    `services/sns/tests/differential/sns_differential.py` runs a seeded
    mix of API calls only (no delivery leaves the account: its SQS
    subscriptions name queues that never exist), normalises ARNs,
    subscription ids, account and region, and compares step by step;
    `run_replay.sh` runs it twice against `sns_node` in the client job
    and then against every recording. Its first self-check found
    TagResource answering without the result wrapper botocore requires
    (fixed). The recordings themselves need a real-SNS run, so each waits
    for Clark's go (`recordings/README.md`).
  - Done (December 25, 2026): the SDK validators, in CI rather than the
    real-cloud bundle, since checking Kythira's signatures needs no AWS
    account. `services/sns/tests/validators/run_validators.sh` runs
    `sns_node` with TLS under a throwaway CA and has
    `aws/aws-php-sns-message-validator` 1.10.3 and `sns-validator` 0.3.6,
    each pointed at the node's host, accept every confirmation and
    notification (SignatureVersion 1 and 2), refuse a tampered copy, and
    refuse the host with their default pattern.
  - Done (December 25, 2026): the real-cloud bundle,
    `services/sns/tests/real_cloud/run_real_cloud.sh`: `differential`
    (records seeds 1-3), `sqs` (a Kythira topic to real SQS, standard
    and FIFO, raw and wrapped), `http` (a real SNS topic and a Kythira
    topic to one Lambda function URL, requests compared field by field)
    and `bridge` (the SQS bundle's part). `sns-module.yml`'s
    `interop-on-aws` job runs the first three on a dispatch with
    `REAL_CLOUD_TESTS_AWS_SNS_INTEROP_ENABLED`, under the `sns-interop`
    role bundle. The comparison also runs in CI against real SNS's
    recorded deliveries (`run_offline.sh`); its first run found that
    Kythira did not send SNS's `Accept-Encoding` (fixed).
  - Done (December 26, 2026): the runs against AWS, each on Clark's go.
    Run 3 (51980842990) recorded seeds 1-3, now in `recordings/`, and
    passed the SQS part; its HTTP part stopped on the CI role's
    boundary, which Clark widened to let it pass the capture role to
    Lambda. Replaying the recordings found 90 differences, all fixed
    (CreateTopic's default ContentBasedDeduplication, the delivery
    policies SNS shows, FilterPolicyScope, SubscriptionPrincipal,
    whole-batch PublishBatch errors, standard queues on FIFO topics,
    FifoTopic, unknown UUID-shaped subscriptions); a step IAM refused
    to the recording's own credentials is noted, not compared. Run 4
    (52012525942) passed every part, left nothing behind and cost well
    under $0.01.
  - _Requirements: 12.4_

- [x] 13. Measurement and documentation
  - Done (December 25, 2026): `services/sns/tools/sns_load.py` (publish
    latency and throughput, delivery latency and throughput by fan-out,
    SQS and HTTP subscribers, standard and FIFO) and `sns_measure.sh`,
    which starts the in-memory, co-located and split layouts on one host
    and takes the standard rows; `doc/measurements.md` holds them from a
    4-vCPU development container. `doc/` now covers configuration, the
    five layers and sizing (`layers.md`), delivery semantics
    (`delivery.md`), signatures and validators (`signatures.md`),
    encryption (`encryption.md`), unsupported operations
    (`unsupported.md`) and the migration runbook (`migration.md`), with
    `services/sns/tools/sns_admin.py` making the runbook's membership
    calls.
  - Found by the measurements, not fixed here: a durable node's delivery
    worker is not woken by a publish, so an unloaded cluster takes up to
    `SNS_DELIVERY_IDLE_MS` (200 ms) to start a delivery; and `sns_node`
    gives every topic one log partition and one subscription bucket, so
    one worker delivers a topic (600 to 650 deliveries a second on the
    development container). Waking workers on apply and settings for the
    partition and bucket counts are follow-ups.
  - _Requirements: 12.5, 13.1_
